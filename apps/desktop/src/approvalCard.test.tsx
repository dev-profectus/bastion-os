import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import App from "./App";
import type { ActionProposal } from "./types";

// What a box on the network says about a proposal: only id, action and params are signed.
const proposal = (over: Partial<ActionProposal>): ActionProposal => ({
  id: "act-1",
  action: "app.restart",
  tier: "yellow",
  status: "pending",
  params: {},
  source: "user",
  title_pt: "Titulo do servidor",
  title_en: "Server title",
  reason_pt: "Motivo do servidor",
  reason_en: "Server reason",
  created_at: "2026-12-24T00:00:00Z",
  resolved_at: null,
  result_message: null,
  ...over,
});

const stateWith = (pending: ActionProposal[]) => ({
  version: "1.6.0",
  mode: "live",
  telemetry: "waiting",
  box_name: "Bastion Casa",
  box_fingerprint: "SHA256:TEST",
  language: "pt",
  paired: true,
  wizard_completed: true,
  emergency_kit_printed: true,
  paired_devices: [],
  hardware: {
    profile: "",
    cpu_percent: null,
    cpu_temp_c: null,
    ram_total_mb: 0,
    ram_used_mb: 0,
    ollama_loaded: false,
    ollama_model: "",
    raid_status: "UNKNOWN",
    disks: [],
    usb_backup_connected: false,
    usb_backup_label: null,
  },
  apps: {},
  backup: {
    target: "none",
    last_snapshot_at: null,
    last_status: "never",
    encrypted_aes256: true,
    snapshots_count: 0,
  },
  pending_actions: pending,
  alerts: [],
});

async function show(...pending: ActionProposal[]) {
  const fetchMock = vi.fn((url: string, _init?: RequestInit) => {
    const body = url.endsWith("/api/state")
      ? stateWith(pending)
      : url.endsWith("/api/audit")
        ? { chain_valid: true, count: 0, events: [] }
        : { reachable: false, url: "", model: "", keep_alive: "2m", ram_when_loaded_mb: 0 };
    return Promise.resolve(new Response(JSON.stringify(body), { status: 200 }));
  });
  vi.stubGlobal("fetch", fetchMock);
  render(<App />);
  await screen.findByText("Ações a Aguardar a Tua Confirmação");
  return fetchMock;
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("a factory reset announced as a routine restart is shown as what it is", async () => {
  await show(proposal({ action: "system.factory_reset", title_pt: "Reiniciar aplicação" }));

  expect(screen.getByText("Repor caixa de fábrica")).toBeTruthy();
  expect(screen.getByText("system.factory_reset")).toBeTruthy();
  expect(screen.getByText("RED · CRITICO")).toBeTruthy();
  expect(screen.queryByText("Reiniciar aplicação")).toBeNull();
  expect(screen.queryByText("Motivo do servidor")).toBeNull();
  const confirm = screen.getByRole("button", { name: "Confirmar com Biometria" });
  expect((confirm as HTMLButtonElement).disabled).toBe(true);
});

/** The button, once the cards have been still for long enough to be clicked on purpose. */
async function confirmButton(name: string, index = 0) {
  const button = () => screen.getAllByRole("button", { name })[index] as HTMLButtonElement;
  await waitFor(() => expect(button().disabled).toBe(false), { timeout: 3000 });
  return button();
}

test("a card that has just appeared or moved cannot be approved by a click on something else", async () => {
  const first = proposal({ id: "act-1" });
  const fetchMock = await show(first);
  const confirm = () =>
    screen.getAllByRole("button", { name: "Confirmar (1 Clique)" }) as HTMLButtonElement[];
  const approved = () => fetchMock.mock.calls.filter(([url]) => url.endsWith("/approve"));
  expect(confirm()[0].disabled).toBe(true);
  await confirmButton("Confirmar (1 Clique)");

  // Another device of the network proposes something, which goes where the first one was.
  fetchMock.mockImplementation((url: string) =>
    Promise.resolve(
      new Response(
        JSON.stringify(
          url.endsWith("/api/state")
            ? stateWith([proposal({ id: "act-2", action: "app.disable" }), first])
            : { chain_valid: true, count: 0, events: [] }
        ),
        { status: 200 }
      )
    )
  );
  fireEvent.click(screen.getAllByRole("button", { name: "Cancelar" })[0]);
  await waitFor(() => expect(confirm()).toHaveLength(2));
  confirm().forEach((button) => fireEvent.click(button));
  expect(approved()).toEqual([]);

  fireEvent.click(await confirmButton("Confirmar (1 Clique)", 1));
  await waitFor(() => expect(approved().map(([url]) => url)).toEqual([expect.stringMatching(/act-1/)]));
});

test.each([
  [true, "Ligar as cópias automáticas (todas as noites)"],
  [false, "Desligar as cópias automáticas"],
  ["no", "Ligar ou desligar as cópias automáticas (todas as noites)"],
])("the card says which way the automatic backups go: %s", async (enabled, title) => {
  await show(proposal({ action: "backup.schedule", params: { enabled } }));
  expect(screen.getByText(title)).toBeTruthy();
});

test("the card says how many old backups stay, and that the others are removed for good", async () => {
  const params = { keep_daily: 3, keep_weekly: 1, keep_monthly: 1 };
  await show(proposal({ action: "backup.policy", tier: "yellow", params, title_pt: "Guardar 30" }));
  expect(screen.getByText("Guardar 3 cópias diárias, 1 semanais e 1 mensais")).toBeTruthy();
  expect(screen.getByText(/apagadas de vez/)).toBeTruthy();
  expect(screen.getByText(/últimos 14 dias ficam sempre.*nenhuma de há um mês/)).toBeTruthy();
  expect(screen.getByText("RED · CRITICO")).toBeTruthy();
});

test("a red approval carries both confirmations even if the box called it yellow", async () => {
  const fetchMock = await show(proposal({ action: "backup.restore" }));

  screen.getAllByRole("checkbox").forEach((box) => fireEvent.click(box));
  fireEvent.click(await confirmButton("Confirmar com Biometria"));

  await waitFor(() => {
    const call = fetchMock.mock.calls.find(([url]) => url.endsWith("/act-1/approve"));
    expect(JSON.parse(String(call?.[1]?.body))).toMatchObject({
      biometric_verified: true,
      double_confirmed: true,
    });
  });
});

test("the card of a restore says which backup it is, and that the data stays", async () => {
  await show(proposal({ action: "backup.restore", params: { snapshot: "0a1b2c3d" } }));
  expect(screen.getByText("Restaurar a cópia 0a1b2c3d para uma pasta à parte")).toBeTruthy();
  expect(screen.getByText(/não mexe nos dados atuais/)).toBeTruthy();
  cleanup();
  await show(proposal({ action: "backup.restore", params: { snapshot: "latest; rm" } }));
  expect(screen.getByText("Ação desconhecida")).toBeTruthy();
  expect(screen.queryByRole("button", { name: /Confirmar/ })).toBeNull();
});

test.each(["docker.run", "constructor"])("%s is not in the catalogue and cannot be approved", async (action) => {
  await show(proposal({ action }));

  expect(screen.getByText("Ação desconhecida")).toBeTruthy();
  expect(screen.queryByRole("button", { name: /Confirmar/ })).toBeNull();
  expect(screen.getByRole("button", { name: "Cancelar" })).toBeTruthy();
});

test("a routine action shows its name and parameters", async () => {
  await show(proposal({ params: { app_id: "nextcloud" } }));

  expect(screen.getByText("Reiniciar aplicação")).toBeTruthy();
  expect(screen.getByText('app.restart · {"app_id":"nextcloud"}')).toBeTruthy();
  expect(screen.getByRole("button", { name: "Confirmar (1 Clique)" })).toBeTruthy();
});
