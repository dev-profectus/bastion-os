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

test("a red approval carries both confirmations even if the box called it yellow", async () => {
  const fetchMock = await show(proposal({ action: "backup.restore" }));

  screen.getAllByRole("checkbox").forEach((box) => fireEvent.click(box));
  fireEvent.click(screen.getByRole("button", { name: "Confirmar com Biometria" }));

  await waitFor(() => {
    const call = fetchMock.mock.calls.find(([url]) => url.endsWith("/act-1/approve"));
    expect(JSON.parse(String(call?.[1]?.body))).toMatchObject({
      biometric_verified: true,
      double_confirmed: true,
    });
  });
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
