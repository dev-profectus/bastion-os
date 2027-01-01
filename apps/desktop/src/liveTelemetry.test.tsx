import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import App from "./App";
import type { ApplianceState } from "./types";

const app = (id: string, extra: Record<string, unknown>) => ({
  id,
  enabled: true,
  status: "running" as const,
  version: "1",
  ram_mb: 0,
  auto_heal_attempts: 0,
  needs_attention: false,
  extra,
});

const waitingState: ApplianceState = {
  version: "1.4.0",
  mode: "live",
  telemetry: "waiting",
  box_name: "Bastion Casa",
  box_fingerprint: "SHA256:TEST",
  language: "pt",
  paired: true,
  wizard_completed: true,
  emergency_kit_printed: true,
  recovery_kit: "0123456789abcdef",
  recovery_kit_saved: true,
  paired_devices: [],
  hardware: {
    profile: "Waiting for the first agent snapshot",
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
  apps: {
    nextcloud: app("nextcloud", { explorer_path: "\\\\bastion.local\\Ficheiros" }),
    adguard: app("adguard", { paused_until: null, allowed_domains: [] }),
  },
  backup: {
    target: "none",
    last_snapshot_at: null,
    last_status: "never",
    encrypted_aes256: true,
    snapshots_count: 0,
  },
  pending_actions: [],
  alerts: [],
};

const liveState: ApplianceState = {
  ...waitingState,
  telemetry: "live",
  hardware: {
    ...waitingState.hardware,
    profile: "BastionOS Live (x86_64 · Linux)",
    ram_total_mb: 8192,
    ram_used_mb: 2048,
    ollama_model: "qwen2.5:3b",
  },
  apps: {
    nextcloud: app("nextcloud", { files_gb: 3.25, photos_synced: 12 }),
    adguard: app("adguard", { blocked_today: 7, allowed_domains: [] }),
  },
};

let current: ApplianceState = waitingState;

function stubApi() {
  vi.stubGlobal(
    "fetch",
    vi.fn((url: string) => {
      const body = url.endsWith("/api/state")
        ? current
        : url.endsWith("/api/audit")
          ? { chain_valid: true, count: 0, events: [] }
          : { reachable: false, url: "", model: "", keep_alive: "2m", ram_when_loaded_mb: 0 };
      return Promise.resolve(new Response(JSON.stringify(body), { status: 200 }));
    })
  );
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  current = waitingState;
});

const SANDBOX_FIGURES = /14820|2914|1 ?420|1,420|18\.4|16 GB|Intel N100|42 ficheiros/;

test("a live box without a snapshot shows dashes and a waiting notice", async () => {
  current = waitingState;
  stubApi();
  render(<App />);
  expect(await screen.findByText(/À espera do primeiro relatório da caixa/)).toBeTruthy();
  expect(screen.getAllByText("—").length).toBeGreaterThanOrEqual(3);
  expect(screen.getByText(/RAM\s*—/)).toBeTruthy();
  expect(document.body.textContent).not.toMatch(SANDBOX_FIGURES);
  expect(document.body.textContent).not.toMatch(/NaN|Infinity|0 GB \(0%\)/);
  expect(screen.queryByText(/Waiting for the first agent snapshot/)).toBeNull();
});

test("the first snapshot replaces the dashes with measured values", async () => {
  current = waitingState;
  stubApi();
  render(<App />);
  await screen.findByText(/À espera do primeiro relatório da caixa/);

  current = liveState;
  // Any refresh picks up the new state; the shield button triggers one after its action.
  await act(async () => {
    fireEvent.click(screen.getByRole("button", { name: /Pausar|Pause/ }));
  });
  await waitFor(() => expect(screen.getByText("3.25 GB")).toBeTruthy());
  expect(screen.getByText("12")).toBeTruthy();
  expect(screen.getByText("7")).toBeTruthy();
  expect(screen.getByText(/RAM 2\.0 \/ 8 GB \(25%\)/)).toBeTruthy();
  expect(screen.getByText("BastionOS Live (x86_64 · Linux)")).toBeTruthy();
  expect(screen.queryByText(/À espera do primeiro relatório/)).toBeNull();
});

test.each([
  [47, "47 °C"],
  [null, "—"],
  [undefined, "—"],
  [0, "—"],
  [-40, "—"],
  [9000, "—"],
  ["47", "—"],
])("the heat of the processor is shown as it was measured, or not at all: %s", async (said, text) => {
  current = { ...liveState, hardware: { ...liveState.hardware, cpu_temp_c: said as number } };
  stubApi();
  render(<App />);
  expect((await screen.findByTestId("cpu-temp")).textContent).toBe(`Temperatura do processador: ${text}`);
});

test("an old temperature is not shown while the box waits for a report", async () => {
  current = { ...waitingState, hardware: { ...waitingState.hardware, cpu_temp_c: 47 } };
  stubApi();
  render(<App />);
  expect((await screen.findByTestId("cpu-temp")).textContent).toMatch(/: —$/);
});

const raised = (code: string, severity: string, value: number | null = null) => ({
  code,
  severity,
  service: null,
  value,
  pt: "",
  en: "",
});

test("an alert changes the headline and shows below what waits for an approval", async () => {
  const pending = {
    id: "act-1",
    action: "app.restart",
    tier: "yellow" as const,
    status: "pending" as const,
    params: { app_id: "nextcloud" },
    source: "ui",
    title_pt: "",
    title_en: "",
    reason_pt: "",
    reason_en: "",
    created_at: "2026-01-02T03:04:05Z",
    resolved_at: null,
    result_message: null,
  };
  const disk = { slot: "", model: "", size_gb: 100, used_gb: 90, temp_c: null, smart_status: "" };
  current = {
    ...liveState,
    hardware: { ...liveState.hardware, disks: [{ ...disk, free_gb: 5 }] },
    pending_actions: [pending],
    alerts: [raised("disk_full", "warning", 94.7)],
  };
  stubApi();
  render(<App />);
  expect(await screen.findByText("A tua caixa precisa de atenção")).toBeTruthy();
  const panel = screen.getByRole("region", { name: "Avisos da Caixa" });
  expect(panel.textContent).toContain("O disco está a 95%");
  // The same figure as in the card of the hardware.
  expect(screen.getByText(/90\/100 GB \(95%\)/)).toBeTruthy();
  const approve = screen.getByRole("button", { name: "Confirmar (1 Clique)" });
  expect(approve.compareDocumentPosition(panel)).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
});

test("restarting from an alert only proposes it, and the owner still has to approve", async () => {
  current = { ...liveState, alerts: [{ ...raised("service_down", "critical"), service: "adguard" }] };
  stubApi();
  render(<App />);
  fireEvent.click(await screen.findByRole("button", { name: "Reiniciar: Escudo da Rede" }));
  await waitFor(() => {
    const sent = vi.mocked(fetch).mock.calls.filter(([, init]) => init?.method === "POST");
    expect(sent.map(([url, init]) => [String(url).split("/api/")[1], JSON.parse(String(init?.body))])).toEqual([
      ["actions/propose", expect.objectContaining({ action: "app.restart", params: { app_id: "adguard" } })],
    ]);
  });
});

test("something only to know leaves the headline as it is", async () => {
  current = { ...liveState, alerts: [raised("verify_never", "info")] };
  stubApi();
  render(<App />);
  expect(await screen.findByText(/nunca foram verificadas/)).toBeTruthy();
  expect(screen.getByText("Tudo a funcionar sem problemas")).toBeTruthy();
});

test("sandbox mode keeps its simulated figures and demo folders", async () => {
  current = {
    ...liveState,
    mode: "sandbox",
    telemetry: "sandbox",
    hardware: { ...liveState.hardware, profile: "Intel N100", ram_total_mb: 16384, ram_used_mb: 620 },
    apps: {
      nextcloud: app("nextcloud", { files_gb: 18.4, photos_synced: 1420 }),
      adguard: app("adguard", { blocked_today: 2914, allowed_domains: [] }),
    },
  };
  stubApi();
  render(<App />);
  expect(await screen.findByText("18.4 GB")).toBeTruthy();
  expect(screen.getByText("2914")).toBeTruthy();
  expect(screen.getByText(/Intel N100 · RAM 0\.6 \/ 16 GB/)).toBeTruthy();
  fireEvent.click(screen.getAllByRole("button", { name: /Ficheiros/ })[0]);
  expect(await screen.findByText("42 ficheiros · 1,2 GB")).toBeTruthy();
});

test("live mode never lists the demo folders", async () => {
  current = liveState;
  stubApi();
  render(<App />);
  await screen.findByText("3.25 GB");
  fireEvent.click(screen.getAllByRole("button", { name: /Ficheiros/ })[0]);
  expect(await screen.findByText(/Abre as tuas pastas no Explorador/)).toBeTruthy();
  expect(screen.queryByText(/42 ficheiros/)).toBeNull();
});

test.each([
  [null, null],
  [8192, null],
  [null, 2048],
])("a live box with unreadable memory (total %s, used %s) shows a dash, not a guess", async (total, used) => {
  current = { ...liveState, hardware: { ...liveState.hardware, ram_total_mb: total, ram_used_mb: used } };
  stubApi();
  render(<App />);
  expect(await screen.findByText("BastionOS Live (x86_64 · Linux)")).toBeTruthy();
  expect(screen.getByText(/RAM\s*—/)).toBeTruthy();
  expect(document.body.textContent).not.toMatch(/NaN|null|Infinity|GB \(0%\)/);
});
