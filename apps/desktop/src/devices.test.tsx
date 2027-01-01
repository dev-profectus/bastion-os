import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import App from "./App";
import { api } from "./api";
import { Devices } from "./Devices";
import { copy } from "./i18n";
import type { ActionProposal } from "./types";

const t = copy.pt;
const device = (n: number, over = {}) => ({
  id: `dev-0000000${n}`,
  label: `PC ${n}`,
  fingerprint: `ABCDEF01234${n}`,
  paired_at: "2027-01-02T10:20:30Z",
  current: n === 1,
  ...over,
});
const waiting = (params: Record<string, unknown>): ActionProposal => ({
  id: "act-1", action: "device.revoke", tier: "red", status: "pending", params, source: "ui",
  title_pt: "", title_en: "", reason_pt: "", reason_en: "", created_at: "2027-01-02T00:00:00Z",
  resolved_at: null, result_message: null,
});
const answer = (body: unknown, status = 200) =>
  Promise.resolve(new Response(JSON.stringify(body), { status }));

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

async function list(body: unknown, status = 200, pending: ActionProposal[] = []) {
  vi.stubGlobal("fetch", vi.fn(() => answer(body, status)));
  const onRevoke = vi.fn(() => Promise.resolve());
  render(<Devices t={t} lang="pt" paired="a" pending={pending} onRevoke={onRevoke} />);
  await waitFor(() => expect(screen.queryByText(t.devicesLoading)).toBeNull());
  return onRevoke;
}
const buttons = () => screen.queryAllByRole("button") as HTMLButtonElement[];

test("the others can be revoked, and this computer cannot", async () => {
  const onRevoke = await list({ devices: [device(1), device(2), device(3)] });
  const [mine, other] = screen.getAllByRole("listitem");
  expect(within(mine).getByText(t.deviceCurrent)).toBeTruthy();
  expect(within(mine).queryByRole("button")).toBeNull();
  expect(other.textContent).toContain("ABCDEF012342");
  expect(other.textContent).toContain("dev-00000002");
  expect(other.textContent).toContain("02/01/2027");
  expect(buttons()).toHaveLength(2);
  fireEvent.click(within(other).getByRole("button", { name: "Revogar: PC 2 (ABCDEF012342)" }));
  await waitFor(() => expect(buttons()[0].disabled).toBe(false));
  expect(onRevoke.mock.calls).toEqual([[device(2)]]);
});

test("the only computer has no button, and is told why", async () => {
  await list({ devices: [device(1, { current: false })] });
  expect(buttons()).toEqual([]);
  expect(screen.getByText(t.deviceOnly)).toBeTruthy();
});

test("one that waits for the approval is not asked for twice", async () => {
  await list({ devices: [device(1), device(2), device(3)] }, 200, [
    waiting({ device_id: "dev-00000002" }),
  ]);
  expect(buttons().map((b) => [b.textContent, b.disabled])).toEqual([
    [t.deviceWaiting, true],
    [t.deviceRevoke, false],
  ]);
});

test("names are text, and what is not a computer is left out", async () => {
  await list({ devices: [null, 5, {}, device(1, { id: 7 }), device(2, { label: "<b>x</b>", paired_at: "?" })] });
  const [only, ...more] = screen.getAllByRole("listitem");
  expect(more).toEqual([]);
  expect(only.textContent).toContain("<b>x</b>");
  expect(only.textContent).toContain("emparelhado em —");
});

test.each([
  [404, { detail: "Not Found" }, t.noDevices],
  [403, { detail: "Only a paired computer" }, t.notPaired],
  [429, {}, t.devicesFailed],
  [200, { devices: "none" }, t.devicesFailed],
])("without a list it says why (%i)", async (status, body, text) => {
  await list(body, status);
  expect(screen.getByRole("status").textContent).toBe(text);
  expect(buttons()).toEqual([]);
});

const signs = (saved: unknown[] = []) => ({
  invoke: vi.fn(async (command: string, args: Record<string, unknown>) => {
    saved.push([command, args]);
    if (command.startsWith("sign_")) return { device_public_key: "ed25519:aa", signature: "bb" };
    return "C:\\Downloads\\x";
  }),
});

test("the signature is for this request alone", async () => {
  const said: [string, Record<string, unknown>][] = [];
  vi.stubGlobal("__TAURI_INTERNALS__", signs(said));
  const fetch = vi.fn((url: string, _init?: RequestInit) =>
    answer(url.endsWith("/api/identity") ? { public_key: "ed25519:box" } : { devices: [] })
  );
  vi.stubGlobal("fetch", fetch);
  // The sandbox on this computer signs its identity, which this one does not: it is not ours.
  await expect(api.getDevices()).rejects.toThrow("silent");
  expect(said).toEqual([]);
});

test("the whole way, from the button to what is signed", async () => {
  const pending: ActionProposal[] = [];
  const params = { device_id: "dev-00000002", fingerprint: "ABCDEF012342" };
  const state = () => ({
    version: "1.13.0", mode: "sandbox", telemetry: "sandbox", box_name: "Caixa",
    box_fingerprint: "x", language: "pt", paired: true, wizard_completed: true,
    emergency_kit_printed: true, recovery_kit: "0123456789abcdef", recovery_kit_saved: true,
    paired_devices: [1, 2].map((n) => ({ device_id: `dev-0000000${n}`, public_key: `k${n}` })),
    hardware: {
      profile: "x", cpu_percent: 1, cpu_temp_c: null, ram_total_mb: 8000, ram_used_mb: 1000,
      ollama_loaded: false, ollama_model: "", raid_status: "UNKNOWN", disks: [],
      usb_backup_connected: false, usb_backup_label: null,
    },
    apps: Object.fromEntries(
      ["nextcloud", "adguard"].map((id) => [
        id,
        { id, enabled: true, status: "running", version: "1", ram_mb: 0, auto_heal_attempts: 0, needs_attention: false, extra: {} },
      ])
    ),
    backup: { target: "none", last_snapshot_at: null, last_status: "never", encrypted_aes256: true, snapshots_count: 0 },
    pending_actions: pending,
    alerts: [],
  });
  const asked: unknown[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn((url: string, init?: RequestInit) => {
      if (url.endsWith("/api/state")) return answer(state());
      if (url.endsWith("/api/audit")) return answer({ chain_valid: true, count: 0, events: [] });
      if (url.endsWith("/api/devices")) return answer({ devices: [device(1), device(2)] });
      if (url.endsWith("/propose")) {
        asked.push(JSON.parse(String(init?.body)));
        pending.push(waiting(params));
        return answer(pending[0]);
      }
      return answer({ detail: "Not Found" }, 404);
    })
  );
  render(<App />);
  fireEvent.click(await screen.findByRole("button", { name: t.navAudit }));
  fireEvent.click(await screen.findByRole("button", { name: /^Revogar: PC 2/ }));
  const card = await screen.findByText(/^device\.revoke · /);
  expect(asked).toEqual([{ action: "device.revoke", params, source: "desktop_app" }]);
  for (const part of Object.values(params)) expect(card.textContent).toContain(part);
  expect(screen.getByText("Revogar acesso de computador emparelhado")).toBeTruthy();
  // Red: it takes both confirmations.
  const confirm = screen.getByRole("button", { name: t.confirmRedBtn }) as HTMLButtonElement;
  expect(confirm.disabled).toBe(true);
  expect(await screen.findByRole("button", { name: /^Revogar: PC 2/ })).toHaveProperty("disabled", true);
});
