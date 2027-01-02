import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import App from "./App";
import { copy } from "./i18n";
import { LogsDialog } from "./LogsDialog";
import type { ActionProposal, AppLogs } from "./types";

const t = copy.pt;
const logs = (over: Partial<AppLogs> = {}): AppLogs => ({
  service: "vaultwarden",
  status: "ok",
  collected_at: "2027-01-02T10:20:30Z",
  truncated: false,
  lines: ["first line", "<b>last</b> [redacted]"],
  ...over,
});
const answer = (body: unknown, status = 200) =>
  Promise.resolve(new Response(JSON.stringify(body), { status }));

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

async function open(body: unknown, status = 200) {
  const fetch = vi.fn((_url: string) => answer(body, status));
  vi.stubGlobal("fetch", fetch);
  const onClose = vi.fn();
  render(<LogsDialog t={t} lang="pt" service="vaultwarden" name="Cofre" onClose={onClose} />);
  await act(async () => {});
  return { fetch, onClose, dialog: screen.getByRole("dialog", { name: "Registos: Cofre" }) };
}

test("the lines are shown as text, with when they were collected", async () => {
  const { fetch, dialog } = await open(logs({ truncated: true }));
  expect(fetch.mock.calls[0][0]).toMatch(/\/api\/apps\/vaultwarden\/logs$/);
  expect(dialog.querySelector("pre")?.textContent).toBe("first line\n<b>last</b> [redacted]");
  expect(dialog.querySelector("b")).toBeNull();
  expect(screen.getByRole("status").textContent).toMatch(/^Recolhidos pela caixa em .*cortadas\.$/);
  // It is to read: nothing in it takes text or does something to the box.
  expect(dialog.querySelectorAll("input, textarea, a")).toHaveLength(0);
  expect(within(dialog).getAllByRole("button").map((b) => b.textContent?.trim())).toEqual([
    t.logsRefresh,
    t.logsClose,
  ]);
});

test.each([
  [logs({ status: "empty", lines: [] }), 200, t.logsEmpty],
  [logs({ status: "off", lines: [] }), 200, t.logsOff],
  [logs({ status: "sandbox", lines: [] }), 200, t.logsSandbox],
  [logs({ status: "unavailable", lines: [], collected_at: null }), 200, t.logsUnavailable],
  [logs({ status: "constructor" as never }), 200, t.logsUnavailable],
  [{ detail: "Not Found" }, 404, t.noLogs],
  [{ detail: "Only a paired computer can read the logs" }, 403, t.logsRefused],
  [{ detail: "Too many requests" }, 429, t.logsFailed],
  [{ lines: "text" }, 200, t.logsFailed],
])("without lines it says why (%#)", async (body, status, text) => {
  const { dialog } = await open(body, status);
  expect(screen.getByRole("status").textContent).toBe(text);
  expect(dialog.querySelector("pre")).toBeNull();
});

test("only text is shown, and never more than a box of ours sends", async () => {
  const many = Array.from({ length: 5000 }, (_, i) => `line ${i} ${"x".repeat(1000)}`);
  const { dialog } = await open(logs({ lines: [null, {}, 7, ...many] as never }));
  const shown = dialog.querySelector("pre")!.textContent!.split("\n");
  expect(shown).toHaveLength(200);
  expect(shown.at(-1)).toMatch(/^line 4999 x+$/);
  expect(Math.max(...shown.map((line) => line.length))).toBeLessThanOrEqual(401);
});

test("the keyboard stays in it, and Escape closes it", async () => {
  const { dialog, onClose } = await open(logs());
  expect(document.activeElement).toBe(dialog);
  const stops = [...dialog.querySelectorAll<HTMLElement>("button, pre")];
  for (const stop of [...stops, stops[0]]) {
    fireEvent.keyDown(document.activeElement!, { key: "Tab" });
    expect(document.activeElement).toBe(stop);
  }
  fireEvent.keyDown(document.activeElement!, { key: "Tab", shiftKey: true });
  expect(document.activeElement).toBe(stops.at(-1));
  fireEvent.keyDown(document.activeElement!, { key: "Escape" });
  expect(onClose).toHaveBeenCalledTimes(1);
});

test("the keyboard does not leave it when the focus is lost or the lines are asked again", async () => {
  const { dialog, onClose, fetch } = await open(logs());
  // A click beside it takes the focus to the page.
  (document.activeElement as HTMLElement).blur();
  fireEvent.keyDown(document.body, { key: "Tab" });
  expect(dialog.contains(document.activeElement)).toBe(true);

  fetch.mockImplementation(() => new Promise(() => undefined));
  const refresh = within(dialog).getByRole("button", { name: t.logsRefresh }) as HTMLButtonElement;
  refresh.focus();
  fireEvent.click(refresh);
  await act(async () => {});
  // A button that is turned off loses the focus. This one does nothing until the answer comes.
  expect(refresh.disabled).toBe(false);
  expect(refresh.getAttribute("aria-disabled")).toBe("true");
  fireEvent.click(refresh);
  await act(async () => {});
  expect(fetch).toHaveBeenCalledTimes(2);

  (document.activeElement as HTMLElement).blur();
  fireEvent.keyDown(document.body, { key: "Escape" });
  expect(onClose).toHaveBeenCalledTimes(1);
});

const app = (id: string) => ({
  id, enabled: true, status: "running", version: "1", ram_mb: 0, auto_heal_attempts: 0,
  needs_attention: false, extra: {},
});
const proposal: ActionProposal = {
  id: "act-1", action: "app.restart", tier: "yellow", status: "pending",
  params: { app_id: "nextcloud" }, source: "user", title_pt: "", title_en: "", reason_pt: "",
  reason_en: "", created_at: "2027-01-02T00:00:00Z", resolved_at: null, result_message: null,
};

async function showApp(services: string[], pending: ActionProposal[] = []) {
  const state = {
    version: "1.13.0", mode: "sandbox", telemetry: "sandbox", box_name: "Caixa",
    box_fingerprint: "x", language: "pt", paired: true, wizard_completed: true,
    emergency_kit_printed: true, recovery_kit: "0123456789abcdef", recovery_kit_saved: true,
    paired_devices: [],
    hardware: {
      profile: "x", cpu_percent: 1, cpu_temp_c: null, ram_total_mb: 8000, ram_used_mb: 1000,
      ollama_loaded: false, ollama_model: "", raid_status: "UNKNOWN", disks: [],
      usb_backup_connected: false, usb_backup_label: null,
    },
    apps: Object.fromEntries(services.map((id) => [id, app(id)])),
    backup: {
      target: "none", last_snapshot_at: null, last_status: "never", encrypted_aes256: true,
      snapshots_count: 0,
    },
    pending_actions: pending,
    alerts: [],
  };
  const fetch = vi.fn((url: string, _init?: RequestInit) =>
    url.endsWith("/api/state")
      ? answer(state)
      : url.endsWith("/api/audit")
        ? answer({ chain_valid: true, count: 0, events: [] })
        : url.includes("/logs")
          ? answer(logs())
          : answer({ detail: "Not Found" }, 404)
  );
  vi.stubGlobal("fetch", fetch);
  render(<App />);
  await screen.findByText(t.filesTitle);
  return fetch;
}

test("each card opens its own, and the focus goes back to its button", async () => {
  const services = ["nextcloud", "adguard", "vaultwarden", "uptime-kuma", "syncthing", "actual-budget"];
  const fetch = await showApp(services);
  const buttons = screen.getAllByRole("button", { name: /^Ver registos: / });
  expect(buttons).toHaveLength(services.length);
  for (const [i, button] of buttons.entries()) {
    button.focus();
    fireEvent.click(button);
    await screen.findByText(/first line/);
    expect(fetch.mock.lastCall?.[0]).toContain(`/api/apps/${services[i]}/logs`);
    fireEvent.click(screen.getByRole("button", { name: t.logsClose }));
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(document.activeElement).toBe(button);
  }
});

test("an app that the box does not know has no logs to open", async () => {
  await showApp(["nextcloud", "adguard"]);
  expect(screen.getAllByRole("button", { name: /^Ver registos: / })).toHaveLength(2);
});

test("nothing behind it can be approved while it is open", async () => {
  await showApp(["nextcloud", "adguard"], [proposal]);
  const confirm = screen.getByRole("button", { name: t.confirm1Click }) as HTMLButtonElement;
  await waitFor(() => expect(confirm.disabled).toBe(false), { timeout: 3000 });
  fireEvent.click(screen.getByRole("button", { name: `Ver registos: ${t.filesTitle}` }));
  await act(() => new Promise((resolve) => setTimeout(resolve, 1500)));
  expect(confirm.disabled).toBe(true);
  for (const part of document.querySelectorAll("aside, main"))
    expect(part.hasAttribute("inert")).toBe(true);
  fireEvent.click(screen.getByRole("button", { name: t.logsClose }));
  expect(document.querySelector("[inert]")).toBeNull();
});

test("a second click on its way out does not approve the card that was under it", async () => {
  const fetch = await showApp(["nextcloud", "adguard"], [proposal]);
  const confirm = () => screen.getByRole("button", { name: t.confirm1Click }) as HTMLButtonElement;
  await waitFor(() => expect(confirm().disabled).toBe(false), { timeout: 3000 });
  const before = confirm().closest("section")!.outerHTML;

  // Opened and closed again in less than a second.
  fireEvent.click(screen.getByRole("button", { name: `Ver registos: ${t.filesTitle}` }));
  // It is beside the page and not between the cards, so none of them moves.
  expect(screen.getByRole("dialog").parentElement?.className).toContain("fixed inset-0");
  expect(screen.getByRole("main").contains(screen.getByRole("dialog"))).toBe(false);
  expect(confirm().disabled).toBe(true);
  fireEvent.click(screen.getByRole("button", { name: t.logsClose }));
  expect(confirm().disabled).toBe(true);
  fireEvent.click(confirm());
  expect(fetch.mock.calls.filter(([url]) => url.endsWith("/approve"))).toEqual([]);

  await waitFor(() => expect(confirm().disabled).toBe(false), { timeout: 3000 });
  expect(confirm().closest("section")!.outerHTML).toBe(before);
});
