/**
 * The app in front of each box that is still out there. `boxStates.json` has what the cores of 1.10
 * to 1.16 answered to `GET /api/state` after the same setup and with the same snapshot. Only the
 * keys, the fingerprints and the dates of the pairing were replaced.
 */
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import App from "./App";
import states from "./boxStates.json";
import { copy } from "./i18n";
import { KEEPS, RETENTION_LIMITS, retentionOf } from "./retention";

const t = copy.pt;
type Version = keyof typeof states;
const VERSIONS = Object.keys(states) as Version[];
const minor = (version: string) => Number(version.split(".")[1]);
const newest = states["1.16.0"];
const KEPT = { keep_daily: 30, keep_weekly: 1, keep_monthly: 12 };

async function open(state: object) {
  const fetchMock = vi.fn((url: string, _init?: RequestInit) => {
    const body = url.endsWith("/api/state")
      ? state
      : url.endsWith("/api/audit")
        ? { chain_valid: true, count: 0, events: [] }
        : { reachable: false, url: "", model: "", keep_alive: "2m", ram_when_loaded_mb: 0 };
    return Promise.resolve(new Response(JSON.stringify(body), { status: 200 }));
  });
  vi.stubGlobal("fetch", fetchMock);
  render(<App />);
  await screen.findByTestId("cpu-temp");
  return () =>
    fetchMock.mock.calls
      .filter(([, init]) => init?.method === "POST")
      .map(([, init]) => JSON.parse(String(init?.body)) as Record<string, unknown>);
}

const alertsPanel = () => screen.queryByRole("region", { name: t.alertsTitle });
const withBackup = (over: object) => ({ ...newest, backup: { ...newest.backup, ...over } });

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("every minor version that the app says it understands is here", () => {
  expect(VERSIONS.map(minor)).toEqual([10, 11, 12, 13, 14, 15, 16]);
});

test.each(VERSIONS)("the first page of a box of %s has what it says, and no holes", async (version) => {
  const posted = await open(states[version]);
  const page = document.body.textContent ?? "";
  expect(page).not.toMatch(/undefined|NaN|null|\[object|Infinity/);
  expect(screen.getByTestId("cpu-temp").textContent).toBe("Temp. CPU: 47 °C");
  expect(screen.getByText("1.5 GB")).toBeTruthy();
  expect(screen.getByText(/40\/100 GB \(40%\)/)).toBeTruthy();

  // None of them says what the apps and the USB drive take, and that is no gap in the page.
  expect(screen.queryAllByTestId(/^(usb-)?space/)).toEqual([]);
  expect(page).not.toContain(t.appSpace);

  // Each one came with its version: an older box has no form that it would refuse.
  expect(screen.queryByTestId("backup-retention") !== null).toBe(minor(version) >= 15);
  expect(screen.queryByText(t.keepDamaged)).toBeNull();
  expect(alertsPanel() !== null).toBe(minor(version) >= 12);
  // Opening the app asks the box to do nothing.
  expect(posted()).toEqual([]);
});

test.each([
  [1, "1 °C"],
  [125, "125 °C"],
  [126, "—"],
  [1e300, "—"],
  ["hot", "—"],
  [[47], "—"],
  [{}, "—"],
  [true, "—"],
])("a processor at %j is shown as %s", async (cpu_temp_c, shown) => {
  await open({ ...newest, hardware: { ...newest.hardware, cpu_temp_c } });
  expect(screen.getByTestId("cpu-temp").textContent).toBe(`Temp. CPU: ${shown}`);
});

test("numbers that the box cannot read are a warning, and the usual ones are offered", async () => {
  const damaged = withBackup({ retention: null, retention_damaged: true });
  const alert = { code: "retention_damaged", severity: "warning", service: null, value: null };
  const posted = await open({ ...damaged, alerts: [{ ...alert, pt: "x", en: "x" }] });
  expect(screen.getByText("A tua caixa precisa de atenção")).toBeTruthy();
  expect(within(alertsPanel()!).getByText(t.keepDamaged)).toBeTruthy();
  expect(screen.queryByTestId("backup-retention")).toBeNull();

  fireEvent.click(screen.getByText(t.keepPropose));
  await waitFor(() => expect(posted()).toHaveLength(1));
  expect(posted()[0]).toMatchObject({
    action: "backup.policy",
    params: { keep_daily: 7, keep_weekly: 4, keep_monthly: 6 },
  });
});

test.each([
  { retention: { ...KEPT, keep_daily: 2 } },
  { retention: { ...KEPT, keep_monthly: 13 } },
  { retention: { ...KEPT, keep_weekly: "4" } },
  { retention: { ...KEPT, note: "x" } },
  { retention: [30, 1, 12] },
  { retention: "30", retention_damaged: "yes" },
])("numbers that no box of ours has are not shown as the ones in use: %j", async (said) => {
  await open(withBackup(said));
  expect(screen.queryByTestId("backup-retention")).toBeNull();
  expect(screen.queryByText(t.keepPropose)).toBeNull();
  expect(document.body.textContent).not.toMatch(/undefined|\[object/);
});

test("only the ends of each limit, and what is between them, can be asked for", () => {
  for (const name of KEEPS) {
    const [low, high] = RETENTION_LIMITS[name];
    for (const value of [low, high]) expect(retentionOf({ ...KEPT, [name]: value })).not.toBeNull();
    for (const value of [low - 1, high + 1, low + 0.5, `${low}`, NaN, Infinity, true, null, [low]])
      expect(retentionOf({ ...KEPT, [name]: value })).toBeNull();
  }
  for (const other of [null, undefined, 7, "7", [], [7, 4, 6], {}]) expect(retentionOf(other)).toBeNull();
});

test("a box that asks for fewer backups than it may has its numbers shown as they are", async () => {
  const pending = {
    id: "act-1",
    action: "backup.policy",
    tier: "yellow", // it is red, whatever the box says
    status: "pending",
    params: { ...KEPT, keep_daily: 1 },
    source: "user",
    title_pt: "Guardar 30 cópias diárias, 12 semanais e 12 mensais",
    title_en: "",
    reason_pt: "",
    reason_en: "",
    created_at: "2027-01-01T00:00:00Z",
    resolved_at: null,
    result_message: null,
  };
  await open({ ...newest, pending_actions: [pending] });
  expect(await screen.findByText("Alterar quantas cópias antigas ficam guardadas")).toBeTruthy();
  const page = document.body.textContent ?? "";
  expect(page).not.toContain(pending.title_pt);
  expect(page).toMatch(/keep_daily\W+1\b/);
  expect(screen.queryByRole("button", { name: "Confirmar (1 Clique)" })).toBeNull();
});
