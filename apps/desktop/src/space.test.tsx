import { cleanup, render, screen, within } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import App from "./App";
import { appNames } from "./AlertsPanel";
import states from "./boxStates.json";
import { sizeText, usbUse } from "./disk";
import { copy } from "./i18n";
import { UsbSpace } from "./Space";
import type { HardwareSnapshot } from "./types";

const t = copy.pt;
const MB = 1024 ** 2;
const GB = 1024 ** 3;
const box = states["1.16.0"];
const drive = (used: unknown, free: unknown, connected: unknown = true) =>
  ({
    ...box.hardware,
    usb_backup_connected: connected,
    usb_backup_used_bytes: used,
    usb_backup_free_bytes: free,
  }) as HardwareSnapshot;

async function open(over: object) {
  vi.stubGlobal(
    "fetch",
    vi.fn((url: string) => {
      const body = url.endsWith("/api/state")
        ? { ...box, ...over }
        : url.endsWith("/api/audit")
          ? { chain_valid: true, count: 0, events: [] }
          : { reachable: false, url: "", model: "", keep_alive: "2m", ram_when_loaded_mb: 0 };
      return Promise.resolve(new Response(JSON.stringify(body), { status: 200 }));
    })
  );
  render(<App />);
  await screen.findByTestId("cpu-temp");
}
const sized = (sizes: unknown[]) =>
  Object.fromEntries(
    Object.entries(box.apps).map(([id, app], i) => [id, { ...app, disk_bytes: sizes[i] }])
  );

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test.each([
  [0, "0 MB"],
  [MB, "1 MB"],
  [GB - MB, "1023 MB"],
  [GB, "1.0 GB"],
  [20 * 1024 * GB, "20480.0 GB"],
  [2 ** 53, null],
  [-1, null],
  [1.5, null],
  [NaN, null],
  [Infinity, null],
  ["5242880", null],
  [true, null],
  [[MB], null],
  [{}, null],
  [null, null],
  [undefined, null],
])("%j bytes are shown as %j", (bytes, shown) => {
  expect(sizeText(bytes)).toBe(shown);
});

test("the card of every app says what it takes, also of one that is turned off", async () => {
  const ids = Object.keys(box.apps);
  expect(ids.sort()).toEqual(Object.keys(appNames(t)).sort());
  await open({ apps: sized(ids.map((_, i) => (i + 1) * MB)) });
  Object.keys(box.apps).forEach((id, i) => {
    expect(screen.getByTestId(`space-${id}`).textContent).toBe(`${t.appSpace}: ${i + 1} MB`);
  });
});

test("what is not a size is not shown, and the rest of the card is", async () => {
  await open({ apps: sized([-5, "9", null, { a: 1 }, 1e300, "<img src=x>"]) });
  expect(screen.queryAllByTestId(/^space-/)).toEqual([]);
  expect(document.querySelector("img[src=x]")).toBeNull();
  expect(screen.getByText(t.vaultTitle)).toBeTruthy();
});

test.each([
  [186, 814, 19, "bg-emerald-400"],
  [85, 15, 85, "bg-emerald-400"],
  [86, 14, 86, "bg-amber-400"],
  [95, 5, 95, "bg-amber-400"],
  [96, 4, 96, "bg-rose-400"],
  // The box has an alert for these two, whatever they are rounded to.
  [854, 146, 85, "bg-amber-400"],
  [954, 46, 95, "bg-rose-400"],
  [100, 0, 100, "bg-rose-400"],
  [0, 50, 0, "bg-emerald-400"],
])("a drive with %i GB used and %i free is %i%% full", (used, free, percent, colour) => {
  render(<UsbSpace t={t} hardware={drive(used * GB, free * GB)} />);
  const bar = screen.getByRole("meter", { name: t.usbSpace });
  expect(bar.getAttribute("aria-valuenow")).toBe(`${percent}`);
  const fill = bar.firstElementChild as HTMLElement;
  expect([fill.style.width, fill.classList.contains(colour)]).toEqual([`${percent}%`, true]);
  expect(screen.getByTestId("usb-space").textContent).toBe(
    `${t.usbSpace}: ${used}/${used + free} GB (${percent}%)`
  );
});

test.each([
  ["no drive", drive(5 * GB, 5 * GB, false)],
  ["an odd connection", drive(5 * GB, 5 * GB, "yes")],
  ["an older box", drive(undefined, undefined)],
  ["no figure", drive(null, 5)],
  ["less than nothing", drive(-5, 10)],
  ["nothing at all in it", drive(0, 0)],
  ["a text", drive("5", "5")],
  ["no number", drive(NaN, 1)],
])("a drive that nobody measured has no bar: %s", (_, hardware) => {
  expect(usbUse(hardware)).toBeNull();
  const { container } = render(<UsbSpace t={t} hardware={hardware} />);
  expect(container.innerHTML).toBe("");
});

test("the bar is in the card of the backups, and not while the box says nothing", async () => {
  await open({ hardware: drive(900 * GB, 100 * GB) });
  const bar = screen.getByTestId("usb-space");
  expect(within(bar.parentElement!).getByText(t.backupTitle)).toBeTruthy();
  cleanup();
  await open({ telemetry: "waiting", hardware: drive(900 * GB, 100 * GB), apps: sized([MB, MB, MB, MB, MB, MB]) });
  expect(screen.queryAllByTestId(/^(usb-)?space/)).toEqual([]);
});
