import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { History, pathOf, pointsOf } from "./History";
import { copy } from "./i18n";

const END = Date.parse("2027-01-02T12:00:00Z");
const at = (minutesAgo: number) => new Date(END - minutesAgo * 60_000).toISOString();
const history = (samples: unknown) => ({
  generated_at: at(0),
  hours: 24,
  interval_seconds: 300,
  samples,
});

const answers = (body: unknown, status = 200) => {
  const fetch = vi.fn(() => Promise.resolve(new Response(JSON.stringify(body), { status })));
  vi.stubGlobal("fetch", fetch);
  return fetch;
};
const show = async () => {
  const shown = render(<History t={copy.pt} lang="pt" />);
  await act(async () => {});
  return shown;
};
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

test("the three figures are drawn, with the last one and the range", async () => {
  const fetch = answers(
    history([
      { at: at(10), cpu_percent: 5, ram_percent: 40, disk_percent: 61 },
      { at: at(5), cpu_percent: 80.4, ram_percent: 41, disk_percent: 61 },
      { at: at(0), cpu_percent: 12, ram_percent: 42, disk_percent: 61 },
    ])
  );
  await show();
  expect(String((fetch.mock.calls as unknown[][])[0][0])).toContain("/api/metrics/history?hours=24");
  const lines = screen.getAllByRole("img");
  expect(lines.map((line) => line.getAttribute("aria-label"))).toEqual([
    "Processador, Últimas 24 horas: 12%, mín. 5% · máx. 80%",
    "Memória, Últimas 24 horas: 42%, mín. 40% · máx. 42%",
    "Disco, Últimas 24 horas: 61%, mín. 61% · máx. 61%",
  ]);
});

test("pointing at the line says what it was at that time", async () => {
  answers(history([{ at: at(720), cpu_percent: 7 }, { at: at(0), cpu_percent: 90 }]));
  await show();
  const [line] = screen.getAllByRole("img");
  line.getBoundingClientRect = () => ({ left: 0, width: 200 }) as DOMRect;
  fireEvent.pointerMove(line, { clientX: 95 });
  expect(screen.getByText("7%")).toBeTruthy();
  fireEvent.pointerLeave(line);
  expect(screen.getByText("90%")).toBeTruthy();
});

test("time without readings is a gap, and not a line that nobody measured", () => {
  const points = pointsOf(
    history([60, 55, 20, 15].map((m) => ({ at: at(m), ram_percent: 50 }))) as never,
    "ram_percent"
  );
  expect(pathOf(points, 300).match(/[ML]/g)).toEqual(["M", "L", "M", "L"]);
});

test("odd figures and dates are left out", () => {
  const odd = [null, "50", -1, 101, {}, undefined].map((ram_percent) => ({ at: at(5), ram_percent }));
  const dates = ["", "yesterday", at(-5), at(60 * 25)].map((when) => ({ at: when, ram_percent: 5 }));
  expect(pointsOf(history([...odd, ...dates]) as never, "ram_percent")).toEqual([]);
});

test("what the box does not measure is named, and not drawn as zero", async () => {
  answers(history([{ at: at(0), ram_percent: 50, disk_percent: 20 }]));
  await show();
  expect(screen.getAllByRole("img")).toHaveLength(2);
  expect(screen.getByText("não medido")).toBeTruthy();
});

test.each([
  ["a box of 1.12.0", { detail: "Not Found" }, 404, copy.pt.noHistory],
  ["a box that has just started", history([]), 200, copy.pt.historyEmpty],
  ["a box that fails", {}, 500, copy.pt.historyFailed],
  ["an answer that is something else", { samples: "none" }, 200, copy.pt.historyFailed],
])("%s gets a sentence and no drawing", async (_, body, status, text) => {
  answers(body, status);
  await show();
  expect(screen.getByText(text)).toBeTruthy();
  expect(screen.queryByRole("img")).toBeNull();
});

test("a box cannot stop the app with odd or endless samples", async () => {
  answers(history([null, 5, "x", [], { at: at(5), ram_percent: 12 }]));
  await show();
  expect(screen.getByText("12%")).toBeTruthy();
  cleanup();
  const many = Array.from({ length: 200_000 }, () => ({ at: at(1), ram_percent: 50 }));
  answers(history([...many, { at: at(0), ram_percent: 34 }]));
  await show();
  expect(screen.getByText("34%")).toBeTruthy();
  expect(screen.getByRole("img").innerHTML.length).toBeLessThan(10_000);
});

test("a later failure keeps what was drawn", async () => {
  vi.useFakeTimers();
  answers(history([{ at: at(0), ram_percent: 50 }]));
  await show();
  const failing = answers({}, 500);
  await act(async () => void (await vi.advanceTimersByTimeAsync(5 * 60_000)));
  expect(failing).toHaveBeenCalledTimes(1);
  expect(screen.getAllByRole("img")).toHaveLength(1);
});
