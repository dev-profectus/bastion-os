import { useEffect, useState, type PointerEvent } from "react";
import { api, BoxError, getConnection } from "./api";
import type { copy } from "./i18n";
import type { HistorySample, Language, MetricsHistory } from "./types";

const REFRESH_MS = 5 * 60_000;
const WIDTH = 288;
const HEIGHT = 32;
const SERIES = ["cpu_percent", "ram_percent", "disk_percent"] as const;
type Series = (typeof SERIES)[number];

interface Point {
  at: number;
  value: number;
  x: number;
}

/** What can be drawn of one series: a box may send anything, and a figure it did not take is absent. */
export function pointsOf({ generated_at, hours, samples }: MetricsHistory, name: Series): Point[] {
  const end = Date.parse(generated_at);
  const length = hours * 3_600_000;
  return samples.flatMap((sample: HistorySample) => {
    const value = sample[name];
    const at = Date.parse(sample.at);
    const x = ((at - (end - length)) / length) * WIDTH;
    return typeof value === "number" && value >= 0 && value <= 100 && x >= 0 && x <= WIDTH
      ? [{ at, value, x }]
      : [];
  });
}

/** A line through the points, broken where the box took no readings: nobody knows how it was then. */
export function pathOf(points: Point[], intervalSeconds: number): string {
  const y = (value: number) => (HEIGHT - 1 - (value / 100) * (HEIGHT - 2)).toFixed(1);
  return points
    .map(({ at, value, x }, i) => {
      const joined = i > 0 && at - points[i - 1].at <= intervalSeconds * 2500;
      // The round end of a line without length is a dot, for a point that is alone.
      return `${joined ? "L" : "M"}${x.toFixed(1)} ${y(value)}${joined ? "" : "h0"}`;
    })
    .join("");
}

function Sparkline({
  label,
  name,
  points,
  interval,
  lang,
  t,
}: {
  label: string;
  name: Series;
  points: Point[];
  interval: number;
  lang: Language;
  t: (typeof copy)["pt"];
}) {
  const [pointed, setPointed] = useState<number | null>(null);
  const last = points.at(-1);
  if (!last)
    return (
      <div className="flex justify-between text-xs text-slate-400">
        <span>{label}</span>
        <span>{t.historyNotMeasured}</span>
      </div>
    );
  const share = (value: number) => `${Math.round(value)}%`;
  const time = (at: number) =>
    new Date(at).toLocaleTimeString(lang === "pt" ? "pt-PT" : "en-GB", { timeStyle: "short" });
  const values = points.map((p) => p.value);
  const range = t.historyRange
    .replace("{min}", share(Math.min(...values)))
    .replace("{max}", share(Math.max(...values)));
  const here = pointed === null ? null : points.reduce((a, b) =>
    Math.abs(b.x - pointed) < Math.abs(a.x - pointed) ? b : a
  );
  const point = (event: PointerEvent<SVGSVGElement>) => {
    const { left, width } = event.currentTarget.getBoundingClientRect();
    if (width > 0) setPointed(((event.clientX - left) / width) * WIDTH);
  };
  return (
    <div>
      <div className="flex justify-between text-xs text-slate-400">
        <span>
          {label} <strong className="text-slate-200">{share((here ?? last).value)}</strong>
        </span>
        <span>{here ? time(here.at) : range}</span>
      </div>
      <svg
        role="img"
        aria-label={`${label}, ${t.historyTitle}: ${share(last.value)}, ${range}`}
        data-series={name}
        viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
        preserveAspectRatio="none"
        className="w-full h-8 border-b border-slate-800"
        onPointerMove={point}
        onPointerLeave={() => setPointed(null)}
      >
        {here && (
          <path d={`M${here.x} 0V${HEIGHT}`} vectorEffect="non-scaling-stroke" className="stroke-slate-600" />
        )}
        <path
          d={pathOf(points, interval)}
          fill="none"
          strokeWidth={2}
          strokeLinecap="round"
          strokeLinejoin="round"
          vectorEffect="non-scaling-stroke"
          className="stroke-sky-400"
        />
      </svg>
    </div>
  );
}

/** The last 24 hours of the box, all three from 0 to 100%. */
export function History({ t, lang }: { t: (typeof copy)["pt"]; lang: Language }) {
  const [history, setHistory] = useState<MetricsHistory | "old" | "failed" | null>(null);

  useEffect(() => {
    let gone = false;
    const load = async () => {
      const from = getConnection();
      let next: MetricsHistory | "old" | "failed";
      try {
        next = await api.getHistory();
      } catch (err) {
        next = err instanceof BoxError && err.code === "noHistory" ? "old" : "failed";
      }
      // One that fails does not take away what is already drawn.
      if (!gone && from === getConnection())
        setHistory((shown) => (next === "failed" && typeof shown === "object" && shown ? shown : next));
    };
    void load();
    const timer = setInterval(() => void load(), REFRESH_MS);
    return () => {
      gone = true;
      clearInterval(timer);
    };
  }, []);

  const names: Record<Series, string> = {
    cpu_percent: t.historyCpu,
    ram_percent: t.historyRam,
    disk_percent: t.historyDisk,
  };
  const lines =
    history && typeof history === "object"
      ? SERIES.map((name) => ({ name, points: pointsOf(history, name) }))
      : [];
  const empty = lines.every(({ points }) => points.length === 0);
  return (
    <section aria-label={t.historyTitle} className="pt-3 border-t border-slate-800 space-y-2">
      <h3 className="text-xs font-semibold text-slate-300">{t.historyTitle}</h3>
      {history && typeof history === "object" && !empty ? (
        lines.map(({ name, points }) => (
          <Sparkline
            key={name}
            name={name}
            label={names[name]}
            points={points}
            interval={history.interval_seconds}
            lang={lang}
            t={t}
          />
        ))
      ) : (
        <p className="text-xs text-slate-400">
          {history === null
            ? t.historyLoading
            : history === "old"
              ? t.noHistory
              : history === "failed"
                ? t.historyFailed
                : t.historyEmpty}
        </p>
      )}
    </section>
  );
}
