import { useCallback, useEffect, useRef, useState } from "react";
import { RefreshCw, XCircle } from "lucide-react";
import { api, BoxError, getConnection } from "./api";
import type { copy } from "./i18n";
import type { AppLogs, Language } from "./types";

type Copy = (typeof copy)["pt"];

/** Opens the last lines of an app. The same small button on every card. */
export function LogsButton({ t, name, onOpen }: { t: Copy; name: string; onOpen: () => void }) {
  return (
    <button
      onClick={onOpen}
      aria-label={`${t.logsOpen}: ${name}`}
      className="text-xs text-sky-300 hover:underline shrink-0"
    >
      {t.logsOpen}
    </button>
  );
}

/** What the sentence says when there are no lines to show. */
function reason(t: Copy, { status }: AppLogs): string {
  const known: Record<AppLogs["status"], string> = {
    ok: "",
    empty: t.logsEmpty,
    off: t.logsOff,
    sandbox: t.logsSandbox,
    unavailable: t.logsUnavailable,
  };
  return Object.hasOwn(known, status) ? known[status] : t.logsUnavailable;
}

/**
 * The last lines of an app, to read and nothing else. It lies over the page, so it moves nothing of
 * what is under it, and the page holds the approvals for a moment after it closes.
 */
export function LogsDialog({
  t,
  lang,
  service,
  name,
  onClose,
}: {
  t: Copy;
  lang: Language;
  service: string;
  name: string;
  onClose: () => void;
}) {
  const [logs, setLogs] = useState<AppLogs | null>(null);
  const [failed, setFailed] = useState("");
  const [busy, setBusy] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  const end = useRef<HTMLPreElement>(null);
  const asked = useRef(0);

  const load = useCallback(async () => {
    const from = getConnection();
    const turn = ++asked.current;
    const mine = () => turn === asked.current && from === getConnection();
    setBusy(true);
    setFailed("");
    try {
      const said = await api.getLogs(service);
      if (mine()) setLogs(said);
    } catch (err) {
      if (mine()) setFailed(err instanceof BoxError ? t[err.code] : t.logsFailed);
    }
    if (mine()) setBusy(false);
  }, [service, t]);

  useEffect(() => {
    void load();
    return () => void asked.current++;
  }, [load]);
  useEffect(() => {
    const opener = document.activeElement;
    box.current?.focus();
    return () => (opener instanceof HTMLElement ? opener.focus() : undefined);
  }, []);
  // The newest line is the last one.
  useEffect(() => {
    if (end.current) end.current.scrollTop = end.current.scrollHeight;
  }, [logs]);

  // Of the whole page: a click beside the dialog takes the focus out of it.
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
      if (event.key !== "Tab" || !box.current) return;
      const stops = [...box.current.querySelectorAll<HTMLElement>("button, pre")];
      const at = stops.indexOf(document.activeElement as HTMLElement);
      event.preventDefault();
      const next = event.shiftKey ? (at > 0 ? at : stops.length) - 1 : (at + 1) % stops.length;
      stops[next]?.focus();
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [onClose]);

  const lines = logs?.status === "ok" ? logs.lines : [];
  const when = logs?.collected_at
    ? new Date(logs.collected_at).toLocaleString(lang === "pt" ? "pt-PT" : "en-GB", {
        dateStyle: "short",
        timeStyle: "short",
      })
    : "";
  return (
    <div className="fixed inset-0 z-50 bg-slate-950/80 flex items-center justify-center p-6">
      <div
        ref={box}
        role="dialog"
        aria-modal="true"
        aria-label={`${t.logsTitle}: ${name}`}
        tabIndex={-1}
        className="w-full max-w-4xl max-h-full flex flex-col gap-3 p-5 rounded-2xl bg-slate-900 border border-slate-700 outline-none"
      >
        <div className="flex items-center justify-between gap-4">
          <div>
            <h2 className="font-semibold">
              {t.logsTitle}: {name}
            </h2>
            <p className="text-xs text-slate-400">{t.logsDesc}</p>
          </div>
          <div className="flex gap-2 shrink-0">
            <button
              // Not `disabled`, which would take the focus away from it.
              onClick={() => (busy ? undefined : void load())}
              aria-disabled={busy}
              className="px-3 py-1.5 rounded-xl bg-slate-800 hover:bg-slate-700 aria-disabled:opacity-40 text-xs flex items-center gap-1"
            >
              <RefreshCw aria-hidden className="w-3.5 h-3.5" /> {t.logsRefresh}
            </button>
            <button
              onClick={onClose}
              className="px-3 py-1.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-xs flex items-center gap-1"
            >
              <XCircle aria-hidden className="w-3.5 h-3.5" /> {t.logsClose}
            </button>
          </div>
        </div>
        <p role="status" className={`text-xs ${failed ? "text-rose-300" : "text-slate-400"}`}>
          {failed ||
            (logs === null
              ? t.logsLoading
              : reason(t, logs) ||
                `${t.logsAt.replace("{when}", when)}${logs.truncated ? ` ${t.logsCut}` : ""}`)}
        </p>
        {lines.length > 0 && (
          <pre
            ref={end}
            tabIndex={0}
            className="overflow-auto min-h-0 p-3 rounded-xl bg-slate-950 border border-slate-800 text-[11px] leading-relaxed text-slate-300 whitespace-pre-wrap break-all"
          >
            {lines.join("\n")}
          </pre>
        )}
      </div>
    </div>
  );
}
