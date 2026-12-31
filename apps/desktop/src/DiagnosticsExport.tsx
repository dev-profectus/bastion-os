import { useState } from "react";
import { FileText } from "lucide-react";
import { api, BoxError, getConnection, saveDiagnostics, type ReportFormat } from "./api";
import type { copy } from "./i18n";

/** Saves the report of the box, which it makes without anything secret or personal in it. */
export function DiagnosticsExport({ t }: { t: (typeof copy)["pt"] }) {
  const [busy, setBusy] = useState(false);
  // An answer belongs to the box that gave it, as in `AuditCheck`.
  const [answer, setAnswer] = useState<{ from: object; good: boolean; text: string } | null>(null);
  const shown = answer && answer.from === getConnection() ? answer : null;

  const save = async (format: ReportFormat) => {
    const from = getConnection();
    setBusy(true);
    setAnswer(null);
    try {
      const report = await api.getDiagnostics(format);
      // The box in use may have changed while this one was answering.
      if (from === getConnection()) {
        const path = await saveDiagnostics(report, format);
        const text = path ? t.diagSaved.replace("{path}", () => path) : t.diagDownloaded;
        setAnswer({ from, good: true, text });
      }
    } catch (err) {
      const text = err instanceof BoxError ? t[err.code] : t.diagFailed;
      setAnswer({ from, good: false, text });
    }
    setBusy(false);
  };

  return (
    <section className="p-5 rounded-2xl bg-slate-900/80 border border-slate-800 space-y-4">
      <h2 className="font-semibold flex items-center gap-2">
        <FileText className="w-4 h-4 text-emerald-400" />
        {t.diagTitle}
      </h2>
      <p className="text-xs text-slate-400">{t.diagDesc}</p>
      <div className="flex flex-wrap items-center gap-2">
        {(["md", "json"] as const).map((format) => (
          <button
            key={format}
            onClick={() => void save(format)}
            disabled={busy}
            className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-xs font-medium"
          >
            {format === "md" ? t.diagMarkdown : t.diagJson}
          </button>
        ))}
        {shown && (
          <span
            role="status"
            className={`text-xs break-all ${shown.good ? "text-emerald-300" : "text-rose-300"}`}
          >
            {shown.text}
          </span>
        )}
      </div>
    </section>
  );
}
