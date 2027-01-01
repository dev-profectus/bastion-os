import { useState } from "react";
import { FileText } from "lucide-react";
import { BoxError, getConnection } from "./api";
import type { copy } from "./i18n";

/** Saves something that the box writes to a file, in one of a few formats. */
export function FileExport<Format extends string>({
  t,
  title,
  about,
  formats,
  get,
  save,
  done,
  failed,
}: {
  t: (typeof copy)["pt"];
  title: string;
  about: string;
  formats: [Format, string][];
  get: (format: Format) => Promise<Uint8Array<ArrayBuffer>>;
  save: (file: Uint8Array<ArrayBuffer>, format: Format) => Promise<string | null>;
  done: string;
  failed: string;
}) {
  const [busy, setBusy] = useState(false);
  // An answer belongs to the box that gave it, as in `AuditCheck`.
  const [answer, setAnswer] = useState<{ from: object; good: boolean; text: string } | null>(null);
  const shown = answer && answer.from === getConnection() ? answer : null;

  const run = async (format: Format) => {
    const from = getConnection();
    setBusy(true);
    setAnswer(null);
    try {
      const file = await get(format);
      // The box in use may have changed while this one was answering.
      if (from === getConnection()) {
        const path = await save(file, format);
        const text = path ? t.diagSaved.replace("{path}", () => path) : done;
        setAnswer({ from, good: true, text });
      }
    } catch (err) {
      const text = err instanceof BoxError ? t[err.code] : failed;
      setAnswer({ from, good: false, text });
    }
    setBusy(false);
  };

  return (
    <section className="p-5 rounded-2xl bg-slate-900/80 border border-slate-800 space-y-4">
      <h2 className="font-semibold flex items-center gap-2">
        <FileText className="w-4 h-4 text-emerald-400" />
        {title}
      </h2>
      <p className="text-xs text-slate-400">{about}</p>
      <div className="flex flex-wrap items-center gap-2">
        {formats.map(([format, label]) => (
          <button
            key={format}
            onClick={() => void run(format)}
            disabled={busy}
            className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-xs font-medium"
          >
            {label}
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
