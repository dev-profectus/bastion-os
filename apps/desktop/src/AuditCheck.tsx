import { useState } from "react";
import { RefreshCw, ShieldAlert, ShieldCheck } from "lucide-react";
import { api, getConnection } from "./api";
import type { copy } from "./i18n";
import type { AuditVerification } from "./types";

type Outcome = AuditVerification | "failed";

/** Asks the box to walk its whole audit chain now, and says where it breaks. */
export function AuditCheck({ t }: { t: (typeof copy)["pt"] }) {
  const [busy, setBusy] = useState(false);
  // An answer belongs to the box that gave it: after switching boxes it says nothing.
  const [answer, setAnswer] = useState<{ from: object; outcome: Outcome } | null>(null);
  const outcome = answer && answer.from === getConnection() ? answer.outcome : null;

  const run = async () => {
    const from = getConnection();
    setBusy(true);
    setAnswer(null);
    let result: Outcome;
    try {
      const report = await api.verifyAudit();
      // Anything but a clear yes or no is no answer.
      result = typeof report.valid === "boolean" ? report : "failed";
    } catch {
      result = "failed";
    }
    setAnswer({ from, outcome: result });
    setBusy(false);
  };

  let text = "";
  if (outcome === "failed") text = t.auditVerifyFailed;
  else if (outcome?.valid)
    text = t.auditVerifyOk
      .replace("{count}", String(outcome.entries_checked))
      .replace("{head}", outcome.head_hash?.slice(0, 12) ?? "—");
  else if (outcome)
    text = t.auditVerifyBroken
      .replace("{at}", String(outcome.broken_at ?? "?"))
      // Boxes before 1.8 report only how far they read.
      .replace("{total}", String(outcome.total_entries ?? outcome.entries_checked));
  const good = outcome !== null && outcome !== "failed" && outcome.valid;

  return (
    <div className="flex flex-wrap items-center gap-3">
      <button
        onClick={() => void run()}
        disabled={busy}
        className="flex items-center gap-2 px-3.5 py-2 rounded-xl text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-100 disabled:opacity-50"
      >
        <RefreshCw className={`w-3.5 h-3.5 ${busy ? "animate-spin" : ""}`} />
        {busy ? t.auditVerifying : t.auditVerify}
      </button>
      {outcome && (
        <div
          role="status"
          className={`flex items-center gap-2 text-xs ${good ? "text-emerald-300" : "text-rose-300"}`}
        >
          {good ? <ShieldCheck className="w-4 h-4" /> : <ShieldAlert className="w-4 h-4" />}
          <span>{text}</span>
        </div>
      )}
    </div>
  );
}
