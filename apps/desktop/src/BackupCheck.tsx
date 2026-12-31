import { ShieldAlert } from "lucide-react";
import type { copy } from "./i18n";
import type { BackupState, VerifyRecord } from "./types";

type Copy = (typeof copy)["pt"];

const colour = { ok: "text-emerald-300", damaged: "text-rose-300" } as Record<string, string>;

function Outcome({ t, outcome }: { t: Copy; outcome: VerifyRecord["outcome"] }) {
  // A newer box may have outcomes this app does not know: none of them is good news.
  const text = t[`outcome_${outcome}`] ?? t.outcome_error;
  return <span className={colour[outcome] ?? "text-amber-300"}>{text}</span>;
}

/** Whether the owner has something to do about the last check: it is not only for the record. */
export const checkFailed = ({ last_verify_status: last, verify_running }: BackupState) =>
  last === "damaged" || (last === "error" && !verify_running);

/** When the backups were last checked, and how it ended. */
export function LastCheck({ t, backup, when }: BackupCheckProps) {
  const last = backup.last_verify_status;
  if (!last) return null; // a box up to 1.9.0
  return (
    <div className="text-xs text-slate-400" data-testid="last-verify">
      {t.lastVerify}:{" "}
      {backup.verify_running ? (
        <span className="text-sky-300">{t.verifyRunning}</span>
      ) : last === "never" ? (
        t.verifyNever
      ) : (
        <>
          {when(backup.last_verified_at)} · <Outcome t={t} outcome={last} />
        </>
      )}
    </div>
  );
}

interface BackupCheckProps {
  t: Copy;
  backup: BackupState;
  when: (iso?: string | null) => string;
}

/** Says out loud that the backups are not known to be good, and lists the last checks. */
export function BackupCheck({ t, backup, when }: BackupCheckProps) {
  const last = backup.last_verify_status;
  if (!last) return null;
  const damaged = last === "damaged";
  let warning = "";
  if (damaged) warning = t.verifyDamaged;
  else if (checkFailed(backup)) warning = t.verifyError;
  else if (last === "never" && !backup.verify_running)
    warning = backup.snapshots_count > 0 ? t.verifyNeverWarning : t.noBackupWarning;
  const history = backup.verify_history ?? [];

  return (
    <>
      {warning && (
        <p
          role="alert"
          data-testid="backup-warning"
          className={`flex items-start gap-2 p-3 rounded-xl border text-xs ${
            damaged
              ? "bg-rose-500/15 border-rose-500/40 text-rose-200"
              : "bg-amber-500/10 border-amber-500/40 text-amber-200"
          }`}
        >
          <ShieldAlert className="w-4 h-4 shrink-0" />
          {warning}
        </p>
      )}
      {history.length > 0 && (
        <details className="text-xs text-slate-400">
          <summary className="cursor-pointer hover:text-slate-200">
            {t.verifyHistory} ({history.length})
          </summary>
          <ul className="mt-2 space-y-1">
            {history.map((check, i) => (
              <li key={`${check.finished_at}-${i}`}>
                {when(check.finished_at)} · <Outcome t={t} outcome={check.outcome} />
                {check.scheduled && ` · ${t.verifyScheduled}`}
              </li>
            ))}
          </ul>
        </details>
      )}
    </>
  );
}
