import { ShieldAlert } from "lucide-react";
import type { copy } from "./i18n";
import type { BackupState, BackupTarget } from "./types";

type Copy = (typeof copy)["pt"];

/** Where a backup can really go. Boxes up to 1.10.1 also offered a cloud that never existed. */
export const PLACES = ["usb", "local"] as const;
const isPlace = (target: BackupTarget) => (PLACES as readonly string[]).includes(target);

/** Boxes up to 1.10.1 forget the place that was chosen and do not say how a backup ended. */
const isManaged = (backup: BackupState) => backup.last_run !== undefined;

export const canBackUp = (backup: BackupState) =>
  !isManaged(backup) || (isPlace(backup.target) && !backup.running);

/** What the owner has to do about the backups, or nothing. */
export function backupProblem(t: Copy, backup: BackupState): string {
  if (!isManaged(backup)) return "";
  if (!isPlace(backup.target)) return t.backupNoPlace;
  const last = backup.last_run;
  if (last && last.outcome !== "ok" && !backup.running)
    // A newer box may have outcomes this app does not know: none of them is good news.
    return `${t.backupFailed} ${t[`backup_${last.outcome}`] ?? t.backup_error}`;
  return backup.overdue ? t.backupOverdue : "";
}

interface BackupPlanProps {
  t: Copy;
  backup: BackupState;
  onPropose: (action: string, params: Record<string, unknown>) => void;
}

/** Whether the box makes backups by itself and where they go, with what changes each of them. */
export function BackupPlan({ t, backup, onPropose }: BackupPlanProps) {
  if (!isManaged(backup)) return null;
  const problem = backupProblem(t, backup);
  const { automatic, target } = backup;
  const known = automatic === true || automatic === false;
  const button =
    "px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-xs";

  return (
    <>
      {problem && (
        <p
          role="alert"
          data-testid="backup-problem"
          className="flex items-start gap-2 p-3 rounded-xl border text-xs bg-amber-500/10 border-amber-500/40 text-amber-200"
        >
          <ShieldAlert className="w-4 h-4 shrink-0" />
          {problem}
        </p>
      )}
      {known && (
        <p className="text-xs text-slate-400" data-testid="backup-automatic">
          {t.automatic}:{" "}
          <span className={automatic ? "text-emerald-300" : "text-amber-300"}>
            {automatic ? t.automaticOn : t.automaticOff}
          </span>
        </p>
      )}
      {target === "local" && <p className="text-xs text-slate-400">{t.localHint}</p>}
      <div className="flex flex-wrap gap-2">
        {known && (
          <button
            className={button}
            disabled={!automatic && !isPlace(target)}
            onClick={() => onPropose("backup.schedule", { enabled: !automatic })}
          >
            {automatic ? t.automaticStop : t.automaticStart}
          </button>
        )}
        {PLACES.filter((place) => place !== target).map((place) => (
          <button
            key={place}
            className={button}
            onClick={() => onPropose("backup.change_target", { target: place })}
          >
            {t[`moveTo_${place}`]}
          </button>
        ))}
      </div>
    </>
  );
}
