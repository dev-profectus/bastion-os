import { useState } from "react";
import type { copy } from "./i18n";
import { isKept, KEEPS, RETENTION_LIMITS, retentionOf } from "./retention";
import type { BackupState, Retention } from "./types";

type Copy = (typeof copy)["pt"];

const USUAL: Retention = { keep_daily: 7, keep_weekly: 4, keep_monthly: 6 };

interface BackupRetentionProps {
  t: Copy;
  backup: BackupState;
  onPropose: (action: string, params: Record<string, unknown>) => void;
}

/** How many old backups stay, and a form that proposes other numbers. Nothing for an older box. */
export function BackupRetention({ t, backup, onPropose }: BackupRetentionProps) {
  const now = retentionOf(backup.retention);
  const damaged = backup.retention_damaged === true;
  if (!now && !damaged) return null;
  return (
    <div className="space-y-2 text-xs text-slate-400">
      {damaged ? (
        <p role="alert" className="text-amber-200">
          {t.keepDamaged}
        </p>
      ) : (
        <p data-testid="backup-retention">
          {t.keepNow}:{" "}
          <strong className="text-slate-200">
            {KEEPS.map((name) => `${now?.[name]} ${t[`${name}_short`]}`).join(" · ")}
          </strong>
        </p>
      )}
      {/* A new form for new numbers: what was typed over the old ones says nothing any more. */}
      <Form key={JSON.stringify(now)} t={t} now={now} onPropose={onPropose} />
    </div>
  );
}

function Form({
  t,
  now,
  onPropose,
}: Pick<BackupRetentionProps, "t" | "onPropose"> & { now: Retention | null }) {
  const start = now ?? USUAL;
  const [typed, setTyped] = useState(() =>
    Object.fromEntries(KEEPS.map((name) => [name, String(start[name])]))
  );
  const wanted = Object.fromEntries(
    KEEPS.map((name) => [name, /^\d{1,2}$/.test(typed[name]) ? Number(typed[name]) : null])
  );
  const asked = retentionOf(wanted);
  const same = now !== null && KEEPS.every((name) => wanted[name] === now[name]);
  const fewer = asked !== null && (now === null || KEEPS.some((name) => asked[name] < now[name]));

  return (
    <details>
      <summary className="cursor-pointer hover:text-slate-200">{t.keepChange}</summary>
      <form
        className="mt-2 space-y-2"
        onSubmit={(e) => {
          e.preventDefault();
          if (asked && !same) onPropose("backup.policy", { ...asked });
        }}
        noValidate
      >
        <div className="flex flex-wrap gap-3">
          {KEEPS.map((name) => {
            const [low, high] = RETENTION_LIMITS[name];
            return (
              <label key={name} className="flex flex-col gap-1">
                {`${t[name]} (${low}–${high})`}
                <input
                  type="number"
                  min={low}
                  max={high}
                  step={1}
                  value={typed[name]}
                  aria-invalid={!isKept(name, wanted[name])}
                  onChange={(e) => setTyped({ ...typed, [name]: e.target.value })}
                  className="w-24 px-2 py-1 rounded-lg bg-slate-950 border border-slate-700 aria-invalid:border-rose-500 text-slate-100"
                />
              </label>
            );
          })}
        </div>
        <p>{t.keepHint}</p>
        {fewer && !same && <p className="text-amber-200">{t.keepFewer}</p>}
        <button
          type="submit"
          disabled={!asked || same}
          className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-slate-100"
        >
          {t.keepPropose}
        </button>
      </form>
    </details>
  );
}
