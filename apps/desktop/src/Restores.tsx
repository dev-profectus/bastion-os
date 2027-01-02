import { useEffect, useState } from "react";
import { api, BoxError, getConnection } from "./api";
import { isBackupId } from "./actions";
import type { copy } from "./i18n";
import type { ActionProposal, BackupState, StoredBackups } from "./types";

type Copy = (typeof copy)["pt"];

interface RestoresProps {
  t: Copy;
  backup: BackupState;
  pending: ActionProposal[];
  /** The names of the apps, as the rest of the page has them. */
  names: Record<string, string>;
  when: (iso?: string | null) => string;
  onPropose: (action: string, params: Record<string, unknown>) => void;
}

/** The backups that there are, each with a button that asks for a copy of it in its own folder. */
export function Restores({ t, backup, ...rest }: RestoresProps) {
  const [open, setOpen] = useState(false);
  if (backup.restoring === undefined) return null; // a box up to 1.15.0
  const last = backup.last_restore;
  return (
    <div className="space-y-2 text-xs text-slate-400">
      {(backup.restoring || last) && (
        <p data-testid="last-restore">
          {t.lastRestore}:{" "}
          {backup.restoring ? (
            <span className="text-sky-300">{t.restoring}</span>
          ) : (
            <>
              {rest.when(last?.finished_at)} ·{" "}
              <span className={last?.outcome === "ok" ? "text-emerald-300" : "text-amber-300"}>
                {/* A newer box may have outcomes this app does not know. */}
                {t[`restore_${last?.outcome ?? "error"}`] ?? t.restore_error}
              </span>
            </>
          )}
        </p>
      )}
      <details onToggle={(e) => setOpen(e.currentTarget.open)}>
        <summary className="cursor-pointer hover:text-slate-200">{t.restoreShow}</summary>
        {open && <List t={t} backup={backup} {...rest} />}
      </details>
    </div>
  );
}

/** Asked for when it is opened, because a real box wants a signature for it. */
function List({ t, backup, pending, names, when, onPropose }: RestoresProps) {
  const [found, setFound] = useState<StoredBackups | null>(null);
  const [failed, setFailed] = useState("");
  // A backup or a restore that ends changes what is there.
  const changes = [
    backup.last_snapshot_at,
    backup.last_run?.finished_at,
    backup.last_restore?.finished_at, // also of one that another computer asked for
    backup.restoring,
  ].join();

  useEffect(() => {
    let gone = false;
    const from = getConnection();
    void (async () => {
      let list: StoredBackups | null = null;
      let why = "";
      try {
        list = await api.getBackups();
      } catch (err) {
        why = err instanceof BoxError ? t[err.code] : t.restoreFailed;
      }
      if (gone || from !== getConnection()) return;
      setFound(list);
      setFailed(why);
    })();
    return () => {
      gone = true;
    };
  }, [changes, t]);

  if (!found)
    return (
      <p role="status" className={`mt-2 ${failed ? "text-rose-300" : ""}`}>
        {failed || t.restoreLoading}
      </p>
    );
  if (found.status !== "ok")
    return (
      <p role="status" className="mt-2">
        {found.status === "none"
          ? t.restoreNone
          : found.status === "unlisted"
            ? t.restoreUnlisted
            : t.restoreUnavailable}
      </p>
    );
  const waiting = new Set(
    pending.filter((p) => p.action === "backup.restore").map((p) => p.params.snapshot)
  );
  return (
    <div className="mt-2 space-y-2">
      <p>
        {t.restoreHint} <code className="text-slate-300">/srv/bastion/restores</code>.
      </p>
      <ul className="max-h-64 overflow-y-auto space-y-1.5">
        {found.snapshots.map((one) => (
          <li
            key={one.id}
            className="p-2.5 rounded-xl bg-slate-950/60 border border-slate-800 flex items-center justify-between gap-3"
          >
            <div className="min-w-0">
              <div className="text-slate-100">
                {when(one.taken_at)} · <span className="font-mono">{one.id}</span>
              </div>
              <div>
                {one.apps
                  ? one.apps.map((app) => names[app] ?? t.alertOtherApp).join(", ") || t.restoreNoApps
                  : t.restoreUnknownApps}
              </div>
              {one.tags.includes("incomplete") && (
                <div className="text-amber-200">{t.restoreIncomplete}</div>
              )}
            </div>
            {one.restored ? (
              <span className="shrink-0 text-emerald-300">{t.restoreThere}</span>
            ) : (
              <button
                onClick={() => isBackupId(one.id) && onPropose("backup.restore", { snapshot: one.id })}
                disabled={backup.restoring || waiting.has(one.id)}
                aria-label={`${t.restoreAsk}: ${when(one.taken_at)} (${one.id})`}
                className="shrink-0 px-3 py-1.5 rounded-xl bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-slate-100"
              >
                {waiting.has(one.id) ? t.restoreWaiting : t.restoreAsk}
              </button>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}
