import { Info, ShieldAlert } from "lucide-react";
import type { copy } from "./i18n";
import type { Alert } from "./types";

type Copy = (typeof copy)["pt"];

const looks: Record<string, string> = {
  critical: "bg-rose-500/15 border-rose-500/40 text-rose-200",
  warning: "bg-amber-500/10 border-amber-500/40 text-amber-200",
  info: "bg-slate-900/80 border-slate-700 text-slate-300",
};

/** Whether the owner has something to do. A newer box may have severities this app does not know. */
export const isPressing = ({ severity }: Alert) => severity !== "info";

/** The sentence of this app for an alert: the ones that come with it are not shown. */
export function alertText(t: Copy, { code, service, value }: Alert): string {
  const known: Record<string, string> = {
    disk_full: t.alertDisk,
    ram_high: t.alertRam,
    service_down: t.alertService,
    readings_stale: value === null ? t.alertNoReadings : t.alertReadings,
    backup_missing: t.noBackupWarning,
    backup_overdue: value === null ? t.alertBackupDate : t.backupOverdue,
    verify_damaged: t.verifyDamaged,
    verify_unfinished: t.verifyError,
    verify_never: t.verifyNeverWarning,
  };
  const names: Record<string, string> = {
    nextcloud: t.filesTitle,
    adguard: t.shieldTitle,
    vaultwarden: t.vaultTitle,
    "uptime-kuma": t.monitorTitle,
    syncthing: t.syncTitle,
  };
  const has = (all: Record<string, string>, key: unknown): key is string =>
    typeof key === "string" && Object.hasOwn(all, key);
  if (!has(known, code)) return t.alertUnknown;
  const text = known[code];
  const number = typeof value === "number" && Number.isFinite(value) ? String(Math.round(value)) : "";
  // Half a sentence says less than one that sends the owner to update the app.
  if ((text.includes("{n}") && !number) || (text.includes("{service}") && !has(names, service)))
    return t.alertUnknown;
  return text.replace("{n}", number).replace("{service}", has(names, service) ? names[service] : "");
}

/** What is wrong with the box, the worst first, or nothing at all. */
export function AlertsPanel({ t, alerts }: { t: Copy; alerts: Alert[] }) {
  if (alerts.length === 0) return null;
  return (
    <section role="status" aria-label={t.alertsTitle} className="space-y-2">
      <h2 className="text-sm font-semibold text-slate-300">{t.alertsTitle}</h2>
      <ul className="space-y-2">
        {alerts.map((alert, i) => {
          const Icon = isPressing(alert) ? ShieldAlert : Info;
          return (
            <li
              key={`${alert.code}-${alert.service}-${i}`}
              data-severity={alert.severity}
              className={`flex items-start gap-2 p-3 rounded-xl border text-xs ${
                looks[alert.severity] ?? looks.warning
              }`}
            >
              <Icon className="w-4 h-4 shrink-0" />
              {alertText(t, alert)}
            </li>
          );
        })}
      </ul>
    </section>
  );
}
