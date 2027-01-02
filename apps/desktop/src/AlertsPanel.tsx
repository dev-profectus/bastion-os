import { Info, ShieldAlert } from "lucide-react";
import type { copy } from "./i18n";
import type { Alert } from "./types";

type Copy = (typeof copy)["pt"];

const has = (all: object, key: unknown): key is string =>
  typeof key === "string" && Object.hasOwn(all, key);

const looks: Record<string, string> = {
  critical: "bg-rose-500/15 border-rose-500/40 text-rose-200",
  warning: "bg-amber-500/10 border-amber-500/40 text-amber-200",
  info: "bg-slate-900/80 border-slate-700 text-slate-300",
};

/** Whether the owner has something to do. A newer box may have severities this app does not know. */
export const isPressing = ({ severity }: Alert) => severity !== "info";

export const appNames = (t: Copy): Record<string, string> => ({
  nextcloud: t.filesTitle,
  adguard: t.shieldTitle,
  vaultwarden: t.vaultTitle,
  "uptime-kuma": t.monitorTitle,
  syncthing: t.syncTitle,
  "actual-budget": t.budgetTitle,
});

/** The sentence of this app for an alert: the ones that come with it are not shown. */
export function alertText(t: Copy, { code, service, value }: Alert): string {
  const known: Record<string, string> = {
    disk_full: t.alertDisk,
    usb_disk_full: t.alertUsbDisk,
    ram_high: t.alertRam,
    temp_high: t.alertTemp,
    service_down: t.alertService,
    readings_stale: value === null ? t.alertNoReadings : t.alertReadings,
    backup_missing: t.noBackupWarning,
    backup_overdue: value === null ? t.alertBackupDate : t.backupOverdue,
    retention_damaged: t.keepDamaged,
    verify_damaged: t.verifyDamaged,
    verify_unfinished: t.verifyError,
    verify_never: t.verifyNeverWarning,
  };
  const names = appNames(t);
  if (!has(known, code)) return t.alertUnknown;
  const text = known[code];
  const number = typeof value === "number" && Number.isFinite(value) ? String(Math.round(value)) : "";
  // Half a sentence says less than one that sends the owner to update the app.
  if ((text.includes("{n}") && !number) || (text.includes("{service}") && !has(names, service)))
    return t.alertUnknown;
  return text.replace("{n}", number).replace("{service}", has(names, service) ? names[service] : "");
}

/** What is wrong with the box, the worst first, or nothing at all. A button here only proposes. */
export function AlertsPanel({
  t,
  alerts,
  onRestart,
}: {
  t: Copy;
  alerts: Alert[];
  onRestart: (service: string) => void;
}) {
  const names = appNames(t);
  const words: Record<string, string> = {
    critical: t.severityCritical,
    warning: t.severityWarning,
    info: t.severityInfo,
  };
  const id = ({ code, service }: Alert) => `${code}-${service}`;
  return (
    <>
      {/* A screen reader only says what changes in a place that was already there. It hears that
          there is something else, and not the whole list each time that a figure in it moves. */}
      <p role="status" className="sr-only">
        {alerts.length > 0 && (
          <span key={alerts.map(id).join()}>{t.alertsCount.replace("{n}", String(alerts.length))}</span>
        )}
      </p>
      {alerts.length > 0 && (
        <section aria-label={t.alertsTitle} className="space-y-2">
          <h2 className="text-sm font-semibold text-slate-300">{t.alertsTitle}</h2>
          <ul className="space-y-2">
            {alerts.map((alert, i) => {
              const Icon = isPressing(alert) ? ShieldAlert : Info;
              const severity = has(looks, alert.severity) ? alert.severity : "warning";
              const { service } = alert;
              return (
                <li
                  key={`${id(alert)}-${i}`}
                  className={`flex items-start gap-2 p-3 rounded-xl border text-xs ${looks[severity]}`}
                >
                  <Icon aria-hidden className="w-4 h-4 shrink-0" />
                  {/* In words too: not everybody can tell the colours apart. */}
                  <p>
                    <strong>{words[severity]}:</strong> <span>{alertText(t, alert)}</span>
                  </p>
                  {alert.code === "service_down" && has(names, service) && (
                    <button
                      onClick={() => onRestart(service)}
                      aria-label={`${t.appRestart}: ${names[service]}`}
                      className="ml-auto shrink-0 px-3 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 font-medium text-slate-100"
                    >
                      {t.appRestart}
                    </button>
                  )}
                </li>
              );
            })}
          </ul>
        </section>
      )}
    </>
  );
}
