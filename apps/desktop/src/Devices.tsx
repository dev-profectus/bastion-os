import { useEffect, useState } from "react";
import { Monitor } from "lucide-react";
import { api, BoxError, getConnection } from "./api";
import type { copy } from "./i18n";
import type { ActionProposal, DeviceSummary, Language } from "./types";

/**
 * The computers that can approve actions. "Revoke" only asks for it: the card that comes up names
 * the same id and fingerprint, and those are what is signed.
 */
export function Devices({
  t,
  lang,
  paired,
  pending,
  onRevoke,
}: {
  t: (typeof copy)["pt"];
  lang: Language;
  /** Changes when a computer comes or goes. */
  paired: string;
  pending: ActionProposal[];
  onRevoke: (device: DeviceSummary) => Promise<void>;
}) {
  const [devices, setDevices] = useState<DeviceSummary[] | null>(null);
  const [failed, setFailed] = useState("");
  const [asking, setAsking] = useState(false);

  useEffect(() => {
    let gone = false;
    const from = getConnection();
    void (async () => {
      let found: DeviceSummary[] | null = null;
      let why = "";
      try {
        found = await api.getDevices();
      } catch (err) {
        why = err instanceof BoxError ? t[err.code] : t.devicesFailed;
      }
      if (gone || from !== getConnection()) return;
      setDevices(found);
      setFailed(why);
    })();
    return () => {
      gone = true;
    };
  }, [paired, t]);

  const waiting = new Set(
    pending.filter((p) => p.action === "device.revoke").map((p) => p.params.device_id)
  );
  const revoke = async (device: DeviceSummary) => {
    setAsking(true);
    await onRevoke(device);
    setAsking(false);
  };
  const day = (text: string) => {
    const date = new Date(text);
    return Number.isNaN(date.getTime())
      ? "—"
      : date.toLocaleDateString(lang === "pt" ? "pt-PT" : "en-GB");
  };
  return (
    <section
      aria-label={t.devicesTitle}
      className="p-5 rounded-2xl bg-slate-900/80 border border-slate-800 space-y-4"
    >
      <h2 className="font-semibold flex items-center gap-2">
        <Monitor aria-hidden className="w-4 h-4 text-emerald-400" />
        {t.devicesTitle}
      </h2>
      <p className="text-xs text-slate-400">{t.devicesDesc}</p>
      {devices === null ? (
        <p role="status" className={`text-xs ${failed ? "text-rose-300" : "text-slate-400"}`}>
          {failed || t.devicesLoading}
        </p>
      ) : (
        <ul className="space-y-2">
          {devices.map((device) => (
            <li
              key={device.id}
              className="p-3 rounded-xl bg-slate-950/60 border border-slate-800 flex items-center justify-between gap-4 text-xs"
            >
              <div className="min-w-0">
                <div className="font-medium text-slate-100 break-all">
                  {device.label}
                  {device.current && (
                    <span className="ml-2 px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-300">
                      {t.deviceCurrent}
                    </span>
                  )}
                </div>
                <div className="mt-0.5 text-slate-400 break-all">
                  <span className="font-mono">{device.fingerprint}</span> ·{" "}
                  <span className="font-mono">{device.id}</span> ·{" "}
                  {t.devicePaired.replace("{day}", day(device.paired_at))}
                </div>
              </div>
              {devices.length > 1 && !device.current && (
                <button
                  onClick={() => void revoke(device)}
                  disabled={asking || waiting.has(device.id)}
                  aria-label={`${t.deviceRevoke}: ${device.label} (${device.fingerprint})`}
                  className="shrink-0 px-3 py-1.5 rounded-xl bg-rose-500/15 hover:bg-rose-500/25 text-rose-200 disabled:opacity-40"
                >
                  {waiting.has(device.id) ? t.deviceWaiting : t.deviceRevoke}
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
      {devices?.length === 1 && <p className="text-xs text-slate-400">{t.deviceOnly}</p>}
    </section>
  );
}
