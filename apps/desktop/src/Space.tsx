import { sizeText, usbUse } from "./disk";
import type { copy } from "./i18n";
import type { AppRuntimeState, HardwareSnapshot } from "./types";

type Copy = (typeof copy)["pt"];

/** What the files of an app take on the disk of the box, when the box says it. */
export function AppSpace({ t, app }: { t: Copy; app: AppRuntimeState | undefined }) {
  const size = sizeText(app?.disk_bytes);
  return size ? (
    <p className="text-xs text-slate-400" data-testid={`space-${app?.id}`}>
      {t.appSpace}: <span className="text-slate-200">{size}</span>
    </p>
  ) : null;
}

/** How full the drive of the backups is. The colours change where the alerts of the box do. */
export function UsbSpace({ t, hardware }: { t: Copy; hardware: HardwareSnapshot }) {
  const use = usbUse(hardware);
  if (!use) return null;
  const { used, size, percent } = use;
  const full = (used / size) * 100; // as the box has it: 85.4% is shown as 85%, and is an alert
  const colour = full > 95 ? "bg-rose-400" : full > 85 ? "bg-amber-400" : "bg-emerald-400";
  return (
    <div className="space-y-1 text-xs text-slate-400" data-testid="usb-space">
      <div>
        {t.usbSpace}: {used.toFixed(0)}/{size.toFixed(0)} GB ({percent}%)
      </div>
      <div
        role="meter"
        aria-label={t.usbSpace}
        aria-valuenow={percent}
        aria-valuemin={0}
        aria-valuemax={100}
        className="w-full h-2 rounded-full bg-slate-950 overflow-hidden"
      >
        <div className={`h-full ${colour}`} style={{ width: `${percent}%` }} />
      </div>
    </div>
  );
}
