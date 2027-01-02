import type { DiskHealth, HardwareSnapshot } from "./types";

export interface DiskUse {
  used: number;
  size: number;
  percent: number;
}

const GB = 1024 ** 3;
const isSize = (value: unknown): value is number => Number.isSafeInteger(value) && Number(value) >= 0;

/** A size in the units of the rest of the page, or nothing for what is not a size. */
export function sizeText(bytes: unknown): string | null {
  if (!isSize(bytes)) return null;
  return bytes < GB ? `${Math.ceil(bytes / 1024 ** 2)} MB` : `${(bytes / GB).toFixed(1)} GB`;
}

/** How full the USB drive of the backups is, in GB, or nothing when there is none or nobody knows. */
export function usbUse(hardware: HardwareSnapshot): DiskUse | null {
  const { usb_backup_connected, usb_backup_used_bytes: used, usb_backup_free_bytes: free } = hardware;
  if (usb_backup_connected !== true || !isSize(used) || !isSize(free) || used + free === 0) return null;
  const size = used + free;
  return { used: used / GB, size: size / GB, percent: Math.round((used / size) * 100) };
}

/**
 * The disk with the least room: the one that the alerts of the box are about.
 * One without readings that make sense is left out.
 */
export function fullestDisk(disks: DiskHealth[]): DiskUse | null {
  const known = disks.flatMap(({ used_gb: used, free_gb: free, size_gb: size }) => {
    // Linux keeps a part of the disk for root, so it is full for the apps before it is 100% used.
    const room = typeof free === "number" ? used + free : size;
    const percent = Math.round((used / room) * 100);
    return typeof used === "number" && percent >= 0 && percent <= 100 ? [{ used, size, percent }] : [];
  });
  return known.sort((a, b) => b.percent - a.percent)[0] ?? null;
}
