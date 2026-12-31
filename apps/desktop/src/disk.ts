import type { DiskHealth } from "./types";

export interface DiskUse {
  used: number;
  size: number;
  percent: number;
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
