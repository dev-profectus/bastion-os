import type { Retention } from "./types";

/** The same limits as bastion-core, bastion-agent and bastion-backup.sh. */
export const RETENTION_LIMITS = {
  keep_daily: [3, 30],
  keep_weekly: [1, 12],
  keep_monthly: [1, 12],
} as const;

export const KEEPS = Object.keys(RETENTION_LIMITS) as (keyof Retention)[];

export const isKept = (name: keyof Retention, value: unknown): value is number => {
  const [low, high] = RETENTION_LIMITS[name];
  return Number.isInteger(value) && (value as number) >= low && (value as number) <= high;
};

/** Exactly the three numbers, each within its limits, or null. */
export function retentionOf(said: unknown): Retention | null {
  if (typeof said !== "object" || said === null) return null;
  const values = said as Record<string, unknown>;
  const whole = Object.keys(values).length === KEEPS.length;
  return whole && KEEPS.every((name) => isKept(name, values[name]))
    ? (values as unknown as Retention)
    : null;
}
