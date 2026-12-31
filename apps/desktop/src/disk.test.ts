import { expect, test } from "vitest";
import { fullestDisk } from "./disk";
import type { DiskHealth } from "./types";

const disk = (over: Partial<Record<keyof DiskHealth, unknown>>) =>
  ({ slot: "", model: "", size_gb: 100, used_gb: 10, temp_c: null, smart_status: "", ...over }) as DiskHealth;

test("the disk that is shown is the one that is about to fill up", () => {
  const apps = disk({ size_gb: 200, used_gb: 180, free_gb: 10 });
  expect(fullestDisk([disk({ free_gb: 85 }), apps])).toEqual({ used: 180, size: 200, percent: 95 });
  expect(fullestDisk([apps, disk({ free_gb: 85 })])?.size).toBe(200);
});

test("an older box does not say what is free, and the size stands for it", () => {
  expect(fullestDisk([disk({ used_gb: 42 })])).toEqual({ used: 42, size: 100, percent: 42 });
  expect(fullestDisk([disk({ used_gb: 42, free_gb: null })])?.percent).toBe(42);
});

test.each([
  ["no disk", []],
  ["nothing at all in it", [disk({ used_gb: 0, free_gb: 0 })]],
  ["no figure", [disk({ used_gb: null })]],
  ["less than nothing", [disk({ used_gb: -5 })]],
  ["more than there is", [disk({ used_gb: 500 })]],
])("a reading that cannot be true is not shown: %s", (_, disks) => {
  expect(fullestDisk(disks)).toBeNull();
});
