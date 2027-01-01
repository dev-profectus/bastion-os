import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { connect, saveAudit } from "./api";
import { AuditExport } from "./AuditExport";
import { copy } from "./i18n";

const HERE = "http://127.0.0.1:8420";
const LOG = "seq,timestamp\r\n1,2027\r\n";

beforeEach(() => connect(HERE));
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

async function save(name: RegExp, status = 200) {
  const fetch = vi.fn((_url: string) => Promise.resolve(new Response(LOG, { status })));
  vi.stubGlobal("fetch", fetch);
  render(<AuditExport t={copy.pt} />);
  fireEvent.click(screen.getByRole("button", { name }));
  return { text: (await screen.findByRole("status")).textContent, fetch };
}

test.each([
  [/CSV/, "csv"],
  [/JSON/, "json"],
])("it is saved as the box wrote it, under a name of ours (%s)", async (name, format) => {
  const names: string[] = [];
  const blobs: Blob[] = [];
  const createObjectURL = (blob: Blob) => (blobs.push(blob), "blob:x");
  vi.stubGlobal("URL", Object.assign(URL, { createObjectURL, revokeObjectURL() {} }));
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
    names.push(this.download);
  });
  const { text, fetch } = await save(name);
  expect(text).toBe(copy.pt.exportDownloaded);
  expect(fetch.mock.calls.map(([url]) => url)).toEqual([`${HERE}/api/audit/export?format=${format}`]);
  expect(names).toEqual([`BastionOS-audit.${format}`]);
  expect(blobs[0].size).toBe(LOG.length);
});

test.each([
  [403, copy.pt.notPaired],
  [429, copy.pt.exportFailed],
  [500, copy.pt.exportFailed],
])("an answer with %i saves nothing and says why", async (status, text) => {
  const click = vi.spyOn(HTMLAnchorElement.prototype, "click");
  expect((await save(/CSV/, status)).text).toBe(text);
  expect(click).not.toHaveBeenCalled();
});

test("the native side gets every byte, in a form that a long log does not choke", async () => {
  const invoke = vi.fn(async () => "C:\\Downloads\\BastionOS-audit.csv");
  vi.stubGlobal("__TAURI_INTERNALS__", { invoke });
  expect(await saveAudit(new Uint8Array([0, 10, 255]), "csv")).toContain("BastionOS-audit.csv");
  expect(invoke.mock.calls[0].slice(0, 2)).toEqual(["save_audit", { hex: "000aff", format: "csv" }]);
});
