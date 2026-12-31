import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { connect } from "./api";
import { DiagnosticsExport } from "./DiagnosticsExport";
import { copy } from "./i18n";

const REPORT = "# BastionOS diagnostics\n";
const HERE = "http://127.0.0.1:8420";

function box(status = 200) {
  const fetch = vi.fn((_url: string) => Promise.resolve(new Response(REPORT, { status })));
  vi.stubGlobal("fetch", fetch);
  return fetch;
}

async function save(name: RegExp) {
  render(<DiagnosticsExport t={copy.pt} />);
  fireEvent.click(screen.getByRole("button", { name }));
  return (await screen.findByRole("status")).textContent;
}

beforeEach(() => connect(HERE));
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

test.each([
  [/Markdown/, "md"],
  [/JSON/, "json"],
])("in the app the native side saves what the box wrote (%s)", async (name, format) => {
  const fetch = box();
  const invoke = vi.fn((_command: string, _args: { bytes: number[]; format: string }) =>
    Promise.resolve(`C:\\Downloads\\$&.${format}`)
  );
  vi.stubGlobal("__TAURI_INTERNALS__", { invoke });

  expect(await save(name)).toBe(`Guardado em C:\\Downloads\\$&.${format}`);

  expect(fetch.mock.calls.map(([url]) => url)).toEqual([
    `${HERE}/api/diagnostics?format=${format}`,
  ]);
  expect(invoke).toHaveBeenCalledTimes(1);
  const [command, args] = invoke.mock.calls[0];
  expect(command).toBe("save_diagnostics");
  expect(args.format).toBe(format);
  expect(new TextDecoder().decode(new Uint8Array(args.bytes))).toBe(REPORT);
});

test("in the browser demo it is a download", async () => {
  box();
  const names: string[] = [];
  vi.stubGlobal("URL", Object.assign(URL, { createObjectURL: () => "blob:x", revokeObjectURL() {} }));
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
    names.push(this.download);
  });

  expect(await save(/Markdown/)).toBe("Diagnóstico descarregado.");
  expect(names).toEqual(["BastionOS-diagnostics.md"]);
});

test.each([
  [404, /atualiza-a primeiro/],
  [429, /Espera um minuto/],
  [500, /Não foi possível/],
])("an answer with %i saves nothing and says what to do", async (status, text) => {
  box(status);
  const invoke = vi.fn();
  vi.stubGlobal("__TAURI_INTERNALS__", { invoke });

  expect(await save(/JSON/)).toMatch(text);
  expect(invoke).not.toHaveBeenCalled();
});

test("a disk that takes nothing is not announced as saved", async () => {
  box();
  vi.stubGlobal("__TAURI_INTERNALS__", { invoke: () => Promise.reject("no space left") });
  expect(await save(/Markdown/)).toMatch(/Não foi possível/);
});
