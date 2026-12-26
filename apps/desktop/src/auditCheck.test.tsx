import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { AuditCheck } from "./AuditCheck";
import { copy } from "./i18n";

function answer(body: unknown, status = 200) {
  const fetch = vi.fn((_url: string) =>
    Promise.resolve(new Response(JSON.stringify(body), { status }))
  );
  vi.stubGlobal("fetch", fetch);
  return fetch;
}

async function verify() {
  render(<AuditCheck t={copy.pt} />);
  fireEvent.click(screen.getByRole("button", { name: /Verificar cadeia/ }));
  return (await screen.findByRole("status")).textContent;
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test("an intact chain shows how many events and the latest hash", async () => {
  const fetch = answer({
    valid: true,
    entries_checked: 12,
    broken_at: null,
    head_hash: "a".repeat(64),
    total_entries: 12,
  });
  expect(await verify()).toBe("Cadeia íntegra: 12 eventos, último hash aaaaaaaaaaaa.");
  expect(fetch.mock.calls[0][0]).toMatch(/\/api\/audit\/verify$/);
});

test("a broken chain names the first bad event and the total", async () => {
  answer({ valid: false, entries_checked: 3, broken_at: 3, head_hash: null, total_entries: 9 });
  expect(await verify()).toBe("Cadeia quebrada no evento #3 (de 9).");
});

test("an older box without the total still gets a clear answer", async () => {
  answer({ valid: false, entries_checked: 3, broken_at: 3, head_hash: null });
  expect(await verify()).toBe("Cadeia quebrada no evento #3 (de 3).");
});

test.each([
  [{ detail: "boom" }, 500],
  [{}, 200],
  [{ valid: "true" }, 200],
])("an answer that is not a verdict is never shown as intact (%j)", async (body, status) => {
  answer(body, status);
  expect(await verify()).toBe("Não foi possível verificar a cadeia.");
});
