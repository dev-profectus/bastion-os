import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { knownAction } from "./actions";
import { copy } from "./i18n";
import { Restores } from "./Restores";
import type { ActionProposal, BackupState } from "./types";

const t = copy.pt;
const ID = "0a1b2c3d";
const stored = (over = {}) => ({
  id: ID,
  taken_at: "2026-01-02T02:04:05Z",
  tags: [],
  apps: ["nextcloud", "vaultwarden"],
  restored: false,
  ...over,
});
const answer = (body: unknown, status = 200) =>
  Promise.resolve(new Response(JSON.stringify(body), { status }));
const waiting = (params: Record<string, unknown>) =>
  ({ id: "act-1", action: "backup.restore", params }) as unknown as ActionProposal;

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

function page(backup: object, pending: ActionProposal[] = [], onPropose = vi.fn()) {
  return {
    onPropose,
    element: (
      <Restores
        t={t}
        backup={{ restoring: false, last_restore: null, ...backup } as BackupState}
        pending={pending}
        names={{ nextcloud: "Ficheiros", vaultwarden: "Cofre" }}
        when={(iso) => `dia ${iso?.slice(0, 10)}`}
        onPropose={onPropose}
      />
    ),
  };
}

const open = () => {
  const details = document.querySelector("details")!;
  details.open = true;
  fireEvent(details, new Event("toggle"));
};

async function list(body: unknown, status = 200, pending: ActionProposal[] = []) {
  const asked = vi.fn(() => answer(body, status));
  vi.stubGlobal("fetch", asked);
  const { element, onPropose } = page({}, pending);
  const { rerender } = render(element);
  expect(asked).not.toHaveBeenCalled(); // a real box wants a signature for it
  open();
  await waitFor(() => expect(asked).toHaveBeenCalled());
  await waitFor(() => expect(screen.queryByText(t.restoreLoading)).toBeNull());
  return { onPropose, asked, rerender };
}

test("a restore that another computer asked for brings the list again", async () => {
  const { asked, rerender } = await list({ status: "ok", snapshots: [stored()] });
  expect(asked).toHaveBeenCalledTimes(1);
  rerender(page({}).element);
  expect(asked).toHaveBeenCalledTimes(1);
  asked.mockImplementation(() => answer({ status: "ok", snapshots: [stored({ restored: true })] }));
  // It began and ended between two looks at the box, so nothing here was ever "restoring".
  const last_restore = { finished_at: "2026-01-03T00:00:00Z", outcome: "ok" };
  rerender(page({ last_restore }).element);
  expect(await screen.findByText(t.restoreThere)).toBeTruthy();
  expect(screen.queryByRole("button")).toBeNull();
});

test("a box up to 1.15.0 has no list", () => {
  const { container } = render(page({ restoring: undefined }).element);
  expect(container.innerHTML).toBe("");
});

test("a backup is only asked for, by its id", async () => {
  const { onPropose } = await list({ status: "ok", snapshots: [stored()] });
  const [only] = screen.getAllByRole("listitem");
  expect(only.textContent).toContain("dia 2026-01-02");
  expect(only.textContent).toContain(ID);
  expect(only.textContent).toContain("Ficheiros, Cofre");
  expect(screen.getByText("/srv/bastion/restores")).toBeTruthy();
  fireEvent.click(within(only).getByRole("button", { name: `Restaurar à Parte: dia 2026-01-02 (${ID})` }));
  expect(onPropose.mock.calls).toEqual([["backup.restore", { snapshot: ID }]]);
});

test("what is not whole, not known, there already or waiting is said", async () => {
  const snapshots = [
    stored({ tags: ["incomplete"] }),
    stored({ id: "abcdef01", apps: null }),
    stored({ id: "abcdef02", restored: true, apps: ["something-new"] }),
    stored({ id: "abcdef03", apps: [] }),
  ];
  await list({ status: "ok", snapshots }, 200, [waiting({ snapshot: ID })]);
  const [broken, old, there, empty] = screen.getAllByRole("listitem");
  expect(broken.textContent).toContain(t.restoreIncomplete);
  const button = within(broken).getByRole("button") as HTMLButtonElement;
  expect([button.textContent, button.disabled]).toEqual([t.restoreWaiting, true]);
  expect(old.textContent).toContain(t.restoreUnknownApps);
  expect(within(there).queryByRole("button")).toBeNull();
  expect(there.textContent).toContain(t.restoreThere);
  expect(there.textContent).not.toContain("something-new");
  expect(empty.textContent).toContain(t.restoreNoApps);
});

test("what is not a backup is left out", async () => {
  const bad = ["../../..", "latest", `${ID}\n`, "0A1B2C3D", 7, null].map((id) => stored({ id }));
  const snapshots = [...bad, null, 5, stored({ taken_at: 1 }), stored({ tags: "x" }), stored({ apps: "x" })];
  await list({ status: "ok", snapshots });
  expect(screen.getAllByRole("listitem")).toHaveLength(1);
});

test.each([
  [200, { status: "none", snapshots: [] }, t.restoreNone],
  [200, { status: "unlisted", snapshots: [] }, t.restoreUnlisted],
  [200, { status: "unavailable", snapshots: [] }, t.restoreUnavailable],
  [200, { status: "something new", snapshots: [] }, t.restoreUnavailable],
  [200, {}, t.restoreFailed],
  [404, {}, t.noBackupList],
  [403, { detail: "Only a paired computer" }, t.notPaired],
  [429, {}, t.restoreFailed],
])("an answer of %i %o is put in words", async (status, body, words) => {
  await list(body, status);
  expect(screen.getByRole("status").textContent).toBe(words);
});

test("it asks again when a restore ends, and not for anything else", async () => {
  const { asked, rerender } = await list({ status: "ok", snapshots: [stored()] });
  rerender(page({ running: true }).element);
  expect(asked).toHaveBeenCalledTimes(1);
  rerender(page({ restoring: true }).element);
  expect(screen.getByTestId("last-restore").textContent).toContain(t.restoring);
  await waitFor(() => expect(asked).toHaveBeenCalledTimes(2));
  expect((screen.getByRole("button") as HTMLButtonElement).disabled).toBe(true);
  rerender(page({ restoring: false }).element);
  await waitFor(() => expect(asked).toHaveBeenCalledTimes(3));
});

test.each([
  ["ok", "feito"],
  ["missing", "essa cópia já não existe"],
  ["something new", "não concluído"],
])("the last one ended as %s", (outcome, words) => {
  render(page({ last_restore: { finished_at: "2026-01-02T00:00:00Z", outcome } }).element);
  expect(screen.getByTestId("last-restore").textContent).toBe(
    `Último restauro: dia 2026-01-02 · ${words}`
  );
});

test("the card names the backup that is signed, and nothing else can be signed", () => {
  expect(knownAction("backup.restore", {})?.pt).toBe(
    "Restaurar a cópia mais recente para uma pasta à parte"
  );
  expect(knownAction("backup.restore", { snapshot: ID })).toMatchObject({
    tier: "red",
    pt: `Restaurar a cópia ${ID} para uma pasta à parte`,
    en: `Restore backup ${ID} to a separate folder`,
  });
  for (const bad of ["latest", "../x", `${ID}\n`, 1, null, [ID]])
    expect(knownAction("backup.restore", { snapshot: bad })).toBeNull();
  expect(knownAction("backup.restore", { snapshot: ID, target: "/" })).toBeNull();
  expect(knownAction("backup.restore", { target: "/" })).toBeNull();
});
