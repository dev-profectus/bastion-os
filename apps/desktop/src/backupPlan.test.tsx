import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import App from "./App";
import type { BackupState } from "./types";

const managed: Partial<BackupState> = {
  target: "usb",
  last_target: "usb",
  last_run: { finished_at: "2026-12-30T02:10:00Z", outcome: "ok", scheduled: true },
  running: false,
  overdue: false,
  automatic: true,
  last_verify_status: "ok",
};

const stateWith = (backup: Partial<BackupState>, telemetry: string) => ({
  version: "1.10.1",
  mode: "live",
  telemetry,
  box_name: "Bastion Casa",
  box_fingerprint: "SHA256:TEST",
  language: "pt",
  paired: true,
  wizard_completed: true,
  emergency_kit_printed: true,
  recovery_kit: null,
  recovery_kit_saved: true,
  paired_devices: [],
  hardware: {
    profile: "",
    cpu_percent: null,
    cpu_temp_c: null,
    ram_total_mb: null,
    ram_used_mb: null,
    ollama_loaded: false,
    ollama_model: "",
    raid_status: "UNKNOWN",
    disks: [],
    usb_backup_connected: true,
    usb_backup_label: null,
  },
  apps: {},
  backup: {
    last_snapshot_at: "2026-12-30T12:10:00Z",
    last_status: "healthy",
    encrypted_aes256: true,
    snapshots_count: 3,
    ...backup,
  },
  pending_actions: [],
  alerts: [],
});

/** Draws the box; `box.backup` and `box.down` change what it answers from then on. */
async function show(backup: Partial<BackupState>, telemetry = "live") {
  const box = { backup, down: false, asked: 0, proposed: [] as unknown[], refuse: "" };
  vi.stubGlobal(
    "fetch",
    vi.fn((url: string, init?: RequestInit) => {
      const answer = (body: unknown, status = 200) =>
        Promise.resolve(new Response(JSON.stringify(body), { status }));
      if (url.endsWith("/api/state")) {
        box.asked += 1;
        if (box.down) return Promise.reject(new Error("unreachable"));
        return answer(stateWith(box.backup, telemetry));
      }
      if (url.endsWith("/api/audit")) return answer({ chain_valid: true, count: 0, events: [] });
      if (url.endsWith("/api/actions/propose")) {
        const { action, params } = JSON.parse(String(init?.body));
        box.proposed.push({ action, params });
        if (box.refuse) return answer({ detail: box.refuse }, 400);
      }
      if (url.endsWith("/approve")) throw new Error("nothing is approved by itself");
      return answer({});
    })
  );
  render(<App />);
  await screen.findByText("Cópias de Segurança Encriptadas");
  return box;
}

const button = (name: string) => screen.getByRole("button", { name }) as HTMLButtonElement;
const fine = "Tudo a funcionar sem problemas";
const attention = "A tua caixa precisa de atenção";

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

test("a box that backs up every night says so and is fine", async () => {
  await show(managed);
  expect(screen.getByTestId("backup-automatic").textContent).toBe(
    "Cópias automáticas: todas as noites"
  );
  expect(screen.getByTestId("last-backup").textContent).toMatch(/30\/12.* · Disco USB$/);
  expect(screen.queryByTestId("backup-problem")).toBeNull();
  expect(screen.getByText(fine)).toBeTruthy();
});

test.each([
  ["unplugged", /falhou\. O disco USB não estava ligado/],
  ["full", /falhou\. Não havia espaço/],
  ["unreadable", /falhou\. As cópias que lá estão não abrem.*Não as apagues/],
  ["app", /falhou\. .*um dos serviços/],
  ["incomplete", /falhou\. .*ficou incompleta/],
  ["timeout", /falhou\. Demorou demasiado/],
  ["error", /falhou\. Não foi concluída/],
  ["something new", /falhou\. Não foi concluída/],
])("a backup that failed is not hidden by the good one before it: %s", async (outcome, text) => {
  const last_run = { ...managed.last_run!, outcome: outcome as "error" };
  await show({ ...managed, last_run, overdue: true });
  expect(screen.getByTestId("backup-problem").textContent).toMatch(text);
  expect(screen.getByText(attention)).toBeTruthy();
});

test("an old backup is a problem even if it went well", async () => {
  await show({ ...managed, overdue: true });
  expect(screen.getByTestId("backup-problem").textContent).toMatch(/mais de 7 dias/);
  expect(screen.getByText(attention)).toBeTruthy();
});

test.each(["cloud", "none"] as const)("without a real place (%s) one has to be chosen", async (target) => {
  const box = await show({ ...managed, target, automatic: false });
  expect(screen.getByTestId("backup-problem").textContent).toMatch(/Escolhe para onde vão/);
  expect(button("Fazer Cópia Agora").disabled).toBe(true);
  expect(button("Ligar Cópias Automáticas").disabled).toBe(true);

  fireEvent.click(button("Passar para o Disco USB"));
  fireEvent.click(button("Passar para o Disco da Caixa"));
  await waitFor(() =>
    expect(box.proposed).toEqual([
      { action: "backup.change_target", params: { target: "usb" } },
      { action: "backup.change_target", params: { target: "local" } },
    ])
  );
});

test.each([
  [true, "Desligar Cópias Automáticas"],
  [false, "Ligar Cópias Automáticas"],
])("the switch only proposes the change (now %s)", async (automatic, name) => {
  const box = await show({ ...managed, automatic });
  fireEvent.click(button(name));
  await waitFor(() =>
    expect(box.proposed).toEqual([{ action: "backup.schedule", params: { enabled: !automatic } }])
  );
  // It is the box that says whether they are on, not the click.
  expect(button(name)).toBeTruthy();
});

test("backups on the disk of the box come with what they are not good for", async () => {
  await show({ ...managed, target: "local" });
  expect(screen.getByText(/perdem-se se o disco avariar/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Passar para o Disco da Caixa" })).toBeNull();
  expect(button("Passar para o Disco USB")).toBeTruthy();
});

test("a second backup cannot be asked for while one runs, and the old failure waits", async () => {
  const last_run = { ...managed.last_run!, outcome: "full" as const };
  await show({ ...managed, last_run, running: true });
  expect(button("A copiar…").disabled).toBe(true);
  expect(screen.queryByTestId("backup-problem")).toBeNull();
});

test("a box that cannot say whether they are on has no switch", async () => {
  await show({ ...managed, automatic: null });
  expect(screen.queryByTestId("backup-automatic")).toBeNull();
  expect(screen.queryByRole("button", { name: /Cópias Automáticas/ })).toBeNull();
});

test("an older box keeps working as before", async () => {
  const box = await show({ target: "cloud", last_verify_status: "ok" });
  expect(screen.queryByTestId("backup-problem")).toBeNull();
  expect(screen.queryByRole("button", { name: /Passar para|Automáticas/ })).toBeNull();
  fireEvent.click(button("Fazer Cópia Agora"));
  await waitFor(() => expect(box.proposed).toEqual([{ action: "backup.run_now", params: {} }]));
});

test("a box that has not reported yet is not said to have a problem", async () => {
  await show({ ...managed, overdue: true }, "waiting");
  expect(screen.queryByTestId("backup-problem")).toBeNull();
});

test("an app left open finds out about the night, sooner while a backup runs", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  const box = await show(managed);
  const before = box.asked;
  await act(() => vi.advanceTimersByTimeAsync(50_000));
  expect(box.asked).toBe(before);
  box.backup = { ...managed, running: true };
  await act(() => vi.advanceTimersByTimeAsync(11_000));
  expect(await screen.findByText("A copiar…")).toBeTruthy();
  box.backup = { ...managed, last_run: { ...managed.last_run!, outcome: "unplugged" } };
  await act(() => vi.advanceTimersByTimeAsync(16_000));
  expect((await screen.findByTestId("backup-problem")).textContent).toMatch(/não estava ligado/);
});

test("looking again by itself does not wipe what the owner has to read", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  const box = await show(managed);
  box.refuse = "Too many proposals";
  fireEvent.click(button("Fazer Cópia Agora"));
  await screen.findByText(/Too many proposals/);
  await act(() => vi.advanceTimersByTimeAsync(61_000));
  expect(screen.getByText(/Too many proposals/)).toBeTruthy();

  // What it found out by itself goes away by itself.
  box.down = true;
  await act(() => vi.advanceTimersByTimeAsync(61_000));
  expect(screen.queryByText(/Too many proposals/)).toBeNull();
  expect(screen.getByText(/unreachable/)).toBeTruthy();
  box.down = false;
  await act(() => vi.advanceTimersByTimeAsync(61_000));
  expect(screen.queryByText(/unreachable/)).toBeNull();
});
