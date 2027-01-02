import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import App from "./App";
import type { ActionProposal, AppRuntimeState, BackupState } from "./types";

const vault = (over: Partial<AppRuntimeState> = {}): AppRuntimeState => ({
  id: "vaultwarden",
  enabled: false,
  status: "stopped",
  version: "1.38.0",
  ram_mb: 0,
  auto_heal_attempts: 0,
  needs_attention: false,
  extra: {},
  ...over,
});

const stateWith = (over: {
  backup?: Partial<BackupState>;
  apps?: Record<string, AppRuntimeState>;
  pending?: ActionProposal[];
  telemetry?: "live" | "waiting";
}) => ({
  version: "1.9.0",
  mode: "live",
  telemetry: over.telemetry ?? "live",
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
    usb_backup_connected: false,
    usb_backup_label: null,
  },
  apps: over.apps ?? {},
  backup: {
    target: "local",
    last_snapshot_at: "2026-12-27T09:00:00Z",
    last_status: "healthy",
    encrypted_aes256: true,
    snapshots_count: 3,
    ...over.backup,
  },
  pending_actions: over.pending ?? [],
  alerts: [],
});

async function show(over: Parameters<typeof stateWith>[0], approved = "approved") {
  const fetchMock = vi.fn((url: string, _init?: RequestInit) => {
    const body = url.endsWith("/api/state")
      ? stateWith(over)
      : url.endsWith("/api/audit")
        ? { chain_valid: true, count: 0, events: [] }
        : url.endsWith("/approve")
          ? { status: approved }
          : {};
    return Promise.resolve(new Response(JSON.stringify(body), { status: 200 }));
  });
  vi.stubGlobal("fetch", fetchMock);
  render(<App />);
  await screen.findByText("Cópias de Segurança Encriptadas");
  return fetchMock;
}

const proposed = (fetchMock: Awaited<ReturnType<typeof show>>) =>
  fetchMock.mock.calls
    .filter(([url]) => url.endsWith("/api/actions/propose"))
    .map(([, init]) => JSON.parse(String(init?.body)))
    .map(({ action, params }) => ({ action, params }));

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test.each([
  ["ok", /27\/12\/(20)?26.*ok$/, "Tudo a funcionar sem problemas"],
  ["damaged", /27\/12\/(20)?26.*dados estragados$/, "A tua caixa precisa de atenção"],
  ["error", /27\/12\/(20)?26.*não concluída$/, "A tua caixa precisa de atenção"],
] as const)("a check that ended %s shows its result and its date", async (result, text, header) => {
  await show({
    backup: { last_verify_status: result, last_verified_at: "2026-12-27T12:00:00Z" },
  });

  expect(screen.getByTestId("last-verify").textContent).toMatch(text);
  expect(screen.getByText(header)).toBeTruthy();
});

test.each([
  ["never checked", { last_verify_status: "never" }, /nunca foram verificadas/],
  ["there is none", { last_verify_status: "never", snapshots_count: 0 }, /não há nenhuma cópia/],
  ["not completed", { last_verify_status: "error" }, /não se sabe se as cópias estão boas/],
  ["damaged", { last_verify_status: "damaged" }, /Não apagues os originais/],
  // Checking again does not make the damaged ones good.
  ["damaged", { last_verify_status: "damaged", verify_running: true }, /Não apagues os originais/],
] as const)("backups that are not known to be good are warned about: %s", async (_why, backup, text) => {
  await show({ backup });
  expect(screen.getByTestId("backup-warning").textContent).toMatch(text);
});

test.each([
  ["they are good", { last_verify_status: "ok" }],
  ["the first check is running", { last_verify_status: "never", verify_running: true }],
  ["it is being tried again", { last_verify_status: "error", verify_running: true }],
  ["the box is too old to check", {}],
] as const)("there is no warning when %s", async (_when, backup) => {
  await show({ backup });
  expect(screen.queryByTestId("backup-warning")).toBeNull();
  expect(screen.getByText("Tudo a funcionar sem problemas")).toBeTruthy();
});

test("a box that has not reported yet is not said to have no backups", async () => {
  await show({ backup: { last_verify_status: "never", snapshots_count: 0 }, telemetry: "waiting" });
  expect(screen.queryByTestId("backup-warning")).toBeNull();
});

test("the last checks are listed in the order of the box, with the weekly ones marked", async () => {
  await show({
    backup: {
      last_verify_status: "ok",
      last_verified_at: "2026-12-27T04:10:00Z",
      verify_history: [
        { finished_at: "2026-12-27T12:00:00Z", outcome: "ok", scheduled: true },
        { finished_at: "2026-12-20T12:00:00Z", outcome: "unavailable", scheduled: true },
        { finished_at: "2026-12-19T12:00:00Z", outcome: "timeout", scheduled: false },
        { finished_at: "2026-12-18T12:00:00Z", outcome: "new" as "error", scheduled: false },
      ],
    },
  });

  expect(screen.getByText("Verificações anteriores (4)")).toBeTruthy();
  const list = screen.getAllByRole("listitem", { hidden: true }).map((item) => item.textContent);
  expect(list).toEqual([
    expect.stringMatching(/^27\/12.* · ok · semanal$/),
    expect.stringMatching(/^20\/12.* · sem acesso às cópias · semanal$/),
    expect.stringMatching(/^19\/12.* · demorou demasiado$/),
    expect.stringMatching(/^18\/12.* · não concluída$/),
  ]);
});

test("the button only proposes the check, which still has to be approved", async () => {
  const fetchMock = await show({ backup: { last_verify_status: "never" } });
  expect(screen.getByTestId("last-verify").textContent).toBe("Última verificação: nunca");

  fireEvent.click(screen.getByRole("button", { name: "Verificar Cópias" }));

  await waitFor(() => expect(proposed(fetchMock)).toEqual([{ action: "backup.verify", params: {} }]));
  expect(fetchMock.mock.calls.some(([url]) => url.endsWith("/approve"))).toBe(false);
});

test.each([
  ["while one is running", { last_verify_status: "ok", verify_running: true }],
  ["without any backup", { last_verify_status: "never", snapshots_count: 0 }],
] as const)("no check can be asked for %s", async (_when, backup) => {
  await show({ backup });
  const button = screen.getByRole("button", { name: "Verificar Cópias" }) as HTMLButtonElement;
  expect(button.disabled).toBe(true);
});

test("a running check says so instead of repeating the last result", async () => {
  await show({ backup: { last_verify_status: "ok", verify_running: true } });
  expect(screen.getByTestId("last-verify").textContent).toBe("Última verificação: a verificar…");
});

test("a box that does not know the check or the optional apps is not offered them", async () => {
  await show({});
  expect(screen.queryByRole("button", { name: "Verificar Cópias" })).toBeNull();
  expect(screen.queryByRole("button", { name: /Ativar Cofre/ })).toBeNull();
  expect(screen.getByText(/ainda não tem o cofre/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Instalar" })).toBeNull();
  expect(screen.getByText(/ainda não tem o monitor/)).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Instalar Sincronização" })).toBeNull();
  expect(screen.getByText(/ainda não tem a sincronização/)).toBeTruthy();
});

test.each([
  ["approved", /^Enviado para a caixa: Verificar/],
  ["executed", /^Executado: Verificar/],
  ["failed", /^Terminou com problemas: Verificar/],
])("an approval answered with %s is not announced as more than that", async (status, text) => {
  const pending = {
    id: "act-1",
    action: "backup.verify",
    tier: "yellow",
    status: "pending",
    params: {},
  } as ActionProposal;
  await show({ pending: [pending] }, status);

  const confirm = screen.getByRole("button", { name: "Confirmar (1 Clique)" }) as HTMLButtonElement;
  await waitFor(() => expect(confirm.disabled).toBe(false), { timeout: 3000 });
  fireEvent.click(confirm);

  expect(await screen.findByText(text)).toBeTruthy();
});

test("the vault is turned on, restarted and turned off through proposals", async () => {
  const off = await show({ apps: { vaultwarden: vault() } });
  expect(screen.queryByRole("button", { name: "Reiniciar" })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Ativar Cofre" }));
  const params = { app_id: "vaultwarden" };
  await waitFor(() => expect(proposed(off)).toEqual([{ action: "app.enable", params }]));
  cleanup();

  const on = await show({ apps: { vaultwarden: vault({ enabled: true, status: "running" }) } });
  expect(screen.getByText(/não aceita registos novos/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Reiniciar" }));
  fireEvent.click(screen.getByRole("button", { name: "Desativar Cofre" }));
  await waitFor(() =>
    expect(proposed(on)).toEqual([
      { action: "app.restart", params },
      { action: "app.disable", params },
    ])
  );
});

test.each([
  ["uptime-kuma", "Instalar", "Parar e Remover", /Cria já a conta.*os dados e o programa ficam/],
  [
    "syncthing",
    "Instalar Sincronização",
    "Remover Sincronização",
    /Define já uma palavra-passe.*só uma cópia de segurança o recupera.*as pastas ficam guardadas/,
  ],
  [
    "actual-budget",
    "Instalar Orçamento",
    "Remover Orçamento",
    /Define já a palavra-passe.*cifra ponta a ponta.*os dados ficam guardados/,
  ],
])("%s is installed, restarted and removed through proposals", async (id, install, remove, hint) => {
  const only = (over: Partial<AppRuntimeState> = {}) => ({ [id]: vault({ id, ...over }) });
  const params = { app_id: id };
  const off = await show({ apps: only() });
  expect(screen.queryByText(hint)).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: install }));
  await waitFor(() => expect(proposed(off)).toEqual([{ action: "app.enable", params }]));
  cleanup();

  const on = await show({ apps: only({ enabled: true, status: "running" }) });
  expect(screen.getByText(hint)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Reiniciar" }));
  fireEvent.click(screen.getByRole("button", { name: remove }));
  await waitFor(() =>
    expect(proposed(on)).toEqual([
      { action: "app.restart", params },
      { action: "app.disable", params },
    ])
  );
  expect(on.mock.calls.some(([url]) => url.endsWith("/approve"))).toBe(false);
});
