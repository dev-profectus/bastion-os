import type {
  ActionProposal,
  AppLogs,
  ApplianceState,
  AuditResponse,
  AuditVerification,
  BackupTarget,
  ChatResponse,
  DeviceSummary,
  Language,
  MetricsHistory,
  OllamaStatus,
  StoredBackup,
  StoredBackups,
} from "./types";
import { isBackupId } from "./actions";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import {
  answerIsFrom,
  isThisComputer,
  newNonce,
  joinProof,
  paramsDigest,
  pairingKey,
  pairingProof,
  recoveryClaim,
} from "./trust";

export interface DiscoveredBox {
  name: string;
  host: string;
  api_url: string;
  mode: string;
}

export interface DeviceIdentity {
  device_name: string;
  public_key: string;
  key_path: string;
}

/** What went wrong with the box itself; the app says it in its own words, not in the box's. */
export class BoxError extends Error {
  constructor(
    readonly code:
      | "unproven"
      | "refused"
      | "kitRefused"
      | "silent"
      | "outdated"
      | "noDiagnostics"
      | "noHistory"
      | "noLogs"
      | "logsRefused"
      | "noDevices"
      | "noBackupList"
      | "notPaired"
      | "noInvites"
      | "joinRefused"
  ) {
    super(code);
  }
}

interface Connection {
  base: string;
  /** The key every answer must be signed with; null until the box proved it is ours. */
  boxKey: string | null;
}

/** A box is only ever asked over TLS, whatever its announcement or a setting says. */
function clean(url: string): string {
  const address = url.replace(/\/+$/, "");
  return isThisComputer(address) ? address : address.replace(/^http:/i, "https:");
}

let current: Connection = {
  base: clean((import.meta.env.VITE_BASTION_API as string | undefined) || "http://127.0.0.1:8420"),
  boxKey: null,
};
// The browser demo has nowhere safe to keep them, so it forgets them with the page.
const demoKeys: string[] = [];

const inTauri = () => typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

async function native<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  const { invoke } = await import("@tauri-apps/api/core");
  return await invoke<T>(command, args);
}

/** Asks the native side, which checks the key of the box before it sends anything (`tls.rs`). */
async function overTls<T>(command: string, args: Record<string, unknown>): Promise<T> {
  if (!inTauri()) throw new BoxError("unproven"); // a browser cannot check the key of a box
  try {
    return await native<T>(command, args);
  } catch (reason) {
    throw new BoxError(reason === "unproven" || reason === "outdated" ? reason : "silent");
  }
}

interface NativeAnswer {
  status: number;
  content_type: string;
  signature: string | null;
  body: string;
}

export function getApiBase(): string {
  return current.base;
}

/** Changes with every connection: what was asked over another one is no longer of interest. */
export function getConnection(): Readonly<Connection> {
  return current;
}

interface Answer {
  ok: boolean;
  status: number;
  body: Uint8Array<ArrayBuffer>;
  type: string;
  json: () => unknown;
}

type Received = Omit<Answer, "ok" | "json"> & { signature: string | null };

/** In the clear, and the security policy of the window lets it reach this computer only. */
async function askThisComputer(url: string, init: RequestInit, nonce: string): Promise<Received> {
  const res = await fetch(url, {
    ...init,
    redirect: "error",
    headers: { "Content-Type": "application/json", "X-Bastion-Nonce": nonce },
  });
  return {
    status: res.status,
    body: new Uint8Array(await res.arrayBuffer()),
    type: res.headers.get("Content-Type") ?? "",
    signature: res.headers.get("X-Bastion-Signature"),
  };
}

/**
 * The only way to the network. A request to another computer leaves only for whoever holds `boxKey`,
 * and its answer is returned when that key signed it for this request and never otherwise.
 */
async function send(
  path: string,
  init: { method?: string; body?: string; signal?: AbortSignal; nonce?: string } = {},
  { base, boxKey }: Connection = current,
  keyFrom?: (answer: unknown) => string
): Promise<Answer> {
  const trusted = isThisComputer(base) && !boxKey && !keyFrom;
  if (!trusted && !boxKey && !keyFrom) throw new BoxError("unproven");
  const nonce = init.nonce ?? newNonce();
  const method = init.method ?? "GET";
  let answer: Received;
  if (isThisComputer(base)) {
    answer = await askThisComputer(`${base}${path}`, { ...init, method }, nonce);
  } else {
    const request = { url: base, boxKey, method, path, body: init.body ?? null, nonce };
    const { content_type, body, ...rest } = await overTls<NativeAnswer>("box_request", request);
    answer = { ...rest, type: content_type, body: hexToBytes(body) };
  }
  const { status, body, type, signature } = answer;
  const json = () => JSON.parse(new TextDecoder().decode(body)) as unknown;
  if (!trusted) {
    const key = boxKey ?? keyFrom?.(json()) ?? "";
    const said = { method, target: path, nonce, request: init.body ?? "", status, body };
    if (!answerIsFrom(key, signature, said)) throw new BoxError("unproven");
  }
  return { ok: status >= 200 && status < 300, status, body, type, json };
}

function reasonIn(answer: Answer): string {
  try {
    const { detail } = answer.json() as { detail?: unknown };
    if (typeof detail === "string") return detail;
  } catch {
    // not JSON: the status has to do
  }
  return `HTTP ${answer.status}`;
}

async function req<T>(path: string, init?: { method?: string; body?: string }): Promise<T> {
  const answer = await send(path, init);
  if (!answer.ok) throw new Error(reasonIn(answer));
  return answer.json() as T;
}

/** The key that whoever answers at `base` holds. Anyone has one: it says nothing about whose. */
async function identify(base: string): Promise<string> {
  if (!isThisComputer(base)) return await overTls<string>("box_key", { url: base });
  let key = "";
  try {
    const signal = AbortSignal.timeout(4000);
    await send("/api/identity", { signal }, { base, boxKey: null }, (answer) => {
      key = String((answer as { public_key?: unknown }).public_key);
      return key;
    });
  } catch {
    throw new BoxError("silent");
  }
  return key;
}

export const loadBoxKeys = async (): Promise<string[]> =>
  inTauri() ? await native<string[]>("load_box_keys") : demoKeys;

async function keepBoxKey(publicKey: string): Promise<void> {
  if (inTauri()) await native("keep_box_key", { publicKey });
  else demoKeys.push(publicKey);
}

/** Point the app at `url`. Until this returns "trusted", nothing can be read from it. */
export async function connect(url: string): Promise<"trusted" | "unknown"> {
  const mine: Connection = { base: clean(url), boxKey: null };
  current = mine;
  if (isThisComputer(mine.base)) return "trusted";
  const [boxKey, known] = await Promise.all([identify(mine.base), loadBoxKeys()]);
  if (!known.includes(boxKey)) return "unknown";
  if (current === mine) current = { ...mine, boxKey };
  return "trusted";
}

/** The box to open first: ours, wherever it is, before any other that answers. */
export async function chooseBox(found: DiscoveredBox[]): Promise<DiscoveredBox | undefined> {
  const others = found.filter((box) => !isThisComputer(box.api_url));
  const [known, keys] = await Promise.all([
    loadBoxKeys(),
    Promise.all(others.map((box) => identify(clean(box.api_url)).catch(() => ""))),
  ]);
  const ours = others.find((_, i) => known.includes(keys[i]));
  return ours ?? others.find((_, i) => keys[i]) ?? others[0];
}

/**
 * Sends the box with this key something only its owner can make. The key is kept once the box
 * answers with `boxProof`, which takes knowing the same secret.
 */
async function prove<T extends { box_proof: string }>(
  { base, boxKey }: Connection,
  path: string,
  key: string,
  body: object,
  boxProof: string,
  refusal: "refused" | "kitRefused" | "joinRefused"
): Promise<T> {
  const init = { method: "POST", body: JSON.stringify(body) };
  const answer = await send(path, init, { base, boxKey: key });
  if (!answer.ok) {
    if (refusal === "joinRefused" && answer.status === 404) throw new BoxError("noInvites");
    // The words of a box that proved nothing are not shown.
    if (refusal === "refused" && (boxKey || isThisComputer(base))) throw new Error(reasonIn(answer));
    throw new BoxError(refusal);
  }
  const proven = answer.json() as T;
  if (proven.box_proof !== boxProof) throw new BoxError("unproven");
  if (!isThisComputer(base)) {
    await keepBoxKey(key);
    if (current.base === base) current = { base, boxKey: key };
  }
  return proven;
}

/** Pair with the box in use. The code is never sent: each side shows the other that it knows it. */
async function pairBox(
  code: string,
  mine: { device_name: string; device_public_key: string; box_name: string; language: Language }
): Promise<PairedBox> {
  const box = current;
  const key = box.boxKey ?? (await identify(box.base));
  const request = { ...mine, nonce: newNonce() };
  const secret = await pairingKey(code, key);
  const about = { ...request, box_public_key: key };
  const body = { ...request, proof: pairingProof(secret, "client", about) };
  const boxProof = pairingProof(secret, "box", about);
  return await prove<PairedBox>(box, "/api/wizard/pair", key, body, boxProof, "refused");
}

/** Ask the box in use for access, with the code of a paired computer. That one still decides. */
async function joinBox(
  code: string,
  mine: { device_name: string; device_public_key: string }
): Promise<void> {
  const box = current;
  const key = box.boxKey ?? (await identify(box.base));
  const request = { ...mine, nonce: newNonce() };
  const secret = await pairingKey(code, key);
  const about = { ...request, box_public_key: key };
  const body = { ...request, proof: joinProof(secret, "client", about) };
  const boxProof = joinProof(secret, "box", about);
  await prove(box, "/api/devices/join", key, body, boxProof, "joinRefused");
}

/** Take over the box in use with the key on paper, which is not sent either. */
async function recoverBox(
  recoveryKey: string,
  mine: { device_name: string; device_public_key: string }
): Promise<NewKit> {
  const box = current;
  const key = box.boxKey ?? (await identify(box.base));
  const request = { ...mine, nonce: newNonce() };
  const { signature, boxProof } = recoveryClaim(recoveryKey, { ...request, box_public_key: key });
  const body = { ...request, signature };
  return await prove<NewKit & { box_proof: string }>(
    box,
    "/api/recovery/claim",
    key,
    body,
    boxProof,
    "kitRefused"
  );
}

export interface Invitation {
  code: string;
  seconds: number;
}

const INVITE_CODE = /^ADD-[A-Z0-9]{4}-[A-Z0-9]{4}$/;
/** Whether this was written from the screen of another computer, and not from the box. */
export const isInviteCode = (code: string) => /^\s*ADD-/i.test(code);

/** Shown once, to be printed. */
export interface NewKit {
  recovery_key: string;
  recovery_kit: string;
}

interface PairedBox {
  device: { device_id: string };
  /** null when the setup is over: the code only confirmed the box. */
  recovery_key: string | null;
  box_proof: string;
}

export type ReportFormat = "md" | "json";
export type AuditFormat = "json" | "csv";

type DeviceSignature = { device_public_key?: string; signature?: string };

/** Signed by the key of this computer; the browser demo has none, and the sandbox asks for none. */
async function sign(command: string, args: Record<string, unknown>): Promise<DeviceSignature> {
  if (!inTauri()) return {};
  const boxPublicKey = current.boxKey ?? (await identify(current.base));
  return await native<DeviceSignature>(command, { boxPublicKey, ...args });
}

/** Asks for something that a real box only tells a paired computer, which signs this one request. */
async function sendSigned(path: string, command: string, args: Record<string, string> = {}) {
  const nonce = newNonce();
  const signed = (await sign(command, { ...args, nonce })) as Record<string, string>;
  const query = new URLSearchParams({ ...args, ...signed }).toString();
  return await send(query ? `${path}?${query}` : path, { nonce });
}

/** `kit` names the last Kit of the box, so that neither step can be repeated later. */
const kitStep = async <T>(step: "renew" | "confirm", kit: string | null): Promise<T> =>
  req<T>(`/api/recovery/${step}`, {
    method: "POST",
    body: JSON.stringify(await sign("sign_kit", { step, kit })),
  });

export const api = {
  getState: () => req<ApplianceState>("/api/state"),
  getAudit: () => req<AuditResponse>("/api/audit"),
  verifyAudit: () => req<AuditVerification>("/api/audit/verify"),
  getAiStatus: () => req<OllamaStatus>("/api/ai/status"),
  pairBox,
  recoverBox,
  joinBox,
  /** A new Kit. The one before opens the box until this one is confirmed. */
  renewKit: async () => {
    const { recovery_kit } = await req<ApplianceState>("/api/state");
    return await kitStep<NewKit>("renew", recovery_kit);
  },
  confirmKit: (kit: string) => kitStep<ApplianceState>("confirm", kit),
  completeWizard: async (
    deviceId: string,
    choices: { enable_apps: string[]; backup_target: BackupTarget; emergency_kit_printed: boolean }
  ) =>
    req<ApplianceState>("/api/wizard/complete", {
      method: "POST",
      body: JSON.stringify({
        ...choices,
        ...(await sign("sign_wizard", {
          deviceId,
          enableApps: choices.enable_apps,
          backupTarget: choices.backup_target,
          emergencyKitPrinted: choices.emergency_kit_printed,
        })),
      }),
    }),
  downloadEmergencyKitPdf: async (
    recoveryKey: string,
    language: Language,
    backupTarget?: BackupTarget
  ): Promise<Blob> => {
    const answer = await send("/api/emergency-kit/pdf", {
      method: "POST",
      body: JSON.stringify({
        recovery_key: recoveryKey,
        language,
        backup_target: backupTarget,
      }),
    });
    if (!answer.ok) throw new Error("Failed to generate Emergency Kit PDF");
    return new Blob([answer.body], { type: answer.type });
  },
  /** What the box says about itself without secrets or personal data, as it wrote it. */
  getDiagnostics: async (format: ReportFormat): Promise<Uint8Array<ArrayBuffer>> => {
    const answer = await send(`/api/diagnostics?format=${format}`);
    if (answer.status === 404) throw new BoxError("noDiagnostics"); // a box up to 1.10
    if (!answer.ok) throw new Error(reasonIn(answer));
    return answer.body;
  },
  /** The last 24 hours of the processor, the memory and the disk. */
  getHistory: async (): Promise<MetricsHistory> => {
    const answer = await send("/api/metrics/history?hours=24");
    if (answer.status === 404) throw new BoxError("noHistory"); // a box up to 1.12
    if (!answer.ok) throw new Error(reasonIn(answer));
    const said = answer.json() as MetricsHistory;
    if (!Array.isArray(said.samples)) throw new Error("Not a history");
    // What a box of ours never sends must not stop the app, which draws this on its first page.
    const samples = said.samples.filter((s) => typeof s === "object" && s !== null).slice(-288);
    return { ...said, samples };
  },
  /** The last lines of an app. A real box only gives them to a computer that it knows. */
  getLogs: async (service: string): Promise<AppLogs> => {
    const nonce = newNonce();
    const query = new URLSearchParams(await sign("sign_logs", { service, nonce })).toString();
    const answer = await send(`/api/apps/${service}/logs${query && `?${query}`}`, { nonce });
    if (answer.status === 404) throw new BoxError("noLogs"); // a box up to 1.12
    if (answer.status === 403) throw new BoxError("logsRefused");
    if (!answer.ok) throw new Error(reasonIn(answer));
    const said = answer.json() as AppLogs;
    if (!Array.isArray(said.lines)) throw new Error("Not the lines of an app");
    const lines = said.lines.filter((line) => typeof line === "string").slice(-200);
    return { ...said, lines: lines.map((line) => line.slice(0, 401)) };
  },
  /** The paired computers, as the box tells one of them. */
  getDevices: async (): Promise<DeviceSummary[]> => {
    const answer = await sendSigned("/api/devices", "sign_devices");
    if (answer.status === 404) throw new BoxError("noDevices"); // a box up to 1.13
    if (answer.status === 403) throw new BoxError("notPaired");
    if (!answer.ok) throw new Error(reasonIn(answer));
    const { devices } = answer.json() as { devices?: unknown };
    if (!Array.isArray(devices)) throw new Error("Not a list of computers");
    const named = (d: DeviceSummary | null) =>
      [d?.id, d?.label, d?.fingerprint, d?.paired_at].every((text) => typeof text === "string");
    return (devices as DeviceSummary[]).filter(named).slice(0, 100);
  },
  /** The backups that there are, the newest first. */
  getBackups: async (): Promise<StoredBackups> => {
    const answer = await sendSigned("/api/backups/snapshots", "sign_snapshots");
    if (answer.status === 404) throw new BoxError("noBackupList"); // a box up to 1.15
    if (answer.status === 403) throw new BoxError("notPaired");
    if (!answer.ok) throw new Error(reasonIn(answer));
    const { status, snapshots } = answer.json() as StoredBackups;
    if (!Array.isArray(snapshots)) throw new Error("Not a list of backups");
    const whole = (one: StoredBackup | null) =>
      isBackupId(one?.id) && typeof one.taken_at === "string" && Array.isArray(one.tags);
    const listed = snapshots.filter(whole).slice(0, 100);
    const apps = (said: unknown) =>
      Array.isArray(said) ? said.filter((app) => typeof app === "string").slice(0, 20) : null;
    return { status, snapshots: listed.map((one) => ({ ...one, apps: apps(one.apps) })) };
  },
  /** A code for one more computer. Shown here, and typed there. */
  invite: async (): Promise<Invitation> => {
    const nonce = newNonce();
    const body = JSON.stringify(await sign("sign_invite", { nonce }));
    const answer = await send("/api/devices/invite", { method: "POST", body, nonce });
    if (answer.status === 404) throw new BoxError("noInvites"); // a box up to 1.13
    if (answer.status === 403) throw new BoxError("notPaired");
    if (!answer.ok) throw new Error(reasonIn(answer));
    const said = answer.json() as Invitation;
    if (!INVITE_CODE.test(said.code) || !(said.seconds > 0)) throw new Error("Not an invitation");
    return said;
  },
  /** The whole audit log, as the box wrote it. A box up to 1.13 does not ask who wants it. */
  exportAudit: async (format: AuditFormat): Promise<Uint8Array<ArrayBuffer>> => {
    const answer = await sendSigned("/api/audit/export", "sign_audit_export", { format });
    if (answer.status === 403) throw new BoxError("notPaired");
    if (!answer.ok) throw new Error(reasonIn(answer));
    return answer.body;
  },
  proposeAction: (action: string, params: Record<string, unknown> = {}) =>
    req<ActionProposal>("/api/actions/propose", {
      method: "POST",
      body: JSON.stringify({ action, params, source: "desktop_app" }),
    }),
  approveAction: async (
    id: string,
    action: string,
    params: Record<string, unknown>,
    biometric_verified = false,
    double_confirmed = false
  ) => {
    let authFields: DeviceSignature = {};
    if (inTauri()) {
      const paramsSha256 = paramsDigest(params || {});
      authFields = await sign("sign_approval", { proposalId: id, action, paramsSha256 });
    }
    return req<ActionProposal>(`/api/actions/${id}/approve`, {
      method: "POST",
      body: JSON.stringify({ biometric_verified, double_confirmed, ...authFields }),
    });
  },
  rejectAction: async (id: string) =>
    req<ActionProposal>(`/api/actions/${id}/reject`, {
      method: "POST",
      body: JSON.stringify(await sign("sign_rejection", { proposalId: id })),
    }),
  chatAi: (message: string, language: Language, prefer_ollama: boolean) =>
    req<ChatResponse>("/api/ai/chat", {
      method: "POST",
      body: JSON.stringify({ message, language, prefer_ollama }),
    }),
  injectFault: (fault: string, target_app?: string) =>
    req<ApplianceState>("/api/sandbox/fault", {
      method: "POST",
      body: JSON.stringify({ fault, target_app }),
    }),
  runTick: () => req<ActionProposal[]>("/api/sandbox/tick", { method: "POST" }),
  resetSandbox: () => req<ApplianceState>("/api/sandbox/reset", { method: "POST" }),
};

export async function discoverAppliances(): Promise<DiscoveredBox[]> {
  if (inTauri()) {
    return await native<DiscoveredBox[]>("discover_appliances");
  }
  return [
    {
      name: "Bastion Sandbox Local",
      host: "127.0.0.1",
      api_url: current.base,
      mode: "sandbox",
    },
  ];
}

export async function getDeviceIdentity(): Promise<DeviceIdentity> {
  if (inTauri()) {
    return await native<DeviceIdentity>("get_or_create_device_identity");
  }
  return {
    device_name: "PC-Pessoal",
    public_key: `ed25519-web-demo-${Date.now()}`,
    key_path: "memory",
  };
}

export async function openNativeExplorerFolder(pathHint: string): Promise<boolean> {
  if (inTauri()) {
    await native("open_explorer_folder", { pathHint });
    return true;
  }
  return false;
}

export async function saveAndOpenEmergencyKitPdf(
  blob: Blob,
  filename = "BastionOS-Emergency-Kit.pdf"
): Promise<string | null> {
  if (inTauri()) {
    const bytes = Array.from(new Uint8Array(await blob.arrayBuffer()));
    return await native<string>("save_and_open_pdf", { bytes, filename });
  }
  downloadInBrowser(blob, filename);
  return null;
}

/** Where it was saved, under a name the native side chooses; null in the browser demo. */
export async function saveDiagnostics(
  report: Uint8Array<ArrayBuffer>,
  format: ReportFormat
): Promise<string | null> {
  if (inTauri())
    return await native<string>("save_diagnostics", { bytes: Array.from(report), format });
  downloadInBrowser(new Blob([report]), `BastionOS-diagnostics.${format}`);
  return null;
}

/** As `saveDiagnostics`. */
export async function saveAudit(
  log: Uint8Array<ArrayBuffer>,
  format: AuditFormat
): Promise<string | null> {
  if (inTauri()) return await native<string>("save_audit", { hex: bytesToHex(log), format });
  downloadInBrowser(new Blob([log]), `BastionOS-audit.${format}`);
  return null;
}

function downloadInBrowser(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}
