import type {
  ActionProposal,
  ApplianceState,
  AuditResponse,
  BackupTarget,
  ChatResponse,
  Language,
  OllamaStatus,
} from "./types";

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

let currentApiBase =
  (import.meta.env.VITE_BASTION_API as string | undefined) || "http://127.0.0.1:8420";

export function getApiBase(): string {
  return currentApiBase;
}

export function setApiBase(url: string): void {
  currentApiBase = url.replace(/\/+$/, "");
}

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${currentApiBase}${path}`, {
    headers: { "Content-Type": "application/json", ...(init?.headers || {}) },
    ...init,
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(err.detail || res.statusText);
  }
  return (await res.json()) as T;
}

export const api = {
  getState: () => req<ApplianceState>("/api/state"),
  getAudit: () => req<AuditResponse>("/api/audit"),
  getAiStatus: () => req<OllamaStatus>("/api/ai/status"),
  pairBox: (payload: {
    pairing_code: string;
    device_name: string;
    device_public_key: string;
    box_name: string;
    language: Language;
  }) =>
    req<{ paired: boolean; box_fingerprint: string; recovery_key: string }>(
      "/api/wizard/pair",
      { method: "POST", body: JSON.stringify(payload) }
    ),
  completeWizard: (payload: {
    enable_apps: string[];
    backup_target: BackupTarget;
    emergency_kit_printed: boolean;
  }) =>
    req<ApplianceState>("/api/wizard/complete", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  downloadEmergencyKitPdf: async (
    recoveryKey: string,
    language: Language,
    backupTarget?: BackupTarget
  ): Promise<Blob> => {
    const res = await fetch(`${currentApiBase}/api/emergency-kit/pdf`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        recovery_key: recoveryKey,
        language,
        backup_target: backupTarget,
      }),
    });
    if (!res.ok) throw new Error("Failed to generate Emergency Kit PDF");
    return await res.blob();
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
    let authFields: { device_public_key?: string; signature?: string } = {};
    if (typeof window !== "undefined" && "__TAURI_INTERNALS__" in window) {
      const { invoke } = await import("@tauri-apps/api/core");
      const sortObj = (v: unknown): unknown => {
        if (Array.isArray(v)) return v.map(sortObj);
        if (v && typeof v === "object") {
          return Object.keys(v as Record<string, unknown>)
            .sort()
            .reduce<Record<string, unknown>>((acc, k) => {
              acc[k] = sortObj((v as Record<string, unknown>)[k]);
              return acc;
            }, {});
        }
        return v;
      };
      const canonical = JSON.stringify(sortObj(params || {}));
      const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonical));
      const paramsSha256 = Array.from(new Uint8Array(digest))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
      authFields = await invoke<{ device_public_key: string; signature: string }>(
        "sign_approval",
        { proposalId: id, action, paramsSha256 }
      );
    }
    return req<ActionProposal>(`/api/actions/${id}/approve`, {
      method: "POST",
      body: JSON.stringify({ biometric_verified, double_confirmed, ...authFields }),
    });
  },
  rejectAction: (id: string) =>
    req<ActionProposal>(`/api/actions/${id}/reject`, { method: "POST" }),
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
  if (typeof window !== "undefined" && "__TAURI_INTERNALS__" in window) {
    const { invoke } = await import("@tauri-apps/api/core");
    return await invoke<DiscoveredBox[]>("discover_appliances");
  }
  return [
    {
      name: "Bastion Sandbox Local",
      host: "127.0.0.1",
      api_url: currentApiBase,
      mode: "sandbox",
    },
  ];
}

export async function getDeviceIdentity(): Promise<DeviceIdentity> {
  if (typeof window !== "undefined" && "__TAURI_INTERNALS__" in window) {
    const { invoke } = await import("@tauri-apps/api/core");
    return await invoke<DeviceIdentity>("get_or_create_device_identity");
  }
  return {
    device_name: "PC-Pessoal",
    public_key: `ed25519-web-demo-${Date.now()}`,
    key_path: "memory",
  };
}

export async function openNativeExplorerFolder(pathHint: string): Promise<boolean> {
  if (typeof window !== "undefined" && "__TAURI_INTERNALS__" in window) {
    const { invoke } = await import("@tauri-apps/api/core");
    await invoke("open_explorer_folder", { pathHint });
    return true;
  }
  return false;
}

export async function saveAndOpenEmergencyKitPdf(
  blob: Blob,
  filename = "BastionOS-Emergency-Kit.pdf"
): Promise<string | null> {
  if (typeof window !== "undefined" && "__TAURI_INTERNALS__" in window) {
    const { invoke } = await import("@tauri-apps/api/core");
    const bytes = Array.from(new Uint8Array(await blob.arrayBuffer()));
    return await invoke<string>("save_and_open_pdf", { bytes, filename });
  }
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
  return null;
}
