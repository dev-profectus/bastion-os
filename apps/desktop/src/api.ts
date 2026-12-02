import type {
  ActionProposal,
  ApplianceState,
  AuditResponse,
  BackupTarget,
  ChatResponse,
  Language,
  OllamaStatus,
} from "./types";

const API_BASE =
  (import.meta.env.VITE_BASTION_API as string | undefined) || "http://127.0.0.1:8420";

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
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
  downloadEmergencyKitPdf: async (recoveryKey: string, language: Language, backupTarget?: BackupTarget): Promise<Blob> => {
    const res = await fetch(`${API_BASE}/api/emergency-kit/pdf`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ recovery_key: recoveryKey, language, backup_target: backupTarget }),
    });
    if (!res.ok) throw new Error("Failed to generate Emergency Kit PDF");
    return await res.blob();
  },
  proposeAction: (action: string, params: Record<string, unknown> = {}) =>
    req<ActionProposal>("/api/actions/propose", {
      method: "POST",
      body: JSON.stringify({ action, params, source: "desktop_app" }),
    }),
  approveAction: (id: string, biometric_verified = false, double_confirmed = false) =>
    req<ActionProposal>(`/api/actions/${id}/approve`, {
      method: "POST",
      body: JSON.stringify({ biometric_verified, double_confirmed }),
    }),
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
};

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
