export type Language = "pt" | "en";
export type ActionTier = "green" | "yellow" | "red";
export type ActionStatus =
  | "pending"
  | "approved"
  | "running"
  | "executed"
  | "rejected"
  | "failed";
export type AppStatus = "running" | "stopped" | "unhealthy";
export type BackupTarget = "none" | "usb" | "local" | "cloud";

export interface DiskHealth {
  slot: string;
  model: string;
  size_gb: number;
  used_gb: number;
  /** What the apps can still write. Boxes up to 1.11.0 do not say. */
  free_gb?: number | null;
  temp_c: number | null;
  smart_status: string;
}

export interface HardwareSnapshot {
  profile: string;
  cpu_percent: number | null;
  cpu_temp_c: number | null;
  ram_total_mb: number | null;
  ram_used_mb: number | null;
  ollama_loaded: boolean;
  ollama_model: string;
  raid_status: string;
  disks: DiskHealth[];
  usb_backup_connected: boolean;
  usb_backup_label: string | null;
  /** Boxes up to 1.16.0 omit these two; null without a drive. */
  usb_backup_used_bytes?: number | null;
  usb_backup_free_bytes?: number | null;
}

export interface AppRuntimeState {
  id: string;
  enabled: boolean;
  status: AppStatus;
  version: string;
  ram_mb: number;
  auto_heal_attempts: number;
  needs_attention: boolean;
  /** What its folder takes. Boxes up to 1.16.0 omit it; null while the box cannot say. */
  disk_bytes?: number | null;
  extra: Record<string, unknown>;
}

/** How many old backups stay. */
export interface Retention {
  keep_daily: number;
  keep_weekly: number;
  keep_monthly: number;
}

export interface BackupState {
  target: BackupTarget;
  last_snapshot_at: string | null;
  last_status: string;
  encrypted_aes256: boolean;
  snapshots_count: number;
  /** How the last backup that was asked for ended. Boxes up to 1.10.1 omit these. */
  last_run?: BackupRun | null;
  /** Where the last one went; `target` is where the owner wants them. */
  last_target?: BackupTarget | null;
  running?: boolean;
  /** The last good one is more than 7 days old. */
  overdue?: boolean;
  /** One every night; null while the box cannot say. */
  automatic?: boolean | null;
  /** Boxes up to 1.14.0 omit it; null while the box cannot say. */
  retention?: Retention | null;
  /** What the box goes by is damaged: until it is changed, no old backup is removed. */
  retention_damaged?: boolean;
  /** Boxes up to 1.9.0 omit these. "error": the check could not be completed. */
  last_verify_status?: "never" | "ok" | "damaged" | "error";
  last_verified_at?: string | null;
  verify_running?: boolean;
  /** The last checks, newest first. Boxes up to 1.10 omit it. */
  verify_history?: VerifyRecord[];
  /** How the last restore ended. Boxes up to 1.15.0 omit these two. */
  last_restore?: RestoreRun | null;
  restoring?: boolean;
}

export interface RestoreRun {
  finished_at: string;
  outcome:
    | "ok"
    | "unavailable"
    | "full"
    | "missing"
    | "already"
    | "busy"
    | "timeout"
    | "error";
}

/** One backup that can be restored. */
export interface StoredBackup {
  id: string;
  taken_at: string;
  tags: string[];
  /** null when the box did not write them down. */
  apps: string[] | null;
  /** It is already in the folder of the restores. */
  restored: boolean;
}

export interface StoredBackups {
  /** "unlisted": there are some, and the next one brings the list. */
  status: "ok" | "none" | "unlisted" | "unavailable";
  snapshots: StoredBackup[];
}

export interface BackupRun {
  finished_at: string;
  outcome:
    | "ok"
    | "unplugged"
    | "full"
    | "unreadable"
    | "app"
    | "incomplete"
    | "timeout"
    | "error";
  /** Asked for by the nightly timer of the box. */
  scheduled: boolean;
}

export interface VerifyRecord {
  finished_at: string;
  outcome: "ok" | "damaged" | "unavailable" | "timeout" | "error";
  /** Asked for by the weekly timer of the box. */
  scheduled: boolean;
}

export interface ActionProposal {
  id: string;
  action: string;
  tier: ActionTier;
  status: ActionStatus;
  params: Record<string, unknown>;
  source: string;
  title_pt: string;
  title_en: string;
  reason_pt: string;
  reason_en: string;
  created_at: string;
  resolved_at: string | null;
  result_message: string | null;
}

export interface PairedDevice {
  device_id: string;
  device_name: string;
  public_key_fingerprint: string;
  public_key: string;
  biometric_bound: boolean;
  paired_at: string;
}

/** What tells one paired computer from another in the list of the box. */
export interface DeviceSummary {
  id: string;
  label: string;
  fingerprint: string;
  paired_at: string;
  current: boolean;
  /** The id of the computer that approved this one, which may be gone. */
  added_by?: string | null;
}

export interface Alert {
  severity: string;
  /** Boxes up to 1.11.0 only have the sentences, which this app does not show. */
  code?: string;
  service?: string | null;
  value?: number | null;
  pt: string;
  en: string;
}

export interface ApplianceState {
  version: string;
  mode: string;
  /** Older cores omit it; "waiting" means a live box without an agent snapshot yet. */
  telemetry?: "sandbox" | "waiting" | "live";
  box_name: string;
  box_fingerprint: string;
  language: Language;
  paired: boolean;
  wizard_completed: boolean;
  emergency_kit_printed: boolean;
  /** Names the last Emergency Kit; null when no Kit opens this box. */
  recovery_kit: string | null;
  recovery_kit_saved: boolean;
  paired_devices: PairedDevice[];
  hardware: HardwareSnapshot;
  apps: Record<string, AppRuntimeState>;
  backup: BackupState;
  pending_actions: ActionProposal[];
  alerts: Alert[];
}

/** What was not measured is not there. */
export interface HistorySample {
  at: string;
  cpu_percent?: number;
  ram_percent?: number;
  disk_percent?: number;
}

export interface MetricsHistory {
  generated_at: string;
  hours: number;
  interval_seconds: number;
  samples: HistorySample[];
}

/** The last lines of an app, which the box already cleaned of secrets. */
export interface AppLogs {
  service: string;
  status: "ok" | "empty" | "off" | "unavailable" | "sandbox";
  collected_at: string | null;
  truncated: boolean;
  lines: string[];
}

export interface ChatResponse {
  reply: string;
  engine_used: string;
  model: string;
  proposal: ActionProposal | null;
  guardrail_blocked: boolean;
}

export interface OllamaStatus {
  reachable: boolean;
  url: string;
  model: string;
  keep_alive: string;
  ram_when_loaded_mb: number;
}

export interface AuditEvent {
  seq: number;
  timestamp: string;
  actor: string;
  action: string;
  tier: ActionTier;
  status: string;
  summary_pt: string;
  summary_en: string;
  prev_hash: string;
  entry_hash: string;
}

export interface AuditVerification {
  valid: boolean;
  entries_checked: number;
  broken_at: number | null;
  head_hash: string | null;
  total_entries?: number;
}

export interface AuditResponse {
  chain_valid: boolean;
  count: number;
  events: AuditEvent[];
}
