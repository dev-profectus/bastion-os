import { retentionOf } from "./retention";
import type { ActionTier, Language } from "./types";

/**
 * The catalogue as this app knows it. A box may be compromised, so its titles, reasons and tiers
 * are not evidence of what an approval signs: only the action and its parameters are.
 * Kept equal to ACTION_CATALOG in bastion-core by `test_desktop_catalog.py`.
 */
const ACTIONS: Record<string, { tier: ActionTier } & Record<Language, string>> = {
  "system.diagnose": {
    tier: "green",
    pt: "Verificar saúde da caixa",
    en: "Run appliance health diagnostic",
  },
  "app.auto_heal": {
    tier: "green",
    pt: "Recuperação automática de serviço",
    en: "Automatic service self-healing",
  },
  "app.enable": {
    tier: "yellow",
    pt: "Ativar aplicação certificada",
    en: "Enable certified application",
  },
  "app.disable": {
    tier: "yellow",
    pt: "Desativar aplicação certificada",
    en: "Disable certified application",
  },
  "app.restart": { tier: "yellow", pt: "Reiniciar aplicação", en: "Restart application" },
  "app.update": {
    tier: "yellow",
    pt: "Atualizar aplicação (com rollback automático)",
    en: "Update application (with automatic rollback)",
  },
  "shield.pause": {
    tier: "yellow",
    pt: "Pausar Escudo da Rede temporariamente",
    en: "Temporarily pause Home Shield",
  },
  "shield.resume": { tier: "yellow", pt: "Retomar Escudo da Rede", en: "Resume Home Shield" },
  "shield.allow_domain": {
    tier: "yellow",
    pt: "Permitir site no Escudo da Rede",
    en: "Allow website in Home Shield",
  },
  "backup.run_now": {
    tier: "yellow",
    pt: "Executar cópia de segurança encriptada agora",
    en: "Run encrypted backup now",
  },
  "backup.verify": {
    tier: "yellow",
    pt: "Verificar integridade das cópias de segurança",
    en: "Check the integrity of the backups",
  },
  "backup.change_target": {
    tier: "red",
    pt: "Alterar destino das cópias de segurança",
    en: "Change backup destination",
  },
  "backup.schedule": {
    tier: "yellow",
    pt: "Ligar ou desligar as cópias automáticas (todas as noites)",
    en: "Turn automatic backups on or off (every night)",
  },
  "backup.policy": {
    tier: "red",
    pt: "Alterar quantas cópias antigas ficam guardadas",
    en: "Change how many old backups are kept",
  },
  "backup.restore": {
    tier: "red",
    pt: "Restaurar a cópia mais recente para uma pasta à parte",
    en: "Restore the newest backup to a separate folder",
  },
  "device.add": {
    tier: "red",
    pt: "Dar acesso a mais um computador",
    en: "Give access to one more computer",
  },
  "device.revoke": {
    tier: "red",
    pt: "Revogar acesso de computador emparelhado",
    en: "Revoke paired computer access",
  },
  "system.factory_reset": {
    tier: "red",
    pt: "Repor caixa de fábrica",
    en: "Factory reset appliance",
  },
};

/** One title for both would not say which of the two is about to be approved. */
const SCHEDULE = {
  on: {
    pt: "Ligar as cópias automáticas (todas as noites)",
    en: "Turn automatic backups on (every night)",
  },
  off: { pt: "Desligar as cópias automáticas", en: "Turn automatic backups off" },
};

/** The short id of restic, and the only thing that a box takes as the name of a backup. */
export const isBackupId = (said: unknown): said is string =>
  typeof said === "string" && /^[0-9a-f]{8}$/.test(said);

/** The catalogued action, or null for a name this app does not know and must not sign. */
export function knownAction(action: string, params: Record<string, unknown>) {
  if (!Object.hasOwn(ACTIONS, action)) return null;
  const known = ACTIONS[action];
  if (action === "backup.restore" && Object.keys(params).length > 0) {
    // Anything else would be signed under the title of another thing.
    if (Object.keys(params).length !== 1 || !isBackupId(params.snapshot)) return null;
    return {
      ...known,
      pt: `Restaurar a cópia ${params.snapshot} para uma pasta à parte`,
      en: `Restore backup ${params.snapshot} to a separate folder`,
    };
  }
  const keep = action === "backup.policy" && retentionOf(params);
  if (keep) {
    const { keep_daily: days, keep_weekly: weeks, keep_monthly: months } = keep;
    return {
      ...known,
      pt: `Guardar ${days} cópias diárias, ${weeks} semanais e ${months} mensais`,
      en: `Keep ${days} daily, ${weeks} weekly and ${months} monthly backups`,
    };
  }
  if (action !== "backup.schedule" || typeof params.enabled !== "boolean") return known;
  return { ...known, ...(params.enabled ? SCHEDULE.on : SCHEDULE.off) };
}
