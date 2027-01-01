import { api, saveAudit } from "./api";
import { FileExport } from "./FileExport";
import type { copy } from "./i18n";

/** Saves the whole audit log, with what the box found when it checked it. */
export function AuditExport({ t }: { t: (typeof copy)["pt"] }) {
  return (
    <FileExport
      t={t}
      title={t.exportTitle}
      about={t.exportDesc}
      formats={[
        ["csv", t.exportCsv],
        ["json", t.exportJson],
      ]}
      get={api.exportAudit}
      save={saveAudit}
      done={t.exportDownloaded}
      failed={t.exportFailed}
    />
  );
}
