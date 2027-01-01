import { api, saveDiagnostics } from "./api";
import { FileExport } from "./FileExport";
import type { copy } from "./i18n";

/** Saves the report of the box, which it makes without anything secret or personal in it. */
export function DiagnosticsExport({ t }: { t: (typeof copy)["pt"] }) {
  return (
    <FileExport
      t={t}
      title={t.diagTitle}
      about={t.diagDesc}
      formats={[
        ["md", t.diagMarkdown],
        ["json", t.diagJson],
      ]}
      get={api.getDiagnostics}
      save={saveDiagnostics}
      done={t.diagDownloaded}
      failed={t.diagFailed}
    />
  );
}
