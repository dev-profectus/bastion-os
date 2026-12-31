import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, test } from "vitest";
import { AlertsPanel, alertText, isPressing } from "./AlertsPanel";
import { copy } from "./i18n";
import type { Alert } from "./types";

afterEach(cleanup);

const alert = (over: Partial<Alert>): Alert => ({
  code: "disk_full",
  severity: "warning",
  service: null,
  value: null,
  pt: "Texto da caixa",
  en: "Text of the box",
  ...over,
});

test("a box with nothing wrong has no panel", () => {
  const { container } = render(<AlertsPanel t={copy.pt} alerts={[]} />);
  expect(container.innerHTML).toBe("");
});

test.each<[Partial<Alert>, RegExp, RegExp]>([
  [{ code: "disk_full", value: 89.6 }, /^O disco está a 90%/, /^The disk is 90% full/],
  [{ code: "ram_high", value: 93.2 }, /^A memória está a 93%/, /^The memory is 93% full/],
  [
    { code: "service_down", service: "syncthing" },
    /^Sincronização de Pastas: está ligado mas não/,
    /^Folder Sync: it is turned on but not working/,
  ],
  [
    { code: "service_down", service: "nextcloud" },
    /^Os Meus Ficheiros.*: está ligado mas não/,
    /^My Files.*: it is turned on but not working/,
  ],
  [{ code: "readings_stale", value: 42 }, /há 42 minutos/, /for 42 minutes/],
  [{ code: "readings_stale" }, /não diz como está/, /does not say how it is/],
  [{ code: "backup_missing" }, /Ainda não há nenhuma cópia/, /There is no backup/],
  [{ code: "backup_overdue", value: 9 }, /mais de 7 dias/, /more than 7 days old/],
  [{ code: "backup_overdue" }, /tem uma data errada/, /has a wrong date/],
  [{ code: "verify_damaged" }, /Há dados estragados/, /There is damaged data/],
  [{ code: "verify_unfinished" }, /não foi concluída/, /was not completed/],
  [{ code: "verify_never" }, /nunca foram verificadas/, /were never checked/],
  // From a newer box, from an older one, or without what the sentence needs.
  [{ code: "something_new" }, /esta aplicação não conhece/, /does not know/],
  [{ code: undefined }, /esta aplicação não conhece/, /does not know/],
  [{ code: "constructor" }, /esta aplicação não conhece/, /does not know/],
  [{ code: "disk_full", value: null }, /esta aplicação não conhece/, /does not know/],
  [{ code: "service_down", service: "toString" }, /esta aplicação não conhece/, /does not know/],
])("%o is told in the words of the app", (over, pt, en) => {
  expect(alertText(copy.pt, alert(over))).toMatch(pt);
  expect(alertText(copy.en, alert(over))).toMatch(en);
});

test("the panel keeps the order of the box and shows none of its text", () => {
  render(
    <AlertsPanel
      t={copy.pt}
      alerts={[
        alert({ code: "verify_damaged", severity: "critical" }),
        alert({ value: 90 }),
        alert({ code: "verify_never", severity: "info" }),
        alert({ code: "something_new", severity: "apocalyptic", pt: "Liga para este número" }),
      ]}
    />
  );
  const rows = screen.getAllByRole("listitem");
  expect(rows.map((row) => row.dataset.severity)).toEqual([
    "critical",
    "warning",
    "info",
    "apocalyptic",
  ]);
  expect(document.body.textContent).not.toMatch(/Texto da caixa|Liga para/);
  // One that this app does not know looks like a warning, and never like good news.
  expect(rows[3].className).toBe(rows[1].className);
  expect(isPressing(alert({ severity: "apocalyptic" }))).toBe(true);
  expect(isPressing(alert({ severity: "info" }))).toBe(false);
});
