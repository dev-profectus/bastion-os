import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { AlertsPanel, alertText, isPressing } from "./AlertsPanel";
import { copy } from "./i18n";
import type { Alert } from "./types";

const onRestart = vi.fn();
afterEach(() => {
  cleanup();
  onRestart.mockClear();
});

const alert = (over: Partial<Alert>): Alert => ({
  code: "disk_full",
  severity: "warning",
  service: null,
  value: null,
  pt: "Texto da caixa",
  en: "Text of the box",
  ...over,
});

const panel = () => screen.queryByRole("region", { name: "Avisos da Caixa" });

test("a box with nothing wrong has no panel", () => {
  const { container } = render(<AlertsPanel onRestart={onRestart} t={copy.pt} alerts={[]} />);
  expect(panel()).toBeNull();
  expect(container.textContent).toBe("");
});

test("a screen reader hears of a new alert, and not of each figure that moves", () => {
  const { rerender } = render(<AlertsPanel onRestart={onRestart} t={copy.pt} alerts={[]} />);
  // It has to be there before, or the first alert is not announced.
  const spoken = screen.getByRole("status");
  const show = (...alerts: Alert[]) => {
    rerender(<AlertsPanel onRestart={onRestart} t={copy.pt} alerts={alerts} />);
    expect(screen.getByRole("status")).toBe(spoken);
    return spoken.firstChild;
  };
  const stale = show(alert({ code: "readings_stale", value: 11 }));
  expect(stale?.textContent).toBe("Avisos da caixa: 1");
  expect(panel()?.contains(spoken)).toBe(false);
  // Every minute, for as long as the box is quiet.
  expect(show(alert({ code: "readings_stale", value: 12 }))).toBe(stale);
  // Another one in its place is news, even if there are as many as before.
  expect(show(alert({ code: "ram_high", value: 95 }))).not.toBe(stale);
  expect(show()).toBeNull();
});

test.each([
  ["pt", "critical", "Grave:"],
  ["pt", "warning", "Atenção:"],
  ["pt", "info", "Para saber:"],
  ["en", "critical", "Serious:"],
  // Names that every object has are not a severity either.
  ["en", "constructor", "Attention:"],
  ["en", "__proto__", "Attention:"],
] as const)("how serious it is does not depend on the colour: %s %s", (lang, severity, word) => {
  render(<AlertsPanel onRestart={onRestart} t={copy[lang]} alerts={[alert({ severity, value: 90 })]} />);
  const [row] = screen.getAllByRole("listitem");
  expect(row.textContent?.startsWith(`${word} `)).toBe(true);
  expect(row.className).toMatch(/ border-\w+-\d+\/?\d* text-\w+-\d+$/);
  expect(row.querySelector("svg")?.getAttribute("aria-hidden")).toBe("true");
});

test.each<[Partial<Alert>, RegExp, RegExp]>([
  [{ code: "disk_full", value: 89.6 }, /^O disco está a 90%/, /^The disk is 90% full/],
  [
    { code: "usb_disk_full", value: 95.6 },
    /^O disco USB das cópias está a 96%/,
    /^The USB drive of the backups is 96% full/,
  ],
  [{ code: "usb_disk_full", value: null }, /esta aplicação não conhece/, /does not know/],
  [
    { code: "retention_damaged", value: null },
    /^A caixa não consegue ler quantas cópias antigas/,
    /^The box cannot read how many old backups/,
  ],
  [{ code: "temp_high", value: 91 }, /^O processador está a 91 °C/, /^The processor is at 91 °C/],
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
      onRestart={onRestart}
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
  expect(rows.map((row) => row.querySelector("strong")?.textContent)).toEqual([
    "Grave:",
    "Atenção:",
    "Para saber:",
    "Atenção:",
  ]);
  expect(document.body.textContent).not.toMatch(/Texto da caixa|Liga para/);
  // One that this app does not know looks like a warning, and never like good news.
  expect(rows[3].className).toBe(rows[1].className);
  expect(isPressing(alert({ severity: "apocalyptic" }))).toBe(true);
  expect(isPressing(alert({ severity: "info" }))).toBe(false);
});

test("the owner can do what the alert says, for any of the apps", () => {
  // The files and the shield have no other button for it.
  const apps = ["nextcloud", "adguard", "vaultwarden", "uptime-kuma", "syncthing", "actual-budget"];
  const down = apps.map((service) => alert({ code: "service_down", severity: "critical", service }));
  render(<AlertsPanel onRestart={onRestart} t={copy.pt} alerts={down} />);
  screen.getAllByRole("button", { name: /^Reiniciar: ./ }).forEach((button) => fireEvent.click(button));
  expect(onRestart.mock.calls).toEqual(apps.map((service) => [service]));
});

test("there is nothing to press for an app that is not known, or for another alert", () => {
  const odd = ["toString", "../nextcloud", null].map((service) => alert({ code: "service_down", service }));
  render(
    <AlertsPanel
      onRestart={onRestart}
      t={copy.pt}
      alerts={[...odd, alert({ value: 90, service: "nextcloud" })]}
    />
  );
  expect(screen.queryByRole("button")).toBeNull();
});

test("nothing that the box sends becomes a part of the page", () => {
  const html = `<img src=x onerror="alert(1)"><script>alert(1)</script>{n}`;
  const everywhere = { code: html, severity: html, service: html, pt: html, en: html };
  const number = { value: html as unknown as number };
  const { container } = render(
    <AlertsPanel
      onRestart={onRestart}
      t={copy.en}
      alerts={[
        alert({ ...everywhere, ...number }),
        alert({ ...everywhere, ...number, code: "disk_full" }),
        alert({ ...everywhere, code: "service_down" }),
      ]}
    />
  );
  expect(container.querySelector("img, script, button")).toBeNull();
  expect(container.innerHTML).not.toMatch(/onerror|alert\(1\)|\{n\}/);
  screen.getAllByRole("listitem").forEach((row) => {
    expect(row.textContent).toBe("Attention: " + copy.en.alertUnknown);
  });
});

test("a long list with the same alert twice is shown whole and without complaints", () => {
  const complaints = vi.spyOn(console, "error").mockImplementation(() => undefined);
  const many = Array.from({ length: 60 }, (_, i) => alert({ value: i, severity: i % 2 ? "info" : "critical" }));
  const { rerender } = render(<AlertsPanel onRestart={onRestart} t={copy.pt} alerts={many} />);
  expect(screen.getAllByRole("listitem")).toHaveLength(60);
  rerender(<AlertsPanel onRestart={onRestart} t={copy.pt} alerts={many.slice(0, 2)} />);
  expect(screen.getAllByRole("listitem")).toHaveLength(2);
  expect(complaints).not.toHaveBeenCalled();
  complaints.mockRestore();
});

test.each(["pt", "en"] as const)("every sentence has what it needs in %s", (lang) => {
  const t = copy[lang];
  const needs: Record<string, string[]> = {
    alertsCount: ["{n}"],
    alertDisk: ["{n}"],
    alertRam: ["{n}"],
    alertUsbDisk: ["{n}"],
    alertTemp: ["{n}"],
    alertReadings: ["{n}"],
    alertService: ["{service}"],
  };
  for (const key of Object.keys(copy.pt).filter((name) => /^(alert|severity)/.test(name))) {
    expect(t[key], key).toBeTruthy();
    expect(t[key].match(/\{\w+\}/g) ?? [], key).toEqual(needs[key] ?? []);
  }
});

test("the panel changes its words with the language, and the button keeps its app", () => {
  const down = [alert({ code: "service_down", severity: "critical", service: "syncthing" })];
  const { rerender } = render(<AlertsPanel onRestart={onRestart} t={copy.pt} alerts={down} />);
  expect(screen.getByRole("button", { name: "Reiniciar: Sincronização de Pastas" })).toBeTruthy();
  rerender(<AlertsPanel onRestart={onRestart} t={copy.en} alerts={down} />);
  const button = screen.getByRole("button", { name: "Restart: Folder Sync" });
  button.focus();
  expect(document.activeElement).toBe(button);
  fireEvent.click(button);
  expect(onRestart.mock.calls).toEqual([["syncthing"]]);
});
