import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";
import { knownAction } from "./actions";
import { BackupRetention } from "./BackupRetention";
import { copy } from "./i18n";
import { retentionOf } from "./retention";
import type { BackupState } from "./types";

const t = copy.pt;
const USUAL = { keep_daily: 7, keep_weekly: 4, keep_monthly: 6 };

const element = (backup: object, onPropose = vi.fn()) => (
  <BackupRetention t={t} backup={backup as BackupState} onPropose={onPropose} />
);

function show(backup: object) {
  const onPropose = vi.fn();
  const page = render(element(backup, onPropose));
  return { onPropose, ...page };
}

const field = (name: RegExp) => screen.getByLabelText(name) as HTMLInputElement;
const type = (name: RegExp, value: string) => fireEvent.change(field(name), { target: { value } });
const ask = () => screen.getByRole("button", { name: t.keepPropose }) as HTMLButtonElement;

afterEach(cleanup);

test.each([{}, { retention: null }, { retention: { ...USUAL, keep_daily: 99 } }, { retention: "7" }])(
  "a box that does not say how many it keeps has no form: %o",
  (backup) => {
    expect(show(backup).container.innerHTML).toBe("");
  }
);

test("it says how many stay, and there is nothing to ask for without a change", () => {
  show({ retention: USUAL });
  expect(screen.getByTestId("backup-retention").textContent).toBe(
    "Cópias antigas que ficam: 7 diárias · 4 semanais · 6 mensais"
  );
  expect(ask().disabled).toBe(true);
});

test("a change is only asked for, with the three numbers, and what it removes is said", () => {
  const { onPropose } = show({ retention: USUAL });
  type(/^Diárias/, "30");
  expect(screen.queryByText(t.keepFewer)).toBeNull();
  type(/^Semanais/, "1");
  expect(screen.getByText(t.keepFewer)).toBeTruthy();
  fireEvent.click(ask());
  expect(onPropose.mock.calls).toEqual([
    ["backup.policy", { keep_daily: 30, keep_weekly: 1, keep_monthly: 6 }],
  ]);
  // It is the box that says what it goes by.
  expect(screen.getByTestId("backup-retention").textContent).toMatch(/7 diárias · 4 semanais/);
});

test.each([
  [/^Diárias/, "2"],
  [/^Diárias/, "31"],
  [/^Diárias/, ""],
  [/^Diárias/, "7.5"],
  [/^Diárias/, "-7"],
  [/^Diárias/, "1e1"],
  [/^Semanais/, "0"],
  [/^Semanais/, "13"],
  [/^Mensais/, "0"],
  [/^Mensais/, "13"],
])("%s does not take %s", (name, value) => {
  const { onPropose } = show({ retention: USUAL });
  type(name, value);
  expect(ask().disabled).toBe(true);
  expect(field(name).getAttribute("aria-invalid")).toBe("true");
  fireEvent.submit(ask().form!);
  expect(onPropose).not.toHaveBeenCalled();
});

test("one that is damaged is said to be, and can be put right", () => {
  const { onPropose } = show({ retention: null, retention_damaged: true });
  expect(screen.getByRole("alert").textContent).toBe(t.keepDamaged);
  fireEvent.click(ask());
  expect(onPropose).toHaveBeenCalledWith("backup.policy", USUAL);
});

test("what is being typed stays while the box says the same, and goes when that changes", () => {
  const { rerender } = show({ retention: USUAL });
  type(/^Diárias/, "20");
  rerender(element({ retention: { ...USUAL } }));
  expect(field(/^Diárias/).value).toBe("20");
  rerender(element({ retention: { ...USUAL, keep_daily: 14 } }));
  expect(field(/^Diárias/).value).toBe("14");
});

test("the title of the card has the numbers that are signed, and only real ones", () => {
  const params = { keep_daily: 3, keep_weekly: 1, keep_monthly: 1 };
  expect(knownAction("backup.policy", params)).toMatchObject({
    tier: "red",
    pt: "Guardar 3 cópias diárias, 1 semanais e 1 mensais",
  });
  for (const bad of [{}, { ...params, keep_daily: "30 dias" }, { ...params, more: 1 }]) {
    expect(retentionOf(bad)).toBeNull();
    expect(knownAction("backup.policy", bad)?.pt).toBe(
      "Alterar quantas cópias antigas ficam guardadas"
    );
  }
});
