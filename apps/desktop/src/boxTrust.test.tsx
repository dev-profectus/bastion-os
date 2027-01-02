import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import App from "./App";
import vectors from "./protocol-vectors.json";
import { answerIsFrom, fingerprintOf, isThisComputer, joinProof, pairingKey, paramsDigest, pairingProof, recoveryClaim } from "./trust";

const CODE = "BSTN-TEST-CODE";
const PAPER = "BSTN-TEST-ONLY-ABCD-2345-WXYZ";
const NEXT = "BSTN-TEST-ONLY-NEXT-2345-WXYZ";
const REAL = "https://192.168.1.10:8420";
const FAKE = "https://192.168.1.66:8420";
const hash = (data: string | Uint8Array) =>
  bytesToHex(sha256(typeof data === "string" ? utf8ToBytes(data) : data));

const proposal = {
  id: "act-1",
  action: "app.restart",
  tier: "yellow",
  status: "pending",
  params: { app_id: "adguard" },
  source: "user",
  title_pt: "",
  title_en: "",
  reason_pt: "",
  reason_en: "",
  created_at: "2026-12-25T00:00:00Z",
  resolved_at: null,
  result_message: null,
};

const stateOf = (over: object) => ({
  version: "1.6.1",
  mode: "live",
  telemetry: "waiting",
  box_name: "Bastion Casa",
  box_fingerprint: "SHA256:TEST",
  language: "pt",
  paired: true,
  wizard_completed: true,
  emergency_kit_printed: true,
  recovery_kit: "0123456789abcdef" as string | null,
  recovery_kit_saved: true,
  paired_devices: [{ device_id: "dev-1", device_name: "PC", public_key: devicePublic }],
  hardware: {
    profile: "",
    cpu_percent: null,
    cpu_temp_c: null,
    ram_total_mb: 0,
    ram_used_mb: 0,
    ollama_loaded: false,
    ollama_model: "",
    raid_status: "UNKNOWN",
    disks: [],
    usb_backup_connected: false,
    usb_backup_label: null,
  },
  apps: {},
  backup: {
    target: "none",
    last_snapshot_at: null,
    last_status: "never",
    encrypted_aes256: true,
    snapshots_count: 0,
  },
  pending_actions: [],
  alerts: [],
  ...over,
});

interface Seen {
  method: string;
  path: string;
  body: string;
  nonce: string;
}
interface Reply {
  status: number;
  body: string;
  signature: string | null;
}

/** A box on the network. `code` is null for one that knows neither the code nor the Kit. */
class Box {
  readonly secret = ed25519.utils.randomSecretKey();
  readonly publicKey = `ed25519:${bytesToHex(ed25519.getPublicKey(this.secret))}`;
  /** What it could read: only the requests made for its own key. */
  seen: Seen[] = [];
  /** The code of an invitation; null for a box that does not know them yet. */
  invite: string | null = null;
  /** A box from before TLS. */
  outdated = false;
  private kits = 0;
  /** Lets a test change an answer after it was signed. */
  tamper: (reply: Reply, asked: Seen) => Reply = (reply) => reply;

  constructor(
    private code: string | null,
    public state: ReturnType<typeof stateOf>
  ) {}

  async answer(asked: Seen): Promise<Reply> {
    this.seen.push(asked);
    const [status, data] = await this.content(asked);
    const body = JSON.stringify(data);
    const message = [
      "bastion-response-v1",
      asked.method,
      asked.path,
      asked.nonce,
      hash(asked.body),
      String(status),
      hash(body),
    ].join("\n");
    const signature = bytesToHex(ed25519.sign(utf8ToBytes(message), this.secret));
    return this.tamper({ status, body, signature }, asked);
  }

  private async content({ path, body }: Seen): Promise<[number, unknown]> {
    if (path === "/api/state") return [200, this.state];
    if (path === "/api/audit") return [200, { chain_valid: true, count: 0, events: [] }];
    if (path === "/api/ai/status")
      return [200, { reachable: false, url: "", model: "", keep_alive: "", ram_when_loaded_mb: 0 }];
    if (path === "/api/wizard/pair") {
      const asked = JSON.parse(body);
      const device = { device_id: "dev-1" };
      const recovery_key = this.state.wizard_completed ? null : "BSTN-RECOVERY-KEY";
      if (this.code === null)
        return [200, { device, recovery_key, box_proof: asked.proof }];
      const key = await pairingKey(this.code, this.publicKey);
      const about = { ...asked, box_public_key: this.publicKey };
      if (asked.proof !== pairingProof(key, "client", about))
        return [403, { detail: "Words of the box" }];
      this.state = { ...this.state, paired: true };
      return [200, { device, recovery_key, box_proof: pairingProof(key, "box", about) }];
    }
    if (path === "/api/devices/join") {
      if (this.invite === null) return [404, { detail: "Not Found" }];
      const { proof, ...asked } = JSON.parse(body);
      if (this.code === null) return [200, { box_proof: proof }];
      const key = await pairingKey(this.invite, this.publicKey);
      const about = { ...asked, box_public_key: this.publicKey };
      if (proof !== joinProof(key, "client", about)) return [403, { detail: "Words of the box" }];
      const { device_name, device_public_key: public_key } = asked;
      const params = { device_name, fingerprint: fingerprintOf(public_key), public_key };
      const card = { ...proposal, action: "device.add", tier: "red", params };
      this.state = { ...this.state, pending_actions: [card] as never[] };
      return [200, { box_proof: joinProof(key, "box", about) }];
    }
    if (path === "/api/recovery/claim") {
      const asked = JSON.parse(body);
      const { signature, boxProof } = recoveryClaim(PAPER, {
        ...asked,
        box_public_key: this.publicKey,
      });
      if (this.code === null) return [200, { ...this.newKit(), box_proof: asked.signature }];
      if (asked.signature !== signature) return [403, { detail: "Words of the box" }];
      const taken = [{ device_id: "dev-2", device_name: "PC", public_key: asked.device_public_key }];
      this.state = { ...this.state, paired_devices: taken };
      return [200, { ...this.newKit(), box_proof: boxProof }];
    }
    if (path === "/api/recovery/renew") return [200, this.newKit()];
    if (path === "/api/recovery/confirm") {
      this.state = { ...this.state, recovery_kit_saved: true };
      return [200, this.state];
    }
    if (path === "/api/wizard/complete") {
      this.state = { ...this.state, wizard_completed: true };
      return [200, this.state];
    }
    return [200, proposal];
  }

  private newKit() {
    const recovery_kit = `${++this.kits}`.repeat(16);
    this.state = { ...this.state, recovery_kit, recovery_kit_saved: false };
    return { recovery_key: NEXT, recovery_kit };
  }

  body = (path: string) => JSON.parse(this.seen.find((s) => s.path === path)?.body ?? "null");
}

const deviceKey = ed25519.utils.randomSecretKey();
const devicePublic = `ed25519:${bytesToHex(ed25519.getPublicKey(deviceKey))}`;
let kept: string[];
let invoked: { command: string; args: Record<string, unknown> }[];

/** Like `tls.rs`: a request reaches whoever holds the key it was made for, and nobody else. */
function network(boxes: Record<string, Box>, announced = Object.keys(boxes)) {
  const at = (url: unknown) => {
    const box = boxes[String(url)];
    if (!box) throw "silent";
    if (box.outdated) throw "outdated";
    return box;
  };
  const invoke = async (command: string, args: Record<string, unknown>) => {
    invoked.push({ command, args });
    const known: Record<string, () => unknown> = {
      box_key: () => at(args.url).publicKey,
      box_request: async () => {
        const box = at(args.url);
        if (args.boxKey !== box.publicKey) throw "unproven";
        const { method, path, nonce } = args as unknown as Seen;
        const reply = await box.answer({ method, path, nonce, body: String(args.body ?? "") });
        const body = bytesToHex(utf8ToBytes(reply.body));
        return { ...reply, body, content_type: "application/json" };
      },
      discover_appliances: () => [
        ...announced.map((url) => ({ name: "Bastion", host: "b", api_url: url, mode: "live" })),
        { name: "Sandbox", host: "127.0.0.1", api_url: "http://127.0.0.1:8420", mode: "sandbox" },
      ],
      get_or_create_device_identity: () => ({
        device_name: "PC",
        public_key: devicePublic,
        key_path: "",
      }),
      load_box_keys: () => [...kept],
      keep_box_key: () => void kept.push(String(args.publicKey)),
      sign_approval: () => ({ device_public_key: devicePublic, signature: "approval" }),
      sign_rejection: () => ({ device_public_key: devicePublic, signature: "rejection" }),
      sign_wizard: () => ({ device_public_key: devicePublic, signature: "wizard" }),
      sign_kit: () => ({ device_public_key: devicePublic, signature: "kit" }),
    };
    return await known[command]();
  };
  vi.stubGlobal("__TAURI_INTERNALS__", { invoke });
  vi.stubGlobal("fetch", inTheClear);
}
const inTheClear = vi.fn(() => Promise.reject(new TypeError("Failed to fetch")));

const pending = "Ações a Aguardar a Tua Confirmação";
const askForCode = () => screen.findByText(/ainda não confirmou esta caixa/);
const warning = () => screen.queryByText(/nenhuma das caixas que este computador conhece/);
const unproven = () => screen.findByText(/não provou ser a tua caixa/);

function typeCode(code = CODE) {
  fireEvent.change(screen.getByPlaceholderText("BSTN-XXXX-XXXX"), { target: { value: code } });
  fireEvent.click(screen.getByRole("button", { name: /Emparelhar/ }));
}

beforeEach(() => {
  kept = [];
  invoked = [];
});
afterEach(() => {
  cleanup();
  expect(inTheClear).not.toHaveBeenCalled();
  vi.unstubAllGlobals();
});

// --- a fake box ---------------------------------------------------------------------------------

test.each(["live", "sandbox"])(
  "a box this computer never confirmed shows nothing, even calling itself %s",
  async (mode) => {
    const own = new Box(CODE, stateOf({}));
    kept = [own.publicKey];
    const fake = new Box(null, stateOf({ mode, box_name: "Falsa", pending_actions: [proposal] }));
    network({ [FAKE]: fake });
    render(<App />);

    await askForCode();
    expect(warning()).toBeTruthy();
    expect(screen.queryByText("Falsa")).toBeNull();
    expect(screen.queryByText(pending)).toBeNull();
    expect(screen.queryByText(/Usar código Sandbox/)).toBeNull();
    expect(fake.seen).toEqual([]);
  }
);

test("a fake box learns neither the code nor how to pass for the real one", async () => {
  const fake = new Box(null, stateOf({ wizard_completed: false, paired: false }));
  network({ [FAKE]: fake });
  render(<App />);
  await askForCode();
  typeCode();

  await unproven();
  expect(kept).toEqual([]);
  expect(JSON.stringify(fake.seen)).not.toContain(CODE);
  expect(screen.queryByText("BSTN-RECOVERY-KEY")).toBeNull();
  // What it received was made for its own key, so the real box refuses it.
  const real = new Box(CODE, stateOf({ wizard_completed: false, paired: false }));
  const relayed = { method: "POST", path: "/api/wizard/pair", nonce: "", body: fake.seen.at(-1)!.body };
  expect((await real.answer(relayed)).status).toBe(403);
});

test("the words of an unconfirmed box are not shown", async () => {
  network({ [REAL]: new Box(CODE, stateOf({ wizard_completed: false, paired: false })) });
  render(<App />);
  await askForCode();
  typeCode("BSTN-WRONG");

  await screen.findByText(/A caixa recusou/);
  expect(screen.queryByText(/Words of the box/)).toBeNull();
});

test.each([[[FAKE, REAL]], [[REAL, FAKE]]])("among %s the known box is opened", async (order) => {
  const real = new Box(CODE, stateOf({ box_name: "A Verdadeira" }));
  const fake = new Box(null, stateOf({ box_name: "Falsa" }));
  kept = [real.publicKey];
  network(Object.fromEntries(order.map((url) => [url, url === REAL ? real : fake])));
  render(<App />);

  await screen.findByText("A Verdadeira");
  expect(fake.seen).toEqual([]);
});

test("a box that does not encrypt is not opened, even if this computer knows it", async () => {
  const old = new Box(CODE, stateOf({ box_name: "Antiga" }));
  old.outdated = true;
  kept = [old.publicKey];
  network({ [REAL]: old });
  render(<App />);

  await screen.findByText(/ainda não cifra a ligação/);
  expect(screen.queryByText("Antiga")).toBeNull();
  expect(old.seen).toEqual([]);
});

test("an announcement cannot take the app out of TLS", async () => {
  const box = new Box(CODE, stateOf({}));
  kept = [box.publicKey];
  network({ [REAL]: box }, [REAL.replace("https:", "http:")]);
  render(<App />);

  await screen.findByText("Bastion Casa");
  expect(invoked.filter((i) => i.args?.url).every((i) => i.args.url === REAL)).toBe(true);
});

test("a box that takes the place of the real one reads nothing", async () => {
  const real = new Box(CODE, stateOf({}));
  const fake = new Box(null, stateOf({ box_name: "Falsa" }));
  kept = [real.publicKey];
  const boxes = { [REAL]: real };
  network(boxes);
  render(<App />);
  await screen.findByText("Bastion Casa");
  boxes[REAL] = fake;

  fireEvent.click(screen.getByTitle("Refresh"));

  await unproven();
  expect(fake.seen).toEqual([]);
});

// --- answers changed on the way ------------------------------------------------------------------

const changes: [string, (reply: Reply) => Reply][] = [
  ["changed", (r) => ({ ...r, body: r.body.replace("Bastion Casa", "Outra Casa") })],
  ["unsigned", (r) => ({ ...r, signature: null })],
  ["given another status", (r) => ({ ...r, status: 201 })],
];

test.each(changes)("an answer that was %s is not used", async (_, change) => {
  const box = new Box(CODE, stateOf({ pending_actions: [proposal] }));
  kept = [box.publicKey];
  box.tamper = (reply, asked) => (asked.path === "/api/state" ? change(reply) : reply);
  network({ [REAL]: box });
  render(<App />);

  await unproven();
  expect(screen.queryByText(pending)).toBeNull();
});

test("an old answer is not used again", async () => {
  const box = new Box(CODE, stateOf({ pending_actions: [proposal] }));
  kept = [box.publicKey];
  let first: Reply | undefined;
  box.tamper = (reply, asked) =>
    asked.path === "/api/state" ? (first ??= reply) : reply;
  network({ [REAL]: box });
  render(<App />);
  await screen.findByText(pending);
  box.state = stateOf({});

  fireEvent.click(screen.getByTitle("Refresh"));

  await unproven();
});

// --- the owner -----------------------------------------------------------------------------------

test("pairing keeps the box and the setup is signed for that pairing", async () => {
  const box = new Box(CODE, stateOf({ wizard_completed: false, paired: false }));
  network({ [REAL]: box });
  render(<App />);
  await askForCode();
  typeCode(` ${CODE.toLowerCase()} `);

  fireEvent.click(await screen.findByRole("button", { name: "Continuar" }));
  expect(kept).toEqual([box.publicKey]);
  expect(screen.getByText("BSTN-RECOVERY-KEY")).toBeTruthy();
  fireEvent.click(screen.getByRole("checkbox"));
  fireEvent.click(screen.getByRole("button", { name: "Entrar na Minha Cloud" }));

  await screen.findByText("Bastion Casa");
  expect(invoked.find((i) => i.command === "sign_wizard")?.args).toEqual({
    boxPublicKey: box.publicKey,
    deviceId: "dev-1",
    enableApps: ["nextcloud", "adguard"],
    backupTarget: "usb",
    emergencyKitPrinted: true,
  });
  expect(box.body("/api/wizard/complete")).toMatchObject({
    device_public_key: devicePublic,
    signature: "wizard",
  });
});

test("the setup only offers places that exist, and signs for the one chosen", async () => {
  const box = new Box(CODE, stateOf({ wizard_completed: false, paired: false }));
  network({ [REAL]: box });
  render(<App />);
  await askForCode();
  typeCode(CODE);

  const local = await screen.findByRole("button", { name: "Disco da Própria Caixa" });
  expect(screen.queryByRole("button", { name: /Cloud Encriptada/ })).toBeNull();
  expect(screen.queryByText(/perdem-se se o disco avariar/)).toBeNull();
  fireEvent.click(local);
  expect(screen.getByText(/perdem-se se o disco avariar/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Continuar" }));
  fireEvent.click(screen.getByRole("checkbox"));
  fireEvent.click(screen.getByRole("button", { name: "Entrar na Minha Cloud" }));

  await screen.findByText("Bastion Casa");
  expect(invoked.filter((i) => i.command === "sign_wizard").at(-1)?.args).toMatchObject({
    backupTarget: "local",
  });
  expect(box.body("/api/wizard/complete")).toMatchObject({ backup_target: "local" });
});

test.each([
  ["vaultwarden", /Cofre de Palavras-passe/, /não aceita registos novos/],
  ["uptime-kuma", /Monitor de Serviços/, /Cria já a conta/],
  ["syncthing", /Sincronização de Pastas/, /Define já uma palavra-passe/],
  ["actual-budget", /Orçamento Familiar/, /Define já a palavra-passe/],
])("%s is off in the setup until it is chosen, and then it is signed for", async (id, name, hint) => {
  const app = (id: string) => ({
    id,
    enabled: false,
    status: "stopped" as const,
    version: "1",
    ram_mb: 0,
    auto_heal_attempts: 0,
    needs_attention: false,
    extra: {},
  });
  const apps = Object.fromEntries(
    ["nextcloud", "adguard", "vaultwarden", "uptime-kuma", "syncthing", "actual-budget"].map((id) => [id, app(id)])
  );
  const box = new Box(CODE, stateOf({ wizard_completed: false, paired: false, apps }));
  network({ [REAL]: box });
  render(<App />);
  await askForCode();
  typeCode(CODE);

  const choice = await screen.findByRole("checkbox", { name });
  expect((choice as HTMLInputElement).checked).toBe(false);
  expect(screen.queryByText(hint)).toBeNull();
  fireEvent.click(choice);
  expect(screen.getByText(hint)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Continuar" }));
  fireEvent.click(screen.getByRole("checkbox"));
  fireEvent.click(screen.getByRole("button", { name: "Entrar na Minha Cloud" }));

  await waitFor(() =>
    expect(invoked.find((i) => i.command === "sign_wizard")?.args).toMatchObject({
      enableApps: ["nextcloud", "adguard", id],
    })
  );
});

test("a computer paired before this check confirms its box with the code, once", async () => {
  const box = new Box(CODE, stateOf({}));
  network({ [REAL]: box });
  render(<App />);
  await askForCode();
  expect(warning()).toBeNull();
  typeCode();

  await screen.findByText("Bastion Casa");
  expect(kept).toEqual([box.publicKey]);
  cleanup();
  render(<App />);
  await screen.findByText("Bastion Casa");
  expect(box.seen.filter((s) => s.path === "/api/wizard/pair")).toHaveLength(1);
});

test("a rejection is signed for this box and this proposal", async () => {
  const box = new Box(CODE, stateOf({ pending_actions: [proposal] }));
  kept = [box.publicKey];
  network({ [REAL]: box });
  render(<App />);
  await screen.findByText(pending);

  fireEvent.click(screen.getByRole("button", { name: "Cancelar" }));

  await waitFor(() =>
    expect(box.body("/api/actions/act-1/reject")).toEqual({
      device_public_key: devicePublic,
      signature: "rejection",
    })
  );
  expect(invoked.find((i) => i.command === "sign_rejection")?.args).toEqual({
    boxPublicKey: box.publicKey,
    proposalId: "act-1",
  });
});

test("an approval is signed for this box, this proposal and what the card shows", async () => {
  const box = new Box(CODE, stateOf({ pending_actions: [proposal] }));
  kept = [box.publicKey];
  network({ [REAL]: box });
  render(<App />);
  await screen.findByText(pending);

  const confirm = screen.getByRole("button", { name: /Confirmar/ }) as HTMLButtonElement;
  await waitFor(() => expect(confirm.disabled).toBe(false), { timeout: 3000 });
  fireEvent.click(confirm);

  await waitFor(() =>
    expect(box.body("/api/actions/act-1/approve")).toMatchObject({
      device_public_key: devicePublic,
      signature: "approval",
    })
  );
  expect(invoked.find((i) => i.command === "sign_approval")?.args).toEqual({
    boxPublicKey: box.publicKey,
    proposalId: "act-1",
    action: "app.restart",
    paramsSha256: hash('{"app_id":"adguard"}'),
  });
});

// --- the Emergency Kit ---------------------------------------------------------------------------

const lostControl = () => screen.queryAllByText(/já não controla esta caixa/);
const kitToSave = () => screen.queryAllByText(/Falta guardares um Kit de Emergência novo/);
const signedSteps = () => invoked.filter((i) => i.command === "sign_kit").map((i) => i.args);
const stranger = [{ device_id: "dev-9", device_name: "PC", public_key: "ed25519:other" }];

function typeKit(key = PAPER) {
  fireEvent.change(screen.getByLabelText("Chave de Recuperação"), { target: { value: key } });
  fireEvent.click(screen.getByRole("button", { name: "Recuperar a caixa" }));
}

function saveKit() {
  const done = screen.getByRole("button", { name: "Já guardei este Kit" }) as HTMLButtonElement;
  expect(done.disabled).toBe(true);
  fireEvent.click(screen.getByRole("checkbox"));
  fireEvent.click(done);
}

test("a new computer takes the box over with the Kit and saves the next one", async () => {
  const box = new Box(CODE, stateOf({ paired_devices: stranger }));
  network({ [REAL]: box });
  render(<App />);
  await askForCode();
  fireEvent.click(screen.getByRole("button", { name: "Recuperar com Kit de Emergência" }));
  typeKit(` ${PAPER.toLowerCase().replace(/-/g, " ")} `);

  await screen.findByText(NEXT);
  expect(kept).toEqual([box.publicKey]);
  expect(JSON.stringify(box.seen)).not.toMatch(/TEST.?ONLY/i);
  saveKit();

  await screen.findByText("Bastion Casa");
  expect(signedSteps()).toEqual([
    { boxPublicKey: box.publicKey, step: "confirm", kit: "1".repeat(16) },
  ]);
  expect(box.body("/api/recovery/confirm")).toEqual({
    device_public_key: devicePublic,
    signature: "kit",
  });
  expect(screen.queryByText(NEXT)).toBeNull();
  expect([lostControl(), kitToSave()]).toEqual([[], []]);
});

test("a fake box learns nothing from the Kit and cannot hand out one of its own", async () => {
  const fake = new Box(null, stateOf({}));
  network({ [FAKE]: fake });
  render(<App />);
  await askForCode();
  fireEvent.click(screen.getByRole("button", { name: "Recuperar com Kit de Emergência" }));
  typeKit();

  await unproven();
  expect(kept).toEqual([]);
  expect(screen.queryByText(NEXT)).toBeNull();
  expect(JSON.stringify(fake.seen)).not.toMatch(/TEST.?ONLY/i);
  const real = new Box(CODE, stateOf({}));
  const relayed = { method: "POST", path: "/api/recovery/claim", nonce: "", body: fake.seen.at(-1)!.body };
  expect((await real.answer(relayed)).status).toBe(403);
});

test("a Kit that does not open the box says so in the words of the app", async () => {
  const box = new Box(CODE, stateOf({}));
  network({ [REAL]: box });
  render(<App />);
  await askForCode();
  fireEvent.click(screen.getByRole("button", { name: "Recuperar com Kit de Emergência" }));
  fireEvent.change(screen.getByLabelText("Chave de Recuperação"), { target: { value: CODE } });
  const recover = screen.getByRole("button", { name: "Recuperar a caixa" }) as HTMLButtonElement;
  expect(recover.disabled).toBe(true); // the code on the label is not a Kit
  typeKit(NEXT);

  await screen.findByText(/A caixa recusou este Kit/);
  expect(screen.queryByText(/Words of the box/)).toBeNull();
  expect(kept).toEqual([]);
  expect(recover.disabled).toBe(false);
});

test("a box without a saved Kit asks for one until it is saved", async () => {
  const box = new Box(CODE, stateOf({ recovery_kit: null, recovery_kit_saved: false }));
  kept = [box.publicKey];
  network({ [REAL]: box });
  render(<App />);
  await waitFor(() => expect(kitToSave()).toHaveLength(1));

  fireEvent.click(screen.getByRole("button", { name: "Resolver" }));
  fireEvent.click(await screen.findByRole("button", { name: "Criar novo Kit" }));
  await screen.findByText(NEXT);
  fireEvent.click(screen.getByRole("button", { name: "Mais tarde" }));
  expect(kitToSave()).toHaveLength(1);

  // The next one is asked for with the name of the last, even one made after the page was read.
  fireEvent.click(screen.getByRole("button", { name: "Criar novo Kit" }));
  await screen.findByText(NEXT);
  saveKit();
  await waitFor(() => expect(kitToSave()).toHaveLength(0));
  await screen.findByText(/recuperas a caixa com o Kit que guardaste/);
  const steps = signedSteps().map(({ step, kit }) => [step, kit]);
  expect(steps).toEqual([
    ["renew", null],
    ["renew", "1".repeat(16)],
    ["confirm", "2".repeat(16)],
  ]);
});

test("a computer that lost the box is told, and can only recover it", async () => {
  const box = new Box(CODE, stateOf({ paired_devices: stranger, recovery_kit_saved: false }));
  kept = [box.publicKey];
  network({ [REAL]: box });
  render(<App />);
  await waitFor(() => expect(lostControl()).toHaveLength(1));
  expect(kitToSave()).toHaveLength(0);

  fireEvent.click(screen.getByRole("button", { name: "Resolver" }));
  await screen.findByLabelText("Chave de Recuperação");
  expect(screen.queryByRole("button", { name: "Criar novo Kit" })).toBeNull();
  typeKit(NEXT);
  await screen.findByText(/A caixa recusou este Kit/);
  typeKit();
  await screen.findByText(NEXT);
  saveKit();

  await waitFor(() => expect(lostControl()).toHaveLength(0));
  expect(kept).toContain(box.publicKey);
});

// --- the same bytes as bastion-core --------------------------------------------------------------

test("proofs and signatures are the ones bastion-core makes", async () => {
  const { pairing, response } = vectors;
  const key = await pairingKey(pairing.code, pairing.request.box_public_key);
  expect(bytesToHex(key)).toBe(pairing.stretched);
  expect(pairingProof(key, "client", pairing.request)).toBe(pairing.client_proof);
  expect(pairingProof(key, "box", pairing.request)).toBe(pairing.box_proof);

  const { recovery } = vectors;
  expect(recoveryClaim(recovery.recovery_key, recovery.request)).toEqual({
    signature: recovery.signature,
    boxProof: recovery.box_proof,
  });

  const said = { ...response, request: "{}", body: utf8ToBytes(response.body) };
  expect(answerIsFrom(response.public_key, response.signature, said)).toBe(true);
  const other = { method: "GET", target: "/", nonce: "00", request: "", status: 200, body: hexToBytes("00") };
  for (const [field, value] of Object.entries(other))
    expect(answerIsFrom(response.public_key, response.signature, { ...said, [field]: value })).toBe(false);
  for (const bad of [null, "", "zz", "00".repeat(64)])
    expect(answerIsFrom(response.public_key, bad, said)).toBe(false);
  expect(answerIsFrom("ed25519:zz", response.signature, said)).toBe(false);
});

test.each([
  ["http://127.0.0.1:8420", true],
  ["http://localhost:8420", true],
  ["http://192.168.1.10:8420", false],
  ["http://127.0.0.1.evil.example:8420", false],
  ["http://127.0.0.1@192.168.1.66:8420", false],
  ["http://localhost.local:8420", false],
  ["not an address", false],
])("%s is this computer: %s", (url, expected) => {
  expect(isThisComputer(url)).toBe(expected);
});

test("the code of an invitation is proved with the same words as the box", () => {
  const { stretched, request, client_proof, box_proof } = vectors.join;
  const key = hexToBytes(stretched);
  expect(joinProof(key, "client", request)).toBe(client_proof);
  expect(joinProof(key, "box", request)).toBe(box_proof);
});

test("parameters with accents are signed as the box reads them", () => {
  const { params, sha256: expected } = vectors.params;
  expect(paramsDigest(params)).toBe(expected);
  expect(paramsDigest(Object.fromEntries(Object.entries(params).reverse()))).toBe(expected);
});

// --- one more computer ---------------------------------------------------------------------------

const INVITE = "ADD-AB23-CD45";
const OTHERS = [{ device_id: "dev-9", device_name: "Outro", public_key: `ed25519:${"9".repeat(64)}` }];
const askedToJoin = async (box: Box, code = INVITE) => {
  network({ [REAL]: box });
  render(<App />);
  await askForCode();
  typeCode(code);
};

test.each(["approved", "refused"])("a computer that asks waits for the other: %s", async (end) => {
  vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
  try {
    const box = new Box(CODE, stateOf({ paired_devices: OTHERS }));
    box.invite = INVITE;
    await askedToJoin(box, ` ${INVITE.toLowerCase()}`);
    await screen.findByText("Confirma no outro computador");
    expect(screen.getByText(fingerprintOf(devicePublic))).toBeTruthy();
    expect(screen.queryByText(pending)).toBeNull(); // it does not decide about itself
    expect(kept).toEqual([box.publicKey]);
    expect(JSON.stringify(box.seen).toUpperCase()).not.toContain(INVITE);

    const mine = { device_id: "dev-1", device_name: "PC", public_key: devicePublic };
    const paired_devices = end === "approved" ? [...OTHERS, mine] : OTHERS;
    box.state = { ...box.state, pending_actions: [], paired_devices };
    await vi.advanceTimersByTimeAsync(5000);
    if (end === "approved") {
      expect(await screen.findByText("Este computador já tem acesso à caixa.")).toBeTruthy();
      expect(screen.queryByText(/já não controla/)).toBeNull();
      return;
    }
    await screen.findByText("O pedido terminou sem acesso");
    fireEvent.click(screen.getByRole("button", { name: "Continuar" }));
    fireEvent.click(await screen.findByRole("button", { name: "Resolver" }));
    // From here it can ask again, without the Kit.
    const again = screen.getByPlaceholderText("ADD-XXXX-XXXX");
    const ask = screen.getByRole("button", { name: "Pedir acesso" }) as HTMLButtonElement;
    expect(ask.disabled).toBe(true);
    fireEvent.change(again, { target: { value: INVITE } });
    fireEvent.click(ask);
    await screen.findByText("Confirma no outro computador");
  } finally {
    vi.useRealTimers();
  }
});

test.each([
  ["a wrong code", "ADD-AAAA-AAAA", /já foi usado/],
  ["a box that does not know invitations", null, /ainda não aceita mais computadores/],
])("%s is told in words of the app", async (_, invite, text) => {
  const box = new Box(CODE, stateOf({ paired_devices: OTHERS }));
  box.invite = invite;
  await askedToJoin(box);
  await screen.findByText(text);
  expect(screen.queryByText(/Words of the box/)).toBeNull();
  expect(kept).toEqual([]);
});

test("a fake box that takes the code proves nothing with it", async () => {
  const fake = new Box(null, stateOf({}));
  fake.invite = INVITE;
  await askedToJoin(fake);
  await unproven();
  expect(kept).toEqual([]);
});

test("the fingerprint to compare comes from the key that is signed, not from the box", async () => {
  const public_key = `ed25519:${"7".repeat(64)}`;
  const params = { device_name: "PC novo", fingerprint: "AAAAAAAAAAAA", public_key };
  const card = { ...proposal, action: "device.add", tier: "red", params };
  const box = new Box(CODE, stateOf({ pending_actions: [card] }));
  kept = [box.publicKey];
  network({ [REAL]: box });
  render(<App />);
  await screen.findByText("Dar acesso a mais um computador");
  const told = screen.getByText(/Confirma só se o computador novo mostrar/);
  expect(told.textContent).toContain(fingerprintOf(public_key));
  expect(told.textContent).not.toContain("AAAAAAAAAAAA");
});

test("the wait can be left, and says when the box does not answer", async () => {
  vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
  try {
    const box = new Box(CODE, stateOf({ paired_devices: OTHERS }));
    box.invite = INVITE;
    await askedToJoin(box);
    await screen.findByText("Confirma no outro computador");
    network({});
    await vi.advanceTimersByTimeAsync(5000);
    expect((await screen.findByRole("alert")).textContent).toMatch(/não respondeu/);
    fireEvent.click(screen.getByRole("button", { name: /Sair desta página/ }));
    await screen.findByRole("button", { name: "Resolver" });

    // It was let in meanwhile.
    const mine = { device_id: "dev-1", device_name: "PC", public_key: devicePublic };
    box.state = { ...box.state, pending_actions: [], paired_devices: [...OTHERS, mine] };
    network({ [REAL]: box });
    await vi.advanceTimersByTimeAsync(60_000);
    expect(await screen.findByText("Este computador já tem acesso à caixa.")).toBeTruthy();
  } finally {
    vi.useRealTimers();
  }
});
