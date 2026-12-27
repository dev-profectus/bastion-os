import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import App from "./App";
import vectors from "./protocol-vectors.json";
import { answerIsFrom, isThisComputer, pairingKey, pairingProof } from "./trust";

const CODE = "BSTN-TEST-CODE";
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
  paired_devices: [],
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

/** A box on the network. `code` is null for one that does not know the factory code. */
class Box {
  readonly secret = ed25519.utils.randomSecretKey();
  readonly publicKey = `ed25519:${bytesToHex(ed25519.getPublicKey(this.secret))}`;
  /** What it could read: only the requests made for its own key. */
  seen: Seen[] = [];
  /** A box from before TLS. */
  outdated = false;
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
    if (path === "/api/wizard/complete") {
      this.state = { ...this.state, wizard_completed: true };
      return [200, this.state];
    }
    return [200, proposal];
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

// --- the same bytes as bastion-core --------------------------------------------------------------

test("proofs and signatures are the ones bastion-core makes", async () => {
  const { pairing, response } = vectors;
  const key = await pairingKey(pairing.code, pairing.request.box_public_key);
  expect(bytesToHex(key)).toBe(pairing.stretched);
  expect(pairingProof(key, "client", pairing.request)).toBe(pairing.client_proof);
  expect(pairingProof(key, "box", pairing.request)).toBe(pairing.box_proof);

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
