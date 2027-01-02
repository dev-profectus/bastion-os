/**
 * The app's own code against a real bastion-core, through the real `tls.rs`, with and without
 * someone in the middle. It needs both, so it only runs when it is told which Python has the core:
 *
 *   cargo build --example tls_bridge      (in src-tauri)
 *   BASTION_E2E=<python> npx vitest run e2e
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";
import { spawn, type ChildProcess } from "node:child_process";
import { resolve } from "node:path";
import { createInterface } from "node:readline";
import { afterAll, beforeAll, describe, expect, test, vi } from "vitest";
import { api, connect, loadBoxKeys } from "../src/api";
import { fingerprintOf } from "../src/trust";

const python = process.env.BASTION_E2E;
const CODE = "BSTN-4829-K7Q2";
/** What the app believes to be the address of the box. Where it leads is up to the network. */
const BOX = "https://192.168.1.10:8420";

/** What `lib.rs` keeps and signs with on one computer; `protocol-vectors.json` ties the messages. */
class Computer {
  private readonly secret = ed25519.utils.randomSecretKey();
  readonly device_public_key = `ed25519:${bytesToHex(ed25519.getPublicKey(this.secret))}`;
  readonly boxes: string[] = [];

  constructor(readonly device_name: string) {}

  sign(command: string, a: Record<string, unknown>) {
    const message =
      command === "sign_kit"
        ? `recovery.${a.step}:${a.boxPublicKey}:${a.kit ?? "none"}`
        : command === "sign_approval"
          ? `approve:${a.boxPublicKey}:${a.proposalId}:${a.action}:${a.paramsSha256}`
          : command === "sign_logs"
            ? `logs.read:${a.boxPublicKey}:${a.service}:${a.nonce}`
            : command === "sign_invite"
            ? `devices.invite:${a.boxPublicKey}:${a.nonce}`
            : command === "sign_devices"
              ? `devices.read:${a.boxPublicKey}:${a.nonce}`
              : command === "sign_snapshots"
              ? `snapshots.read:${a.boxPublicKey}:${a.nonce}`
              : command === "sign_audit_export"
                ? `audit.export:${a.boxPublicKey}:${a.format}:${a.nonce}`
                : `wizard.complete:${a.boxPublicKey}:${a.deviceId}:${a.enableApps}:${a.backupTarget}:${a.emergencyKitPrinted}`;
    const signature = bytesToHex(ed25519.sign(utf8ToBytes(message), this.secret));
    return { device_public_key: this.device_public_key, signature };
  }
}
const first = new Computer("PC");
const guest = new Computer("Portátil");
const second = new Computer("PC novo");
const { device_name, device_public_key } = first;
const owner = { device_name, device_public_key, box_name: "Bastion Casa", language: "pt" as const };

/** A program that answers each line with one line. */
class Lines {
  private child: ChildProcess;
  private waiting: ((line: string) => void)[] = [];
  private queue: string[] = [];

  constructor(program: string, args: string[] = []) {
    this.child = spawn(program, args, { stdio: ["pipe", "pipe", "inherit"] });
    createInterface({ input: this.child.stdout! }).on("line", (line) => {
      const next = this.waiting.shift();
      if (next) next(line);
      else this.queue.push(line);
    });
  }
  read = () =>
    new Promise<string>((done) => {
      const line = this.queue.shift();
      if (line === undefined) this.waiting.push(done);
      else done(line);
    });
  ask = (line: string) => {
    this.child.stdin!.write(`${line}\n`);
    return this.read();
  };
  end = () => this.child.stdin!.end();
}

describe.skipIf(!python)("a real box", () => {
  let network: Lines;
  let bridge: Lines;
  let ports: { box: number; middle: number };
  let leadsTo: number;
  /** The computer the app runs on. */
  let me = first;
  let paper: string;
  let deviceId: string;
  const kept = first.boxes;
  const seenInTheMiddle = async () => JSON.parse(await network.ask("")) as string[];

  beforeAll(async () => {
    network = new Lines(python!, [resolve("../../services/core/tests/home_network.py")]);
    const program = process.platform === "win32" ? "tls_bridge.exe" : "tls_bridge";
    bridge = new Lines(resolve("src-tauri/target/debug/examples", program));
    ports = JSON.parse(await network.read());
    vi.stubGlobal("fetch", () => Promise.reject(new Error("in the clear")));
    vi.stubGlobal("__TAURI_INTERNALS__", {
      invoke: async (command: string, args: Record<string, unknown>) => {
        if (command === "load_box_keys") return [...me.boxes];
        if (command === "keep_box_key") return void me.boxes.push(String(args.publicKey));
        if (command.startsWith("sign_")) return me.sign(command, args);
        expect(args.url).toBe(BOX);
        const routed = { ...args, url: `https://127.0.0.1:${leadsTo}` };
        const answer = JSON.parse(await bridge.ask(JSON.stringify({ command, args: routed })));
        if (!answer.ok) throw answer.value;
        return answer.value;
      },
    });
  }, 30_000);
  afterAll(() => {
    network.end();
    bridge.end();
  });

  test("pairing through someone in the middle gives them nothing", async () => {
    leadsTo = ports.middle;
    expect(await connect(BOX)).toBe("unknown");
    await expect(api.pairBox(CODE, owner)).rejects.toThrow("refused");

    const [pairing, ...more] = await seenInTheMiddle();
    expect(more).toEqual([]);
    expect(pairing).toMatch(/^POST \/api\/wizard\/pair .*Invalid factory pairing code/);
    expect(pairing).not.toContain(CODE);
    expect(pairing).not.toContain("recovery_key");
    expect(await loadBoxKeys()).toEqual([]);
  });

  test("pairing, the state and the kit go to the box itself", async () => {
    leadsTo = ports.box;
    const before = await seenInTheMiddle();
    expect(await connect(BOX)).toBe("unknown");
    const paired = await api.pairBox(CODE, owner);
    expect(paired.recovery_key).toMatch(/^\S{12,}$/);
    paper = paired.recovery_key!;
    deviceId = paired.device.device_id;
    expect(kept).toHaveLength(1);
    expect((await api.getState()).box_name).toBe("Bastion Casa");
    const kit = await api.downloadEmergencyKitPdf(paired.recovery_key!, "pt", "usb");
    expect(kit.type).toBe("application/pdf");
    expect(kit.size).toBeGreaterThan(1000);
    const report = new TextDecoder().decode(await api.getDiagnostics("json"));
    expect(JSON.parse(report).report).toBe("bastionos-diagnostics");
    for (const secret of [paper, CODE, device_public_key, owner.box_name, kept[0]])
      expect(report).not.toContain(secret);

    expect(await connect(BOX)).toBe("trusted");
    expect((await api.getHistory()).samples).toEqual([]);
    // It has no agent, so no lines, but it did not refuse.
    expect(await api.getLogs("uptime-kuma")).toMatchObject({ status: "unavailable", lines: [] });
    expect(await api.getBackups()).toEqual({ status: "unavailable", snapshots: [] });
    const [me, ...others] = await api.getDevices();
    expect(others).toEqual([]);
    expect(me).toMatchObject({ id: deviceId, label: device_name, current: true });
    expect(me.fingerprint).toMatch(/^[0-9A-F]{12}$/);
    const log = JSON.parse(new TextDecoder().decode(await api.exportAudit("json")));
    expect(log.integrity).toMatchObject({ algorithm: "SHA-256", valid: true });
    expect(new TextDecoder().decode(await api.exportAudit("csv"))).toContain("integrity.sha256");
    const revoke = api.proposeAction("device.revoke", { device_id: deviceId, fingerprint: me.fingerprint });
    await expect(revoke).rejects.toThrow("only paired computer");
    await expect(api.getLogs("something")).rejects.toThrow("noLogs");
    expect(await seenInTheMiddle()).toEqual(before);
  });

  test("whoever takes the place of the box afterwards reads nothing", async () => {
    const before = await seenInTheMiddle();
    leadsTo = ports.middle;
    await expect(api.getState()).rejects.toThrow("unproven");
    await expect(api.downloadEmergencyKitPdf("BSTN-TEST-ONLY", "pt")).rejects.toThrow("unproven");
    await expect(api.getDiagnostics("md")).rejects.toThrow("unproven");
    await expect(api.getLogs("nextcloud")).rejects.toThrow("unproven");
    await expect(api.getBackups()).rejects.toThrow("unproven");
    await expect(api.exportAudit("csv")).rejects.toThrow("unproven");
    expect(await connect(BOX)).toBe("unknown");
    await expect(api.getState()).rejects.toThrow("unproven");

    expect(await seenInTheMiddle()).toEqual(before);
    expect(kept).toHaveLength(1);
  });

  test("a second computer gets in with a code and the approval of the first", async () => {
    leadsTo = ports.box;
    expect(await connect(BOX)).toBe("trusted");
    const choices = { enable_apps: [], backup_target: "usb" as const, emergency_kit_printed: true };
    expect((await api.completeWizard(deviceId, choices)).recovery_kit_saved).toBe(true);
    const { code } = await api.invite();
    const before = await seenInTheMiddle();

    me = guest;
    leadsTo = ports.middle;
    expect(await connect(BOX)).toBe("unknown");
    await expect(api.joinBox(code, guest)).rejects.toThrow("joinRefused");
    const [asked, ...more] = (await seenInTheMiddle()).slice(before.length);
    expect(more).toEqual([]);
    expect(asked).toMatch(/^POST \/api\/devices\/join .*does not work/);
    expect(asked).not.toContain(code);
    expect(guest.boxes).toEqual([]);

    leadsTo = ports.box;
    expect(await connect(BOX)).toBe("unknown");
    await api.joinBox(code, guest);
    expect(guest.boxes).toEqual(first.boxes);
    await expect(api.getDevices()).rejects.toThrow("notPaired");
    await expect(api.invite()).rejects.toThrow("notPaired");
    const [card] = (await api.getState()).pending_actions;
    expect(card.params).toEqual({
      device_name: guest.device_name,
      fingerprint: fingerprintOf(guest.device_public_key),
      public_key: guest.device_public_key,
    });
    const approve = () => api.approveAction(card.id, card.action, card.params, true, true);
    await expect(approve()).rejects.toThrow(/signature/);
    me = first;
    expect((await approve()).status).toBe("executed");
    me = guest;
    const [, mine] = await api.getDevices();
    expect(mine).toMatchObject({ label: guest.device_name, current: true });

    me = first;
    const gone = { device_id: mine.id, fingerprint: mine.fingerprint };
    const revoke = await api.proposeAction("device.revoke", gone);
    await api.approveAction(revoke.id, revoke.action, gone, true, true);
    me = guest;
    await expect(api.getDevices()).rejects.toThrow("notPaired");
    me = first;
  });

  test("the Kit typed in front of someone in the middle is worthless to them", async () => {
    leadsTo = ports.box;
    expect(await connect(BOX)).toBe("trusted");
    const before = await seenInTheMiddle();

    me = second;
    leadsTo = ports.middle;
    expect(await connect(BOX)).toBe("unknown");
    await expect(api.recoverBox(paper, second)).rejects.toThrow("kitRefused");

    const [claim, ...more] = (await seenInTheMiddle()).slice(before.length);
    expect(more).toEqual([]);
    expect(claim).toMatch(/^POST \/api\/recovery\/claim .*does not open the box/);
    for (const part of [paper, paper.replace(/-/g, ""), paper.slice(5)])
      expect(claim).not.toContain(part);
    expect(second.boxes).toEqual([]);
  });

  test("a new computer takes over with the Kit, and the lost one with its Kit are out", async () => {
    const before = await seenInTheMiddle();
    leadsTo = ports.box;
    expect(await connect(BOX)).toBe("unknown");
    const kit = await api.recoverBox(paper, second);
    expect(second.boxes).toEqual(first.boxes);
    expect(kit.recovery_key).not.toBe(paper);
    const saved = await api.confirmKit(kit.recovery_kit);
    expect(saved.recovery_kit_saved).toBe(true);
    expect(saved.paired_devices.map((d) => d.public_key)).toEqual([second.device_public_key]);

    await expect(api.recoverBox(paper, second)).rejects.toThrow("kitRefused");
    me = first;
    expect(await connect(BOX)).toBe("trusted");
    await expect(api.renewKit()).rejects.toThrow(/signature/);
    await expect(api.getLogs("nextcloud")).rejects.toThrow("logsRefused");
    await expect(api.getDevices()).rejects.toThrow("notPaired");
    await expect(api.exportAudit("json")).rejects.toThrow("notPaired");
    me = second;
    const next = await api.renewKit();
    expect((await api.confirmKit(next.recovery_kit)).recovery_kit).toBe(next.recovery_kit);
    expect(await seenInTheMiddle()).toEqual(before);
  });

  test("the box takes what the owner signs about the backups, and nothing else", async () => {
    const ask = async (action: string, params = {}) => {
      const asked = await api.proposeAction(action, params);
      return { ...asked, approve: (signed = asked.params) => api.approveAction(asked.id, action, signed, true, true) };
    };
    const nightly = await ask("backup.schedule", { enabled: true });
    await expect(nightly.approve({ enabled: false })).rejects.toThrow(/signature/);
    expect((await nightly.approve()).status).toBe("approved");

    expect((await (await ask("backup.change_target", { target: "local" })).approve()).status).toBe("executed");
    const backup = await ask("backup.run_now");
    expect(backup.params).toEqual({ target: "local" });
    expect((await backup.approve()).status).toBe("approved");
    expect((await api.getState()).backup).toMatchObject({ target: "local", running: true });
  });
});
