import { ed25519 } from "@noble/curves/ed25519.js";
import { hmac } from "@noble/hashes/hmac.js";
import { scryptAsync } from "@noble/hashes/scrypt.js";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";

/**
 * How this app knows that it is talking to its own box. Anyone on the home network can answer mDNS,
 * so nothing a box says counts before one of these checks. They are made besides the one in
 * `src-tauri/src/tls.rs`, which sends nothing to whoever does not hold the key of the box.
 * The same bytes as `bastion_core/crypto.py`; `protocol-vectors.json` keeps them equal.
 */

export interface PairingRequest {
  box_public_key: string;
  device_public_key: string;
  nonce: string;
  device_name: string;
  box_name: string;
  language: string;
}

const digest = (data: string | Uint8Array) =>
  bytesToHex(sha256(typeof data === "string" ? utf8ToBytes(data) : data));

export const newNonce = () => bytesToHex(randomBytes(16));

/** This computer itself: the sandbox, where there is no network to distrust. */
export function isThisComputer(url: string): boolean {
  try {
    return ["127.0.0.1", "localhost", "[::1]"].includes(new URL(url).hostname);
  } catch {
    return false;
  }
}

/** The factory code, stretched and bound to one box. Slow on purpose. */
export function pairingKey(code: string, boxPublicKey: string): Promise<Uint8Array> {
  return scryptAsync(
    utf8ToBytes(code.trim().toUpperCase()),
    utf8ToBytes(`bastion-pair-v1:${boxPublicKey}`),
    { N: 2 ** 15, r: 8, p: 1, dkLen: 32 }
  );
}

/** Shows that `role` knows the code, without sending it. */
export function pairingProof(key: Uint8Array, role: "client" | "box", r: PairingRequest): string {
  const freeText = [r.device_public_key, r.device_name, r.box_name].map(digest);
  const lines = ["bastion-pair-v1", role, r.box_public_key, r.nonce, r.language, ...freeText];
  return bytesToHex(hmac(sha256, key, utf8ToBytes(lines.join("\n"))));
}

const sorted = (v: unknown): unknown =>
  Array.isArray(v)
    ? v.map(sorted)
    : v && typeof v === "object"
      ? Object.fromEntries(Object.keys(v).sort().map((key) => [key, sorted((v as never)[key])]))
      : v;

/** What an approval signs about the parameters: the box writes accents and the like as \uXXXX. */
export const paramsDigest = (params: Record<string, unknown>) =>
  digest(
    JSON.stringify(sorted(params)).replace(
      /[\u007f-\uffff]/g,
      (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`
    )
  );

export interface JoinRequest {
  box_public_key: string;
  nonce: string;
  device_public_key: string;
  device_name: string;
}

/** As `pairingProof`, for the code that a paired computer shows to let another one ask. */
export function joinProof(key: Uint8Array, role: "client" | "box", r: JoinRequest): string {
  const freeText = [r.device_public_key, r.device_name].map(digest);
  const lines = ["bastion-join-v1", role, r.box_public_key, r.nonce, ...freeText];
  return bytesToHex(hmac(sha256, key, utf8ToBytes(lines.join("\n"))));
}

/** What the owner compares on two screens. Each computer works it out from the key it has. */
export const fingerprintOf = (publicKey: string) => digest(publicKey).slice(0, 12).toUpperCase();

export interface RecoveryRequest {
  box_public_key: string;
  nonce: string;
  device_public_key: string;
  device_name: string;
}

/**
 * What the key of the Emergency Kit signs to hand the box over to a computer, and the proof that
 * only a box knowing that Kit can answer with. The key itself is never sent.
 */
export function recoveryClaim(
  recoveryKey: string,
  r: RecoveryRequest
): { signature: string; boxProof: string } {
  const written = recoveryKey.toUpperCase().replace(/[^A-Z0-9]/g, "");
  const both = sha512(utf8ToBytes(`bastion-recovery-v1:${r.box_public_key}:${written}`));
  const freeText = [r.device_public_key, r.device_name].map(digest);
  const claim = ["recovery.claim", r.box_public_key, r.nonce, ...freeText].join(":");
  return {
    signature: bytesToHex(ed25519.sign(utf8ToBytes(claim), both.slice(0, 32))),
    boxProof: bytesToHex(hmac(sha256, both.slice(32), utf8ToBytes(`box:${claim}`))),
  };
}

/** Whether `publicKey` signed this answer to this very request. */
export function answerIsFrom(
  publicKey: string,
  signature: string | null,
  said: {
    method: string;
    target: string;
    nonce: string;
    request: string;
    status: number;
    body: Uint8Array;
  }
): boolean {
  const message = [
    "bastion-response-v1",
    said.method,
    said.target,
    said.nonce,
    digest(said.request),
    String(said.status),
    digest(said.body),
  ].join("\n");
  try {
    return ed25519.verify(
      hexToBytes(signature ?? ""),
      utf8ToBytes(message),
      hexToBytes(publicKey.replace(/^ed25519:/, "")),
      { zip215: false }
    );
  } catch {
    return false; // not hex, or not a key
  }
}
