// SPDX-License-Identifier: MIT

// End-to-end encryption using Web Crypto and ML-KEM-768.

import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";

const PROTOCOL_VERSION = 1;

// Web Crypto rejects shared memory; validate at the boundary without copying
// ordinary owned ArrayBuffers. Keep the stronger type for DOM APIs and TS 5.9.
export function bufferSource(data: Uint8Array): Uint8Array<ArrayBuffer> {
  if (!(data.buffer instanceof ArrayBuffer)) throw new Error("Shared memory is not supported");
  return data as Uint8Array<ArrayBuffer>;
}

export interface DerivedKeys {
  senderToReceiver: CryptoKey;
  receiverToSender: CryptoKey;
  confirm: Uint8Array;
  verifyCode: string;
}

// Matches crypto.DeriveWebRTCLaneKeys. The primary confirmation key already
// binds both peers and the session; the fresh encrypted setup nonce and lane
// index keep additional connections independent from one another and TCP.
export async function deriveWebRTCLaneKeys(confirm: Uint8Array, setupNonce: Uint8Array, index: number): Promise<DerivedKeys> {
  if (confirm.length !== 32 || setupNonce.length !== 32 || !Number.isInteger(index) || index < 1 || index > 7) throw new Error("Invalid WebRTC lane key parameters");
  const source = await crypto.subtle.importKey("raw", bufferSource(confirm), "HKDF", false, ["deriveBits"]);
  const derive = async (label: string) => {
    const info = new TextEncoder().encode(`sp2p/v3/webrtc/lane/${index}/${label}`);
    const bits = await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: bufferSource(setupNonce), info }, source, 256);
    return new Uint8Array(bits);
  };
  const s2r = await derive("sender-to-receiver");
  const r2s = await derive("receiver-to-sender");
  const proof = await derive("key-confirm");
  const senderToReceiver = await crypto.subtle.importKey("raw", s2r, "AES-GCM", false, ["encrypt", "decrypt"]);
  const receiverToSender = await crypto.subtle.importKey("raw", r2s, "AES-GCM", false, ["encrypt", "decrypt"]);
  return { senderToReceiver, receiverToSender, confirm: proof, verifyCode: "" };
}

// Generate an X25519 key pair.
export async function generateKeyPair(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey("X25519", true, [
    "deriveBits",
  ]) as Promise<CryptoKeyPair>;
}

// Export the public key as raw bytes.
export async function exportPublicKey(key: CryptoKey): Promise<Uint8Array<ArrayBuffer>> {
  const raw = await crypto.subtle.exportKey("raw", key);
  return new Uint8Array(raw);
}

// RFC 7748 §5 ignores bit 255 for X25519 math. SP2P's existing HKDF and
// confirmation bind the original bytes, so the v3 marker cannot be stripped
// without failing authentication. Never normalize these bytes in the transcript.
export async function exportTransferPublicKey(key: CryptoKey): Promise<Uint8Array<ArrayBuffer>> {
  const raw = await exportPublicKey(key);
  raw[31] |= 0x80;
  return raw;
}

export function transferProtocol(senderPub: Uint8Array, receiverPub: Uint8Array): 2 | 3 {
  if (senderPub.length !== 32 || receiverPub.length !== 32) throw new Error("Protocol negotiation requires 32-byte public keys");
  return senderPub[31] & receiverPub[31] & 0x80 ? 3 : 2;
}

// Import a peer's public key from raw bytes.
export async function importPublicKey(raw: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", bufferSource(raw), "X25519", true, []);
}

const HYBRID_SEED_PREFIX = "pqc1.";
const HYBRID_REQUIRED = "This transfer requires X25519 + ML-KEM-768. Update both peers.";

interface HybridExchange {
  kemPublic: Uint8Array;
  ciphertext: Uint8Array;
  secret: Uint8Array;
}

type KEMKeyPair = ReturnType<typeof ml_kem768.keygen>;

export function generateKEMKeyPair(seed: Uint8Array): KEMKeyPair | undefined {
  return usesHybrid(seed) ? ml_kem768.keygen() : undefined;
}

function decodeKEMField(value: unknown, size: number): Uint8Array {
  if (typeof value !== "string" || value.length !== 4 * Math.ceil(size / 3)) throw new Error(HYBRID_REQUIRED);
  const bytes = base64ToBytes(value);
  if (bytes.length !== size) throw new Error(HYBRID_REQUIRED);
  return bytes;
}

export async function deriveSenderKeys(
  privateKey: CryptoKey, seed: Uint8Array, sessionId: string,
  senderPub: Uint8Array, receiverPub: Uint8Array, kemPublicWire: unknown,
): Promise<{ keys: DerivedKeys; kemCiphertext?: string }> {
  const receiverKey = await importPublicKey(receiverPub);
  if (!usesHybrid(seed)) {
    if (kemPublicWire !== undefined) throw new Error("Unexpected ML-KEM key for a legacy transfer link");
    const keys = await deriveKeys(privateKey, receiverKey, seed, sessionId, senderPub, receiverPub);
    return { keys };
  }
  const kemPublic = decodeKEMField(kemPublicWire, ml_kem768.lengths.publicKey!);
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(kemPublic);
  try {
    const keys = await deriveKeys(privateKey, receiverKey, seed, sessionId, senderPub, receiverPub,
      { kemPublic, ciphertext: cipherText, secret: sharedSecret });
    return { keys, kemCiphertext: bytesToBase64(cipherText) };
  } finally {
    sharedSecret.fill(0);
  }
}

export async function deriveReceiverKeys(
  privateKey: CryptoKey, seed: Uint8Array, sessionId: string,
  senderPub: Uint8Array, receiverPub: Uint8Array, kemKeyPair: KEMKeyPair | undefined, kemCiphertextWire: unknown,
): Promise<DerivedKeys> {
  const senderKey = await importPublicKey(senderPub);
  if (!kemKeyPair) {
    if (usesHybrid(seed)) throw new Error(HYBRID_REQUIRED);
    if (kemCiphertextWire !== undefined) throw new Error("Unexpected ML-KEM ciphertext for a legacy transfer link");
    return deriveKeys(privateKey, senderKey, seed, sessionId, senderPub, receiverPub);
  }
  const ciphertext = decodeKEMField(kemCiphertextWire, ml_kem768.lengths.cipherText!);
  const secret = ml_kem768.decapsulate(ciphertext, kemKeyPair.secretKey);
  try {
    return await deriveKeys(privateKey, senderKey, seed, sessionId, senderPub, receiverPub,
      { kemPublic: kemKeyPair.publicKey, ciphertext, secret });
  } finally {
    secret.fill(0);
    kemKeyPair.secretKey.fill(0);
  }
}

function concatBytes(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const result = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let position = 0;
  for (const part of parts) {
    result.set(part, position);
    position += part.length;
  }
  return result;
}

// Perform X25519 DH and derive all session keys.
export async function deriveKeys(
  myPrivateKey: CryptoKey,
  theirPublicKey: CryptoKey,
  seed: Uint8Array,
  sessionId: string,
  senderPub: Uint8Array,
  receiverPub: Uint8Array,
  hybrid?: HybridExchange,
): Promise<DerivedKeys> {
  if (usesHybrid(seed) !== Boolean(hybrid) || (hybrid && transferProtocol(senderPub, receiverPub) !== 3)) {
    throw new Error(HYBRID_REQUIRED);
  }
  // X25519 DH shared secret.
  const sharedBits = await crypto.subtle.deriveBits(
    { name: "X25519", public: theirPublicKey },
    myPrivateKey,
    256
  );
  const shared = new Uint8Array(sharedBits);

  // Validate: reject all-zero shared secret.
  if (shared.every((b) => b === 0)) {
    throw new Error("Invalid DH shared secret (low-order point)");
  }

  const encoder = new TextEncoder();
  const sessionBytes = encoder.encode(sessionId);
  let infoPrefix: Uint8Array;
  let inputKey = shared;
  if (hybrid) {
    const transcript = concatBytes(sessionBytes, senderPub, receiverPub, hybrid.kemPublic, hybrid.ciphertext);
    const digest = await crypto.subtle.digest("SHA-256", transcript);
    infoPrefix = concatBytes(encoder.encode("sp2p-pqc1"), new Uint8Array(digest));
    inputKey = concatBytes(shared, hybrid.secret);
  } else {
    infoPrefix = concatBytes(encoder.encode("sp2p-v1"), sessionBytes, senderPub, receiverPub);
  }

  const prkKey = await crypto.subtle.importKey(
    "raw", bufferSource(seed), { name: "HMAC", hash: "SHA-256" }, false, ["sign"],
  );
  const prkBuf = await crypto.subtle.sign("HMAC", prkKey, inputKey);
  inputKey.fill(0);
  shared.fill(0);
  const prk = new Uint8Array(prkBuf);

  // Derive directional keys and confirmation key.
  const s2r = await hkdfExpand(prk, infoPrefix, "sender-to-receiver", 32);
  const r2s = await hkdfExpand(prk, infoPrefix, "receiver-to-sender", 32);
  const confirmBytes = await hkdfExpand(prk, infoPrefix, "key-confirm", 32);
  const verifyBytes = await hkdfExpand(prk, infoPrefix, "sp2p-verify", 4);

  // Import as AES-GCM keys.
  const senderToReceiver = await crypto.subtle.importKey(
    "raw",
    s2r,
    "AES-GCM",
    false,
    ["encrypt", "decrypt"]
  );
  const receiverToSender = await crypto.subtle.importKey(
    "raw",
    r2s,
    "AES-GCM",
    false,
    ["encrypt", "decrypt"]
  );

  const verifyCode = Array.from(verifyBytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

  return {
    senderToReceiver,
    receiverToSender,
    confirm: confirmBytes,
    verifyCode,
  };
}

// HKDF-Expand using HMAC-SHA256.
async function hkdfExpand(
  prk: Uint8Array,
  infoPrefix: Uint8Array,
  label: string,
  length: number
): Promise<Uint8Array<ArrayBuffer>> {
  const hmacKey = await crypto.subtle.importKey(
    "raw",
    bufferSource(prk),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const labelBytes = new TextEncoder().encode(label);
  const info = new Uint8Array(infoPrefix.length + labelBytes.length);
  info.set(infoPrefix, 0);
  info.set(labelBytes, infoPrefix.length);
  const result = new Uint8Array(length);
  let prev = new Uint8Array(0);
  let offset = 0;
  let counter = 1;

  while (offset < length) {
    const input = new Uint8Array(prev.length + info.length + 1);
    input.set(prev, 0);
    input.set(info, prev.length);
    input[prev.length + info.length] = counter;

    const blockBits = await crypto.subtle.sign("HMAC", hmacKey, input);
    const block = new Uint8Array(blockBits);
    const needed = Math.min(block.length, length - offset);
    result.set(block.subarray(0, needed), offset);
    offset += needed;
    prev = block;
    counter++;
  }

  return result;
}

// Compute key confirmation HMAC.
export async function computeConfirmation(
  confirmKey: Uint8Array,
  role: string,
  senderPub: Uint8Array,
  receiverPub: Uint8Array
): Promise<Uint8Array<ArrayBuffer>> {
  const hmacKey = await crypto.subtle.importKey(
    "raw",
    bufferSource(confirmKey),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const roleBytes = new TextEncoder().encode(role);
  const data = new Uint8Array(
    roleBytes.length + senderPub.length + receiverPub.length
  );
  data.set(roleBytes, 0);
  data.set(senderPub, roleBytes.length);
  data.set(receiverPub, roleBytes.length + senderPub.length);

  const signed = await crypto.subtle.sign("HMAC", hmacKey, data);
  return new Uint8Array(signed);
}

// Build a 96-bit nonce from a counter.
function buildNonce(counter: number): Uint8Array<ArrayBuffer> {
  const nonce = new Uint8Array(12);
  const view = new DataView(nonce.buffer);
  // Put counter in the last 8 bytes (big-endian).
  // JS numbers are safe up to 2^53, which is plenty.
  view.setUint32(4, Math.floor(counter / 0x100000000));
  view.setUint32(8, counter >>> 0);
  return nonce;
}

// Build AAD: [type][seq (8 bytes)][version]
function buildAAD(msgType: number, seq: number): Uint8Array<ArrayBuffer> {
  const aad = new Uint8Array(10);
  aad[0] = msgType;
  const view = new DataView(aad.buffer);
  view.setUint32(1, Math.floor(seq / 0x100000000));
  view.setUint32(5, seq >>> 0);
  aad[9] = PROTOCOL_VERSION;
  return aad;
}

// Encrypted frame reader/writer matching Go's crypto.EncryptedStream wire format.
export class EncryptedChannel {
  private writeKey: CryptoKey;
  private readKey: CryptoKey;
  private writeSeq = 0;
  private readSeq = 0;

  constructor(writeKey: CryptoKey, readKey: CryptoKey) {
    this.writeKey = writeKey;
    this.readKey = readKey;
  }

  // Encrypt a frame. Returns the full wire bytes:
  // [4 len][1 type][8 seq][ciphertext]
  async encryptFrame(
    msgType: number,
    data: Uint8Array
  ): Promise<Uint8Array<ArrayBuffer>> {
    if (this.writeSeq >= 0x100000000) {
      throw new Error("Nonce counter exhausted — transfer too large");
    }
    const seq = this.writeSeq++;
    const nonce = buildNonce(seq);
    const aad = buildAAD(msgType, seq);

    const ciphertextBits = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: nonce, additionalData: aad },
        this.writeKey,
        bufferSource(data)
      );
    const ciphertext = new Uint8Array(ciphertextBits);

    const framePayloadLen = 1 + 8 + ciphertext.length;
    const frame = new Uint8Array(4 + framePayloadLen);
    const view = new DataView(frame.buffer);
    view.setUint32(0, framePayloadLen);
    frame[4] = msgType;
    view.setUint32(5, Math.floor(seq / 0x100000000));
    view.setUint32(9, seq >>> 0);
    frame.set(ciphertext, 13);

    return frame;
  }

  // Decrypt a frame from wire bytes (after length prefix is stripped).
  // Input: [1 type][8 seq][ciphertext]
  async decryptFrame(
    payload: Uint8Array
  ): Promise<{ msgType: number; data: Uint8Array }> {
    // Check nonce exhaustion before decrypting. Nonces 0 through 2^32-1 are valid.
    if (this.readSeq >= 0x100000000) {
      throw new Error("Nonce counter exhausted — transfer too large");
    }

    if (payload.length < 9) {
      throw new Error("Frame too small");
    }

    const msgType = payload[0];
    const view = new DataView(payload.buffer, payload.byteOffset);
    const seqHi = view.getUint32(1);
    const seqLo = view.getUint32(5);
    const seq = seqHi * 0x100000000 + seqLo;
    const ciphertext = payload.subarray(9);

    // Cancel frames (0x09) may arrive with a sequence gap when the peer's
    // pipeline reserved nonces for data frames that were never written.
    // Decrypt using the frame's own seq and return without advancing readSeq.
    // Must match MSG_CANCEL in transfer.ts; duplicated here to avoid circular imports.
    const MSG_CANCEL = 0x09;
    if (msgType === MSG_CANCEL && seq >= this.readSeq && seq < 0x100000000) {
      const nonce = buildNonce(seq);
      const aad = buildAAD(msgType, seq);
      const plaintextBits = await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: nonce, additionalData: aad },
          this.readKey,
          bufferSource(ciphertext)
        );
    const plaintext = new Uint8Array(plaintextBits);
      // Advance past the gap so a stale readSeq can't accept a replay
      // if any caller ever reads again after cancel (defensive hardening).
      this.readSeq = seq + 1;
      return { msgType, data: plaintext };
    }

    if (seq !== this.readSeq) {
      throw new Error(
        `Sequence mismatch: got ${seq}, expected ${this.readSeq}`
      );
    }

    const nonce = buildNonce(seq);
    const aad = buildAAD(msgType, seq);

    const plaintextBits = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: nonce, additionalData: aad },
        this.readKey,
        bufferSource(ciphertext)
      );
    const plaintext = new Uint8Array(plaintextBits);

    this.readSeq++;
    return { msgType, data: plaintext };
  }
}

// Generate a 128-bit encryption seed, returns base62 encoded and raw.
const BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

export function generateSeed(): { encoded: string; raw: Uint8Array } {
  const raw = crypto.getRandomValues(new Uint8Array(16));
  const encoded = base62Encode(raw);
  return { encoded, raw };
}

export function generateTransferSeed(legacy: boolean): { encoded: string; raw: Uint8Array } {
  if (legacy) return generateSeed();
  const raw = crypto.getRandomValues(new Uint8Array(32));
  return { encoded: HYBRID_SEED_PREFIX + base62Encode(raw), raw };
}

export function decodeTransferSeed(encoded: string): Uint8Array {
  if (!encoded.startsWith(HYBRID_SEED_PREFIX)) {
    if (encoded.includes(".")) throw new Error("Unsupported transfer code crypto version. Update SP2P.");
    return decodeSeed(encoded);
  }
  const seed = encoded.slice(HYBRID_SEED_PREFIX.length);
  if (seed.length < 1 || seed.length > 43) throw new Error("Invalid hybrid seed length");
  const raw = base62Decode(seed, 32);
  if (base62Encode(raw) !== seed) throw new Error("Invalid hybrid seed encoding");
  return raw;
}

export function usesHybrid(seed: Uint8Array): boolean {
  return seed.length === 32;
}

export function decodeSeed(encoded: string): Uint8Array {
  return base62Decode(encoded, 16);
}

export function base62Encode(data: Uint8Array): string {
  let n = 0n;
  for (const b of data) {
    n = (n << 8n) | BigInt(b);
  }
  if (n === 0n) return "0";

  let result = "";
  const base = 62n;
  while (n > 0n) {
    result = BASE62[Number(n % base)] + result;
    n = n / base;
  }
  return result;
}

export function base62Decode(s: string, targetLen: number): Uint8Array {
  let n = 0n;
  const base = 62n;
  for (const c of s) {
    const idx = BASE62.indexOf(c);
    if (idx < 0) throw new Error(`Invalid base62 character: ${c}`);
    n = n * base + BigInt(idx);
  }

  const bytes: number[] = [];
  while (n > 0n) {
    bytes.unshift(Number(n & 0xffn));
    n = n >> 8n;
  }

  if (bytes.length > targetLen) {
    throw new Error(`Decoded seed too large: ${bytes.length} bytes, expected at most ${targetLen}`);
  }
  // Pad with leading zeros.
  while (bytes.length < targetLen) {
    bytes.unshift(0);
  }
  return new Uint8Array(bytes);
}

// Base64 encode/decode for Go []byte JSON interop.
export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) {
    binary += String.fromCharCode(b);
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

// Encrypt file metadata with an AES-256-GCM key derived from the seed.
// Returns nonce || ciphertext (including GCM tag).
export async function encryptFileInfo(
  seed: Uint8Array,
  plaintext: Uint8Array
): Promise<Uint8Array<ArrayBuffer>> {
  const key = await deriveFileInfoKey(seed);
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ciphertextBits = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce },
      key,
      bufferSource(plaintext)
    );
    const ciphertext = new Uint8Array(ciphertextBits);
  const out = new Uint8Array(nonce.length + ciphertext.length);
  out.set(nonce, 0);
  out.set(ciphertext, nonce.length);
  return out;
}

// Decrypt file metadata encrypted by encryptFileInfo.
export async function decryptFileInfo(
  seed: Uint8Array,
  encrypted: Uint8Array
): Promise<Uint8Array<ArrayBuffer>> {
  const key = await deriveFileInfoKey(seed);
  const nonce = encrypted.slice(0, 12);
  const ciphertext = encrypted.slice(12);
  const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: nonce },
      key,
      ciphertext
    );
  return new Uint8Array(plaintext);
}

// Derive AES-256-GCM key from seed for file-info encryption.
async function deriveFileInfoKey(seed: Uint8Array): Promise<CryptoKey> {
  // HKDF-Extract: PRK = HMAC-SHA256(salt="sp2p-file-info", ikm=seed)
  const salt = new TextEncoder().encode("sp2p-file-info");
  const prkKey = await crypto.subtle.importKey(
    "raw",
    salt,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const prkBits = await crypto.subtle.sign("HMAC", prkKey, bufferSource(seed));
    const prk = new Uint8Array(prkBits);

  // HKDF-Expand with label "sp2p-v1-file-info-key"
  const keyBytes = await hkdfExpand(
    prk,
    new Uint8Array(0),
    "sp2p-v1-file-info-key",
    32
  );
  return crypto.subtle.importKey("raw", keyBytes, "AES-GCM", false, [
    "encrypt",
    "decrypt",
  ]);
}

// Parse a transfer code into sessionId and seed.
export function parseCode(code: string): { sessionId: string; seed: string } {
  const idx = code.indexOf("-");
  if (idx < 1 || idx >= code.length - 1) {
    throw new Error("Invalid transfer code format");
  }
  return {
    sessionId: code.substring(0, idx),
    seed: code.substring(idx + 1),
  };
}
