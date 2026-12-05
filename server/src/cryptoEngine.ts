import crypto from "node:crypto";
import { canonicalJson, fromBase64Url, toBase64Url } from "./canonical.js";

export type OfflinePayload = {
  type: "OFFLINE_IOU";
  version: 1;
  userId: string;
  merchantId: string;
  amountPaise: number;
  currency: "INR";
  nonce: string;
  issuedAt: string;
  expiresAt: string;
  previousBalancePaise: number;
  keyId: string;
  seq?: number;
  prevHash?: string;
};

export type DeviceCertificatePayload = {
  type: "OPG_DEVICE_CERT";
  version: 1;
  userId: string;
  keyId: string;
  publicKeyPem: string;
  maxTxnPaise: number;
  walletCapPaise: number;
  lastSyncedSeq: number;
  lastSyncedHash: string;
  issuedAt: string;
  expiresAt: string;
};

export type DeviceCertificate = {
  payload: DeviceCertificatePayload;
  signature: string;
  algorithm: "Ed25519";
};

export type CompactDeviceCertPayload = {
  t: "CERT1";
  u: string;
  k: string;
  p: string;
  m: number;
  e: string;
};

export type CompactDeviceCert = {
  payload: CompactDeviceCertPayload;
  sig: string;
};

export type OfflinePacket = {
  payload: OfflinePayload;
  signature: string;
  algorithm: "Ed25519";
  cert?: CompactDeviceCert;
};

export const generateDeviceKeyPair = () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  return {
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString()
  };
};

export const signPayload = (payload: OfflinePayload, privateKeyPem: string): OfflinePacket => {
  const bytes = Buffer.from(canonicalJson(payload));
  const signature = crypto.sign(null, bytes, privateKeyPem).toString("base64url");
  return { payload, signature, algorithm: "Ed25519" };
};

export const verifyPacket = (packet: OfflinePacket, publicKeyPem: string) => {
  const bytes = Buffer.from(canonicalJson(packet.payload));
  return crypto.verify(null, bytes, publicKeyPem, Buffer.from(packet.signature, "base64url"));
};

export const signCertificate = (
  payload: DeviceCertificatePayload,
  authorityPrivateKeyPem: string
): DeviceCertificate => {
  const bytes = Buffer.from(canonicalJson(payload));
  const signature = crypto.sign(null, bytes, authorityPrivateKeyPem).toString("base64url");
  return { payload, signature, algorithm: "Ed25519" };
};

export const signCompactCertificate = (
  userId: string,
  keyId: string,
  publicKeyPem: string,
  maxTxnPaise: number,
  expiresAtIso: string,
  authorityPrivateKeyPem: string
): CompactDeviceCert => {
  const spkiDer = crypto.createPublicKey(publicKeyPem).export({ type: "spki", format: "der" });
  const rawPub = spkiDer.subarray(-32).toString("base64url");
  const payload: CompactDeviceCertPayload = {
    t: "CERT1",
    u: userId,
    k: keyId,
    p: rawPub,
    m: maxTxnPaise,
    e: expiresAtIso
  };
  const sig = crypto
    .sign(null, Buffer.from(canonicalJson(payload)), authorityPrivateKeyPem)
    .toString("base64url");
  return { payload, sig };
};

const B45_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

export const base45Encode = (bytes: Uint8Array): string => {
  let out = "";
  for (let i = 0; i < bytes.length; i += 2) {
    if (i + 1 < bytes.length) {
      let n = (bytes[i] << 8) | bytes[i + 1];
      const e = Math.floor(n / 2025);
      n %= 2025;
      const d = Math.floor(n / 45);
      const c = n % 45;
      out += B45_ALPHABET[c] + B45_ALPHABET[d] + B45_ALPHABET[e];
    } else {
      const n = bytes[i];
      out += B45_ALPHABET[n % 45] + B45_ALPHABET[Math.floor(n / 45)];
    }
  }
  return out;
};

export const base45Decode = (text: string): Buffer => {
  const bytes: number[] = [];
  for (let i = 0; i < text.length; ) {
    if (i + 2 < text.length) {
      const c = B45_ALPHABET.indexOf(text[i]);
      const d = B45_ALPHABET.indexOf(text[i + 1]);
      const e = B45_ALPHABET.indexOf(text[i + 2]);
      if (c < 0 || d < 0 || e < 0) throw new Error("Invalid Base45 character");
      const n = c + d * 45 + e * 2025;
      if (n > 65535) throw new Error("Base45 overflow");
      bytes.push(n >> 8, n & 0xff);
      i += 3;
    } else if (i + 1 < text.length) {
      const c = B45_ALPHABET.indexOf(text[i]);
      const d = B45_ALPHABET.indexOf(text[i + 1]);
      if (c < 0 || d < 0) throw new Error("Invalid Base45 character");
      const n = c + d * 45;
      if (n > 255) throw new Error("Base45 overflow");
      bytes.push(n);
      i += 2;
    } else {
      throw new Error("Invalid Base45 length");
    }
  }
  return Buffer.from(bytes);
};

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HEX32_RE = /^[0-9a-f]{64}$/;

export const encodePacket = (packet: OfflinePacket) => `OPG1.${toBase64Url(canonicalJson(packet))}`;

export const encodeCompactPacket = (packet: OfflinePacket): string => {
  const p = packet.payload;
  const issuedMs = Date.parse(p.issuedAt);
  const expiresMs = Date.parse(p.expiresAt);
  const offsetMs = expiresMs - issuedMs;
  if (
    !Number.isFinite(issuedMs) ||
    !Number.isFinite(expiresMs) ||
    offsetMs < 0 ||
    offsetMs > 0xffffffff ||
    p.amountPaise < 0 ||
    p.amountPaise > 0xffffffff ||
    p.previousBalancePaise < 0 ||
    p.previousBalancePaise > 0xffffffff
  ) {
    return encodePacket(packet);
  }

  const sigBytes = Buffer.from(packet.signature, "base64url");
  if (sigBytes.length !== 64) return encodePacket(packet);

  const chunks: Buffer[] = [];
  const pushU8 = (v: number) => chunks.push(Buffer.from([v & 0xff]));
  const pushU32 = (v: number) => {
    const b = Buffer.allocUnsafe(4);
    b.writeUInt32BE(v >>> 0, 0);
    chunks.push(b);
  };
  const pushU48 = (v: number) => {
    const b = Buffer.allocUnsafe(6);
    b.writeUInt16BE(Math.floor(v / 0x100000000), 0);
    b.writeUInt32BE(v >>> 0, 2);
    chunks.push(b);
  };
  const pushStr = (s: string) => {
    const b = Buffer.from(s, "utf8");
    pushU8(b.length);
    chunks.push(b);
  };

  const hasCert = Boolean(packet.cert && packet.cert.payload && packet.cert.sig);
  const hasSeq = typeof p.seq === "number";
  const hasPrevHash = typeof p.prevHash === "string";
  const isGenesis = p.prevHash === "GENESIS";
  const isHexHash = Boolean(p.prevHash && HEX32_RE.test(p.prevHash));
  const isUuidNonce = UUID_RE.test(p.nonce);

  const flags =
    (hasCert ? 0x01 : 0) |
    (hasSeq ? 0x02 : 0) |
    (isGenesis ? 0x04 : 0) |
    (isHexHash ? 0x08 : 0) |
    (isUuidNonce ? 0x10 : 0) |
    (hasPrevHash ? 0x20 : 0);

  pushU8(0x02);
  pushU8(flags);
  pushStr(p.userId);
  pushStr(p.merchantId);
  pushStr(p.keyId);
  pushU32(p.amountPaise);
  pushU32(p.previousBalancePaise);
  pushU48(issuedMs);
  pushU32(offsetMs);
  if (hasSeq) pushU32(p.seq as number);
  if (isUuidNonce) {
    chunks.push(Buffer.from(p.nonce.replace(/-/g, ""), "hex"));
  } else {
    pushStr(p.nonce);
  }
  if (hasPrevHash && !isGenesis) {
    if (isHexHash) chunks.push(Buffer.from(p.prevHash as string, "hex"));
    else pushStr(p.prevHash as string);
  }
  chunks.push(sigBytes);

  if (hasCert && packet.cert) {
    const cp = packet.cert.payload;
    const cPub = Buffer.from(cp.p, "base64url");
    const cSig = Buffer.from(packet.cert.sig, "base64url");
    const cExp = Date.parse(cp.e);
    if (cPub.length !== 32 || cSig.length !== 64 || !Number.isFinite(cExp)) {
      return encodePacket(packet);
    }
    pushU8(cp.u === p.userId ? 1 : 0);
    if (cp.u !== p.userId) pushStr(cp.u);
    pushU8(cp.k === p.keyId ? 1 : 0);
    if (cp.k !== p.keyId) pushStr(cp.k);
    chunks.push(cPub);
    pushU32(cp.m);
    pushU48(cExp);
    chunks.push(cSig);
  }

  return `OPG2:${base45Encode(Buffer.concat(chunks))}`;
};

export const decodeCompactPacket = (armored: string): OfflinePacket => {
  const buf = base45Decode(armored.slice(5));
  let offset = 0;
  const readU8 = () => {
    if (offset >= buf.length) throw new Error("Truncated packet");
    return buf[offset++];
  };
  const readU32 = () => {
    if (offset + 4 > buf.length) throw new Error("Truncated packet");
    const v = buf.readUInt32BE(offset);
    offset += 4;
    return v;
  };
  const readU48 = () => {
    if (offset + 6 > buf.length) throw new Error("Truncated packet");
    const hi = buf.readUInt16BE(offset);
    const lo = buf.readUInt32BE(offset + 2);
    offset += 6;
    return hi * 0x100000000 + lo;
  };
  const readBytes = (len: number) => {
    if (offset + len > buf.length) throw new Error("Truncated packet");
    const slice = buf.subarray(offset, offset + len);
    offset += len;
    return slice;
  };
  const readStr = () => readBytes(readU8()).toString("utf8");

  const version = readU8();
  if (version !== 0x02) throw new Error("Unsupported OPG2 version");
  const flags = readU8();
  const hasCert = (flags & 0x01) !== 0;
  const hasSeq = (flags & 0x02) !== 0;
  const isGenesis = (flags & 0x04) !== 0;
  const isHexHash = (flags & 0x08) !== 0;
  const isUuidNonce = (flags & 0x10) !== 0;
  const hasPrevHash = (flags & 0x20) !== 0;

  const userId = readStr();
  const merchantId = readStr();
  const keyId = readStr();
  const amountPaise = readU32();
  const previousBalancePaise = readU32();
  const issuedMs = readU48();
  const offsetMs = readU32();
  const seq = hasSeq ? readU32() : undefined;

  let nonce: string;
  if (isUuidNonce) {
    const h = readBytes(16).toString("hex");
    nonce = `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
  } else {
    nonce = readStr();
  }

  let prevHash: string | undefined;
  if (hasPrevHash) {
    if (isGenesis) prevHash = "GENESIS";
    else if (isHexHash) prevHash = readBytes(32).toString("hex");
    else prevHash = readStr();
  }

  const signature = readBytes(64).toString("base64url");

  const payload: OfflinePayload = {
    type: "OFFLINE_IOU",
    version: 1,
    userId,
    merchantId,
    amountPaise,
    currency: "INR",
    nonce,
    issuedAt: new Date(issuedMs).toISOString(),
    expiresAt: new Date(issuedMs + offsetMs).toISOString(),
    previousBalancePaise,
    keyId,
    ...(seq !== undefined ? { seq } : {}),
    ...(prevHash !== undefined ? { prevHash } : {})
  };

  let cert: CompactDeviceCert | undefined;
  if (hasCert) {
    const uSame = readU8() === 1;
    const u = uSame ? userId : readStr();
    const kSame = readU8() === 1;
    const k = kSame ? keyId : readStr();
    const p = readBytes(32).toString("base64url");
    const m = readU32();
    const e = new Date(readU48()).toISOString();
    const sig = readBytes(64).toString("base64url");
    cert = { payload: { t: "CERT1", u, k, p, m, e }, sig };
  }

  return {
    payload,
    signature,
    algorithm: "Ed25519",
    ...(cert ? { cert } : {})
  };
};

export const decodePacket = (armored: string): OfflinePacket => {
  if (armored.startsWith("OPG2:")) {
    return decodeCompactPacket(armored);
  }
  if (!armored.startsWith("OPG1.")) {
    throw new Error("Unsupported packet format");
  }
  return JSON.parse(fromBase64Url(armored.slice(5))) as OfflinePacket;
};

export const sha256Hex = (value: string) =>
  crypto.createHash("sha256").update(value).digest("hex");

export const packetChainHash = (packet: OfflinePacket) =>
  sha256Hex(canonicalJson({ payload: packet.payload, signature: packet.signature }));

export const timingSafeEqualText = (a: string, b: string) => {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && crypto.timingSafeEqual(left, right);
};
