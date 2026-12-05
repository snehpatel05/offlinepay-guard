/* ============================================================
   OfflinePay Guard — client/static/app.js
   ============================================================ */

const LOCAL_WALLET_STORAGE = "opg_local_wallet_v1";
const MERCHANT_DEVICE_STORAGE = "opg_merchant_device_v1";
const LOCAL_POLICY_STORAGE = "opg_policy_v1";
const TRUSTED_CERTS_STORAGE = "opg_trusted_certs_v1";

const KEY_DB_NAME = "opg_keystore_v1";
const KEY_STORE_NAME = "keys";
const KEY_RECORD_ID = "device_ed25519";

let activeRole =
  new URLSearchParams(window.location.search).get("mode") === "merchant" ? "merchant" : "customer";
const isMerchantMode = () => activeRole === "merchant";

/* ---------------------------------------------------------------
   SECTION 1: Non-Extractable Ed25519 Crypto (Web Crypto + IndexedDB)
   --------------------------------------------------------------- */

const SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
]);

const bytesToBase64 = (bytes) => {
  let binary = "";
  bytes.forEach((b) => (binary += String.fromCharCode(b)));
  return btoa(binary);
};

const base64ToBytes = (b64) =>
  Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));

const bytesToBase64Url = (bytes) =>
  bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

const base64UrlToBytes = (value) => {
  const b64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
  return base64ToBytes(padded);
};

const publicKeyRawToSpkiPem = (rawPublicKeyBytes) => {
  const der = new Uint8Array(SPKI_PREFIX.length + rawPublicKeyBytes.length);
  der.set(SPKI_PREFIX, 0);
  der.set(rawPublicKeyBytes, SPKI_PREFIX.length);
  const b64 = bytesToBase64(der);
  const lines = b64.match(/.{1,64}/g).join("\n");
  return `-----BEGIN PUBLIC KEY-----\n${lines}\n-----END PUBLIC KEY-----\n`;
};

const spkiPemToRawBytes = (pem) => {
  const body = pem
    .replace(/-----BEGIN PUBLIC KEY-----/g, "")
    .replace(/-----END PUBLIC KEY-----/g, "")
    .replace(/\s+/g, "");
  const der = base64ToBytes(body);
  return der.slice(-32);
};

const spkiPemToCryptoKey = async (pem) => {
  const body = pem
    .replace(/-----BEGIN PUBLIC KEY-----/g, "")
    .replace(/-----END PUBLIC KEY-----/g, "")
    .replace(/\s+/g, "");
  const der = base64ToBytes(body);
  return crypto.subtle.importKey("spki", der, { name: "Ed25519" }, false, ["verify"]);
};

const verifyEd25519Raw = async (rawPub32, sigBytes, msgBytes) => {
  if (window.crypto && window.crypto.subtle) {
    try {
      const key = await crypto.subtle.importKey(
        "raw",
        rawPub32,
        { name: "Ed25519" },
        false,
        ["verify"]
      );
      return await crypto.subtle.verify({ name: "Ed25519" }, key, sigBytes, msgBytes);
    } catch {
      // Browser lacks WebCrypto Ed25519 (e.g., older iOS/Android/WebView); fall through to nobleEd25519
    }
  }
  if (window.nobleEd25519 && typeof window.nobleEd25519.verifyAsync === "function") {
    return await window.nobleEd25519.verifyAsync(sigBytes, msgBytes, rawPub32);
  }
  return false;
};

const canonicalJson = (input) => {
  if (input === null || typeof input !== "object") {
    return JSON.stringify(input);
  }
  if (Array.isArray(input)) {
    return `[${input.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const keys = Object.keys(input).sort();
  return `{${keys
    .map((key) => `${JSON.stringify(key)}:${canonicalJson(input[key])}`)
    .join(",")}}`;
};

const toBase64UrlString = (str) => bytesToBase64Url(new TextEncoder().encode(str));
const fromBase64UrlString = (value) => new TextDecoder().decode(base64UrlToBytes(value));

let deviceKeyPair = null;
let keyCustodyLabel = "Checking...";

const openKeyDb = () =>
  new Promise((resolve, reject) => {
    if (!window.indexedDB) {
      reject(new Error("IndexedDB unavailable"));
      return;
    }
    const req = indexedDB.open(KEY_DB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(KEY_STORE_NAME)) {
        db.createObjectStore(KEY_STORE_NAME);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error("IndexedDB open failed"));
  });

const idbGetKeyPair = async () => {
  const db = await openKeyDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(KEY_STORE_NAME, "readonly");
    const req = tx.objectStore(KEY_STORE_NAME).get(KEY_RECORD_ID);
    req.onsuccess = () => resolve(req.result || null);
    req.onerror = () => reject(req.error);
  });
};

const idbPutKeyPair = async (record) => {
  const db = await openKeyDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(KEY_STORE_NAME, "readwrite");
    const req = tx.objectStore(KEY_STORE_NAME).put(record, KEY_RECORD_ID);
    req.onsuccess = () => resolve();
    req.onerror = () => reject(req.error);
  });
};

const NOBLE_KEY_STORAGE = "opg_noble_fallback_key_v1";

const generateDeviceKeyPair = async () => {
  if (window.crypto && window.crypto.subtle) {
    try {
      const keyPair = await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
      const publicKeyRaw = new Uint8Array(await crypto.subtle.exportKey("raw", keyPair.publicKey));
      const record = {
        privateKey: keyPair.privateKey,
        publicKey: keyPair.publicKey,
        publicKeyRaw
      };
      try {
        await idbPutKeyPair(record);
        keyCustodyLabel = "Non-Extractable (IndexedDB)";
      } catch (err) {
        console.warn("IndexedDB unavailable; keeping non-extractable key in memory:", err);
        keyCustodyLabel = "Non-Extractable (Session Memory)";
      }
      return record;
    } catch {
      // Fall through to pure-JS Ed25519 when WebCrypto Ed25519 isn't supported
    }
  }

  if (window.nobleEd25519 && typeof window.nobleEd25519.keygenAsync === "function") {
    const { secretKey, publicKey } = await window.nobleEd25519.keygenAsync();
    localStorage.setItem(
      NOBLE_KEY_STORAGE,
      JSON.stringify({ s: bytesToBase64Url(secretKey), p: bytesToBase64Url(publicKey) })
    );
    keyCustodyLabel = "Software Ed25519 Fallback";
    return { secretKeyRaw: secretKey, publicKeyRaw: publicKey };
  }
  throw new Error("No Ed25519 implementation available in this browser.");
};

const loadDeviceKeyPair = async () => {
  try {
    const stored = await idbGetKeyPair();
    if (stored && stored.privateKey && stored.publicKey && stored.publicKeyRaw) {
      keyCustodyLabel = "Non-Extractable (IndexedDB)";
      return {
        privateKey: stored.privateKey,
        publicKey: stored.publicKey,
        publicKeyRaw: new Uint8Array(stored.publicKeyRaw)
      };
    }
  } catch (err) {
    console.warn("Could not read IndexedDB keystore:", err);
  }

  const nobleRaw = localStorage.getItem(NOBLE_KEY_STORAGE);
  if (nobleRaw) {
    try {
      const parsed = JSON.parse(nobleRaw);
      keyCustodyLabel = "Software Ed25519 Fallback";
      return {
        secretKeyRaw: base64UrlToBytes(parsed.s),
        publicKeyRaw: base64UrlToBytes(parsed.p)
      };
    } catch {
      // Regenerate below
    }
  }
  return generateDeviceKeyPair();
};

const signPayloadLocally = async (payload) => {
  const bytes = new TextEncoder().encode(canonicalJson(payload));
  if (deviceKeyPair.privateKey && window.crypto && window.crypto.subtle) {
    const sigBuf = await crypto.subtle.sign({ name: "Ed25519" }, deviceKeyPair.privateKey, bytes);
    return bytesToBase64Url(new Uint8Array(sigBuf));
  }
  if (deviceKeyPair.secretKeyRaw && window.nobleEd25519) {
    const sigBytes = await window.nobleEd25519.signAsync(bytes, deviceKeyPair.secretKeyRaw);
    return bytesToBase64Url(sigBytes);
  }
  throw new Error("Device signing key not ready.");
};

const verifyPacketLocally = async (packet, overridePublicKeyPem = null) => {
  try {
    const bytes = new TextEncoder().encode(canonicalJson(packet.payload));
    const sigBytes = base64UrlToBytes(packet.signature);
    const rawPub = overridePublicKeyPem
      ? spkiPemToRawBytes(overridePublicKeyPem)
      : deviceKeyPair && deviceKeyPair.publicKeyRaw;
    if (!rawPub || rawPub.length !== 32) return false;
    return await verifyEd25519Raw(rawPub, sigBytes, bytes);
  } catch {
    return false;
  }
};

const loadTrustedCerts = () => {
  const raw = localStorage.getItem(TRUSTED_CERTS_STORAGE);
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
};

const saveTrustedCerts = (authorityPublicKeyPem, deviceCertificate, compactCert = null) => {
  if (!authorityPublicKeyPem || !deviceCertificate) return;
  const existing = loadTrustedCerts() || {};
  localStorage.setItem(
    TRUSTED_CERTS_STORAGE,
    JSON.stringify({
      authorityPublicKeyPem,
      deviceCertificate,
      compactCert: compactCert || existing.compactCert || null
    })
  );
};

// Verifies Server-Signed Device Certificate first, then verifies packet signature.
// If the packet embeds a compact server-signed cert (`packet.cert`), Device 2 only needs
// the permanent Server Authority Public Key — solving key-registration ordering across devices.
const verifyCertificateAndPacket = async (packet) => {
  const trusted = loadTrustedCerts();
  if (!trusted || !trusted.authorityPublicKeyPem) {
    return {
      sigValid: await verifyPacketLocally(packet),
      certVerified: false,
      certReason: "No cached server authority key; fell back to local key"
    };
  }

  // 1) Preferred: verify compact server-signed certificate embedded inside the packet itself
  if (packet.cert && packet.cert.payload && packet.cert.sig) {
    try {
      const authRaw = spkiPemToRawBytes(trusted.authorityPublicKeyPem);
      const certBytes = new TextEncoder().encode(canonicalJson(packet.cert.payload));
      const certSig = base64UrlToBytes(packet.cert.sig);
      const authValid = await verifyEd25519Raw(authRaw, certSig, certBytes);
      if (!authValid) {
        return {
          sigValid: false,
          certVerified: false,
          certReason: "Server Authority key mismatch — tap Refresh while online on both devices"
        };
      }
      if (packet.cert.payload.t !== "CERT1" || packet.cert.payload.u !== packet.payload.userId) {
        return { sigValid: false, certVerified: false, certReason: "Embedded certificate userId mismatch" };
      }
      if (Date.parse(packet.cert.payload.e) < Date.now()) {
        return { sigValid: false, certVerified: false, certReason: "Embedded offline certificate expired" };
      }
      if (Number(packet.payload.amountPaise) > Number(packet.cert.payload.m)) {
        return { sigValid: false, certVerified: false, certReason: "Exceeds certified offline limit" };
      }

      const userPubRaw = base64UrlToBytes(packet.cert.payload.p);
      const pktBytes = new TextEncoder().encode(canonicalJson(packet.payload));
      const pktSig = base64UrlToBytes(packet.signature);
      const sigValid = await verifyEd25519Raw(userPubRaw, pktSig, pktBytes);
      return {
        sigValid,
        certVerified: true,
        certReason: sigValid ? "Verified via Embedded Server-Signed Certificate" : "Packet signature invalid"
      };
    } catch (err) {
      return {
        sigValid: false,
        certVerified: false,
        certReason: `Certificate error: ${err && err.message ? err.message : "unknown"}`
      };
    }
  }

  // 2) Fallback: verify using cached deviceCertificate on Device 2
  if (!trusted.deviceCertificate) {
    return {
      sigValid: await verifyPacketLocally(packet),
      certVerified: false,
      certReason: "No cached device certificate"
    };
  }

  const cert = trusted.deviceCertificate;
  const authorityValid = await verifyPacketLocally(cert, trusted.authorityPublicKeyPem);
  if (!authorityValid) {
    return { sigValid: false, certVerified: false, certReason: "Server certificate signature invalid" };
  }
  if (Date.parse(cert.payload.expiresAt) < Date.now()) {
    return { sigValid: false, certVerified: false, certReason: "Device offline certificate expired" };
  }
  if (cert.payload.userId !== packet.payload.userId) {
    return { sigValid: false, certVerified: false, certReason: "Certificate userId mismatch" };
  }

  const sigValid = await verifyPacketLocally(packet, cert.payload.publicKeyPem);
  return {
    sigValid,
    certVerified: true,
    certReason: sigValid ? "Verified via Cached Device Certificate" : "Packet signature invalid"
  };
};

const sha256Hex = async (value) => {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
};

const B45_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

const base45Encode = (bytes) => {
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

const base45Decode = (text) => {
  const bytes = [];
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
  return new Uint8Array(bytes);
};

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HEX32_RE = /^[0-9a-f]{64}$/;

const hexToBytes = (hex) => {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
};

const bytesToHex = (bytes) =>
  Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

const encodePacket = (packet) => `OPG1.${toBase64UrlString(canonicalJson(packet))}`;

const encodeCompactPacket = (packet) => {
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
  const sigBytes = base64UrlToBytes(packet.signature);
  if (sigBytes.length !== 64) return encodePacket(packet);

  const enc = new TextEncoder();
  const parts = [];
  const pushU8 = (v) => parts.push(new Uint8Array([v & 0xff]));
  const pushU32 = (v) => {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, v >>> 0, false);
    parts.push(b);
  };
  const pushU48 = (v) => {
    const b = new Uint8Array(6);
    const dv = new DataView(b.buffer);
    dv.setUint16(0, Math.floor(v / 0x100000000), false);
    dv.setUint32(2, v >>> 0, false);
    parts.push(b);
  };
  const pushStr = (s) => {
    const b = enc.encode(s);
    pushU8(b.length);
    parts.push(b);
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
  if (hasSeq) pushU32(p.seq);
  if (isUuidNonce) parts.push(hexToBytes(p.nonce.replace(/-/g, "")));
  else pushStr(p.nonce);
  if (hasPrevHash && !isGenesis) {
    if (isHexHash) parts.push(hexToBytes(p.prevHash));
    else pushStr(p.prevHash);
  }
  parts.push(sigBytes);

  if (hasCert) {
    const cp = packet.cert.payload;
    const cPub = base64UrlToBytes(cp.p);
    const cSig = base64UrlToBytes(packet.cert.sig);
    const cExp = Date.parse(cp.e);
    if (cPub.length !== 32 || cSig.length !== 64 || !Number.isFinite(cExp)) {
      return encodePacket(packet);
    }
    pushU8(cp.u === p.userId ? 1 : 0);
    if (cp.u !== p.userId) pushStr(cp.u);
    pushU8(cp.k === p.keyId ? 1 : 0);
    if (cp.k !== p.keyId) pushStr(cp.k);
    parts.push(cPub);
    pushU32(cp.m);
    pushU48(cExp);
    parts.push(cSig);
  }

  const totalLen = parts.reduce((sum, arr) => sum + arr.length, 0);
  const full = new Uint8Array(totalLen);
  let pos = 0;
  parts.forEach((arr) => {
    full.set(arr, pos);
    pos += arr.length;
  });
  return `OPG2:${base45Encode(full)}`;
};

const decodeCompactPacket = (armored) => {
  const buf = base45Decode(armored.slice(5));
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const dec = new TextDecoder();
  let offset = 0;
  const readU8 = () => {
    if (offset >= buf.length) throw new Error("Truncated packet");
    return buf[offset++];
  };
  const readU32 = () => {
    if (offset + 4 > buf.length) throw new Error("Truncated packet");
    const v = dv.getUint32(offset, false);
    offset += 4;
    return v;
  };
  const readU48 = () => {
    if (offset + 6 > buf.length) throw new Error("Truncated packet");
    const hi = dv.getUint16(offset, false);
    const lo = dv.getUint32(offset + 2, false);
    offset += 6;
    return hi * 0x100000000 + lo;
  };
  const readBytes = (len) => {
    if (offset + len > buf.length) throw new Error("Truncated packet");
    const slice = buf.slice(offset, offset + len);
    offset += len;
    return slice;
  };
  const readStr = () => dec.decode(readBytes(readU8()));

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

  let nonce;
  if (isUuidNonce) {
    const h = bytesToHex(readBytes(16));
    nonce = `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
  } else {
    nonce = readStr();
  }

  let prevHash;
  if (hasPrevHash) {
    if (isGenesis) prevHash = "GENESIS";
    else if (isHexHash) prevHash = bytesToHex(readBytes(32));
    else prevHash = readStr();
  }

  const signature = bytesToBase64Url(readBytes(64));
  const payload = {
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

  let cert;
  if (hasCert) {
    const uSame = readU8() === 1;
    const u = uSame ? userId : readStr();
    const kSame = readU8() === 1;
    const k = kSame ? keyId : readStr();
    const p = bytesToBase64Url(readBytes(32));
    const m = readU32();
    const e = new Date(readU48()).toISOString();
    const sig = bytesToBase64Url(readBytes(64));
    cert = { payload: { t: "CERT1", u, k, p, m, e }, sig };
  }

  return {
    payload,
    signature,
    algorithm: "Ed25519",
    ...(cert ? { cert } : {})
  };
};

const isPacketString = (str) =>
  typeof str === "string" && (str.startsWith("OPG1.") || str.startsWith("OPG2:"));

const decodePacket = (armored) => {
  if (armored.startsWith("OPG2:")) return decodeCompactPacket(armored);
  if (!armored.startsWith("OPG1.")) throw new Error("Unsupported packet format");
  return JSON.parse(fromBase64UrlString(armored.slice(5)));
};

const toQrArmored = (armored) => {
  if (armored.startsWith("OPG2:")) return armored;
  return encodeCompactPacket(decodePacket(armored));
};

const packetChainHash = (packet) =>
  sha256Hex(canonicalJson({ payload: packet.payload, signature: packet.signature }));

/* ---------------------------------------------------------------
   SECTION 2: Isolated Customer & Merchant Local Storage + Policy
   --------------------------------------------------------------- */

const defaultCustomerState = () => ({
  balancePaise: 0,
  pendingCustomerDebits: [],
  localSeq: 0,
  localPrevHash: "GENESIS"
});

const loadCustomerState = () => {
  const raw = localStorage.getItem(LOCAL_WALLET_STORAGE);
  if (!raw) return defaultCustomerState();
  try {
    return { ...defaultCustomerState(), ...JSON.parse(raw) };
  } catch {
    return defaultCustomerState();
  }
};

const saveCustomerState = (state) =>
  localStorage.setItem(LOCAL_WALLET_STORAGE, JSON.stringify(state));

const syncLocalBalanceFromServer = (serverBalancePaise) => {
  const state = loadCustomerState();
  state.balancePaise = serverBalancePaise;
  saveCustomerState(state);
};

const defaultMerchantState = () => ({
  pendingMerchantLedger: [],
  seenNonces: [],
  seenMerchantSeqs: []
});

const loadMerchantState = () => {
  const raw = localStorage.getItem(MERCHANT_DEVICE_STORAGE);
  if (!raw) return defaultMerchantState();
  try {
    return { ...defaultMerchantState(), ...JSON.parse(raw) };
  } catch {
    return defaultMerchantState();
  }
};

const saveMerchantState = (state) =>
  localStorage.setItem(MERCHANT_DEVICE_STORAGE, JSON.stringify(state));

const defaultPolicy = () => ({
  localTxnLimitRupees: 500,
  expiryMinutes: 10,
  autoSyncOnReconnect: false
});

const loadPolicy = () => {
  const raw = localStorage.getItem(LOCAL_POLICY_STORAGE);
  if (!raw) return defaultPolicy();
  try {
    return { ...defaultPolicy(), ...JSON.parse(raw) };
  } catch {
    return defaultPolicy();
  }
};

const savePolicy = (policy) => localStorage.setItem(LOCAL_POLICY_STORAGE, JSON.stringify(policy));

const getEffectiveTxnLimitPaise = () => {
  const serverLimit = appConfig ? appConfig.offlineTxnLimitPaise : 50000;
  const policyLimit = Math.round(Number(loadPolicy().localTxnLimitRupees || 500) * 100);
  return Math.max(100, Math.min(serverLimit, policyLimit));
};

/* ---------------------------------------------------------------
   SECTION 3: DOM references & shared helpers
   --------------------------------------------------------------- */

const elements = {
  walletBalance: document.querySelector("#walletBalance"),
  offlineLimit: document.querySelector("#offlineLimit"),
  pendingCount: document.querySelector("#pendingCount"),
  razorpayPill: document.querySelector("#razorpayPill"),
  aiPill: document.querySelector("#aiPill"),
  networkPill: document.querySelector("#networkPill"),
  rolePill: document.querySelector("#rolePill"),
  customerModeBtn: document.querySelector("#customerModeBtn"),
  merchantModeBtn: document.querySelector("#merchantModeBtn"),
  brandHomeLink: document.querySelector("#brandHomeLink"),
  heroModeTag: document.querySelector("#heroModeTag"),
  hubMerchantCard: document.querySelector("#hubMerchantCard"),
  switchRoleBtn: document.querySelector("#switchRoleBtn"),

  // Mobile header, drawer & bottom nav
  mobileMenuBtn: document.querySelector("#mobileMenuBtn"),
  closeSidebarBtn: document.querySelector("#closeSidebarBtn"),
  sidebarBackdrop: document.querySelector("#sidebarBackdrop"),
  mobileSidebar: document.querySelector("#mobileSidebar"),
  mobileNetChip: document.querySelector("#mobileNetChip"),
  mobileRoleChip: document.querySelector("#mobileRoleChip"),
  drawerSubLabel: document.querySelector("#drawerSubLabel"),
  drawerCustomerBtn: document.querySelector("#drawerCustomerBtn"),
  drawerMerchantBtn: document.querySelector("#drawerMerchantBtn"),
  drawerMerchantBadge: document.querySelector("#drawerMerchantBadge"),
  drawerRazorpayPill: document.querySelector("#drawerRazorpayPill"),
  drawerAiPill: document.querySelector("#drawerAiPill"),
  drawerNetworkBtn: document.querySelector("#drawerNetworkBtn"),
  drawerRefreshBtn: document.querySelector("#drawerRefreshBtn"),
  drawerResetBtn: document.querySelector("#drawerResetBtn"),
  bottomMerchantBadge: document.querySelector("#bottomMerchantBadge"),
  bottomMenuBtn: document.querySelector("#bottomMenuBtn"),

  // Dedicated Preload Wallet page
  pagePreloadBalance: document.querySelector("#pagePreloadBalance"),
  pagePreloadCap: document.querySelector("#pagePreloadCap"),
  pagePreloadRemaining: document.querySelector("#pagePreloadRemaining"),
  pageCapMeterFill: document.querySelector("#pageCapMeterFill"),
  pagePreloadAmount: document.querySelector("#pagePreloadAmount"),
  pagePreloadBtn: document.querySelector("#pagePreloadBtn"),
  preloadHistoryBody: document.querySelector("#preloadHistoryBody"),

  // Dedicated Pay Offline (QR) page
  pagePayBalance: document.querySelector("#pagePayBalance"),
  pagePayLimit: document.querySelector("#pagePayLimit"),
  pageMerchantId: document.querySelector("#pageMerchantId"),
  pagePayAmount: document.querySelector("#pagePayAmount"),
  pageGenerateBtn: document.querySelector("#pageGenerateBtn"),
  pageQrBox: document.querySelector("#pageQrBox"),
  pageQrMeta: document.querySelector("#pageQrMeta"),
  pageFullscreenQrBtn: document.querySelector("#pageFullscreenQrBtn"),
  pageCopyPacketBtn: document.querySelector("#pageCopyPacketBtn"),
  pageDownloadOpgBtn: document.querySelector("#pageDownloadOpgBtn"),
  pageCustomerLedger: document.querySelector("#pageCustomerLedger"),
  networkBtn: document.querySelector("#networkBtn"),
  refreshBtn: document.querySelector("#refreshBtn"),
  resetBtn: document.querySelector("#resetBtn"),
  preloadAmount: document.querySelector("#preloadAmount"),
  preloadBtn: document.querySelector("#preloadBtn"),
  payAmount: document.querySelector("#payAmount"),
  merchantId: document.querySelector("#merchantId"),
  generateBtn: document.querySelector("#generateBtn"),
  packetBox: document.querySelector("#packetBox"),
  acceptBtn: document.querySelector("#acceptBtn"),
  tamperBtn: document.querySelector("#tamperBtn"),
  copyPacketBtn: document.querySelector("#copyPacketBtn"),
  syncBtn: document.querySelector("#syncBtn"),
  terminalQrBox: document.querySelector("#terminalQrBox"),
  packetHash: document.querySelector("#packetHash"),
  showFullscreenQrBtn: document.querySelector("#showFullscreenQrBtn"),
  customerLedger: document.querySelector("#customerLedger"),
  merchantLedger: document.querySelector("#merchantLedger"),
  riskBox: document.querySelector("#riskBox"),
  toast: document.querySelector("#toast"),
  merchantTabBadge: document.querySelector("#merchantTabBadge"),

  // Merchant POS tab
  posCertBadge: document.querySelector("#posCertBadge"),
  posMerchantLabel: document.querySelector("#posMerchantLabel"),
  posPendingVolume: document.querySelector("#posPendingVolume"),
  posSettledVolume: document.querySelector("#posSettledVolume"),
  posPacketCount: document.querySelector("#posPacketCount"),
  posMerchantSelect: document.querySelector("#posMerchantSelect"),
  startQrScanBtn: document.querySelector("#startQrScanBtn"),
  stopQrScanBtn: document.querySelector("#stopQrScanBtn"),
  scanQrFileBtn: document.querySelector("#scanQrFileBtn"),
  scanQrFileInput: document.querySelector("#scanQrFileInput"),
  qrScannerBox: document.querySelector("#qrScannerBox"),
  qrVideo: document.querySelector("#qrVideo"),
  qrCameraRow: document.querySelector("#qrCameraRow"),
  qrCameraSelect: document.querySelector("#qrCameraSelect"),
  qrFlashBtn: document.querySelector("#qrFlashBtn"),
  qrScanStatus: document.querySelector("#qrScanStatus"),
  posPacketInput: document.querySelector("#posPacketInput"),
  posLoadLatestBtn: document.querySelector("#posLoadLatestBtn"),
  posAcceptBtn: document.querySelector("#posAcceptBtn"),
  posClearBtn: document.querySelector("#posClearBtn"),
  posTokenPreview: document.querySelector("#posTokenPreview"),
  posFullscreenQrBtn: document.querySelector("#posFullscreenQrBtn"),
  posDownloadPacketBtn: document.querySelector("#posDownloadPacketBtn"),
  posSyncNowBtn: document.querySelector("#posSyncNowBtn"),
  posRiskBox: document.querySelector("#posRiskBox"),
  copyMerchantUrlBtn: document.querySelector("#copyMerchantUrlBtn"),
  posStatusFilter: document.querySelector("#posStatusFilter"),
  exportCsvBtn: document.querySelector("#exportCsvBtn"),
  posLedgerBody: document.querySelector("#posLedgerBody"),

  // Security & Keys tab
  secKeyId: document.querySelector("#secKeyId"),
  secKeyCustody: document.querySelector("#secKeyCustody"),
  secKeyRegStatus: document.querySelector("#secKeyRegStatus"),
  secCertStatus: document.querySelector("#secCertStatus"),
  secChainHead: document.querySelector("#secChainHead"),
  secKeyFingerprint: document.querySelector("#secKeyFingerprint"),
  secPublicKeyPem: document.querySelector("#secPublicKeyPem"),
  copyPubKeyBtn: document.querySelector("#copyPubKeyBtn"),
  rotateKeyBtn: document.querySelector("#rotateKeyBtn"),
  simTamperAmountBtn: document.querySelector("#simTamperAmountBtn"),
  simExpiredBtn: document.querySelector("#simExpiredBtn"),
  simWrongMerchantBtn: document.querySelector("#simWrongMerchantBtn"),
  simReplayBtn: document.querySelector("#simReplayBtn"),
  simChainForkBtn: document.querySelector("#simChainForkBtn"),
  simResultBox: document.querySelector("#simResultBox"),
  inspectCurrentBtn: document.querySelector("#inspectCurrentBtn"),
  inspectorInput: document.querySelector("#inspectorInput"),
  runInspectBtn: document.querySelector("#runInspectBtn"),
  inspectorResult: document.querySelector("#inspectorResult"),
  inspectorChecklist: document.querySelector("#inspectorChecklist"),
  inspectorPayload: document.querySelector("#inspectorPayload"),

  // Risk & Audit tab
  riskDetailCard: document.querySelector("#riskDetailCard"),
  auditCentralCount: document.querySelector("#auditCentralCount"),
  auditCentralVolume: document.querySelector("#auditCentralVolume"),
  auditPreloadCount: document.querySelector("#auditPreloadCount"),
  auditEventCount: document.querySelector("#auditEventCount"),
  exportAuditJsonBtn: document.querySelector("#exportAuditJsonBtn"),
  exportCentralCsvBtn: document.querySelector("#exportCentralCsvBtn"),
  centralLedgerBody: document.querySelector("#centralLedgerBody"),
  riskHistoryBody: document.querySelector("#riskHistoryBody"),
  auditEventsBody: document.querySelector("#auditEventsBody"),

  // Policy & Health tab
  policyTxnLimit: document.querySelector("#policyTxnLimit"),
  serverMaxLimitLabel: document.querySelector("#serverMaxLimitLabel"),
  policyExpiryMinutes: document.querySelector("#policyExpiryMinutes"),
  policyAutoSync: document.querySelector("#policyAutoSync"),
  savePolicyBtn: document.querySelector("#savePolicyBtn"),
  resetPolicyBtn: document.querySelector("#resetPolicyBtn"),
  diagApi: document.querySelector("#diagApi"),
  diagWebCrypto: document.querySelector("#diagWebCrypto"),
  diagNavigatorOnline: document.querySelector("#diagNavigatorOnline"),
  diagRazorpay: document.querySelector("#diagRazorpay"),
  diagGemini: document.querySelector("#diagGemini"),
  diagWalletCap: document.querySelector("#diagWalletCap"),
  runHealthCheckBtn: document.querySelector("#runHealthCheckBtn"),

  // Modals
  receiptModal: document.querySelector("#receiptModal"),
  receiptBody: document.querySelector("#receiptBody"),
  receiptPacketPreview: document.querySelector("#receiptPacketPreview"),
  closeReceiptBtn: document.querySelector("#closeReceiptBtn"),
  qrModal: document.querySelector("#qrModal"),
  qrModalMount: document.querySelector("#qrModalMount"),
  qrModalMeta: document.querySelector("#qrModalMeta"),
  closeQrModalBtn: document.querySelector("#closeQrModalBtn")
};

let appConfig = null;
let appState = null;
let isOnline = navigator.onLine !== false;
let keyRegistered = false;

const money = (paise) =>
  new Intl.NumberFormat("en-IN", {
    style: "currency",
    currency: "INR",
    maximumFractionDigits: 0
  }).format(paise / 100);

const api = async (path, options = {}) => {
  const response = await fetch(path, options);
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(body.error || "Request failed");
  return body;
};

const postJson = (path, body = {}) =>
  api(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body)
  });

const toast = (message, type = "info") => {
  elements.toast.textContent = message;
  elements.toast.className = `toast ${type}`;
  window.setTimeout(() => {
    elements.toast.className = "toast hidden";
  }, 4300);
};

const setBusy = (button, busy, label) => {
  button.disabled = busy;
  button.textContent = busy ? "Working..." : label;
};

const requireOnline = (actionName) => {
  if (!isOnline) {
    toast(`${actionName} requires network connectivity. Switch to Online mode first.`, "error");
    return false;
  }
  return true;
};

const loadRazorpayCheckout = () =>
  new Promise((resolve) => {
    if (window.Razorpay) {
      resolve(true);
      return;
    }
    const script = document.createElement("script");
    script.src = "https://checkout.razorpay.com/v1/checkout.js";
    script.onload = () => resolve(true);
    script.onerror = () => resolve(false);
    document.body.appendChild(script);
  });

const formatTime = (value) => {
  if (!value) return "";
  return new Intl.DateTimeFormat("en-IN", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit"
  }).format(new Date(value));
};

const row = (cells, colspan) => {
  const tr = document.createElement("tr");
  cells.forEach((cell) => {
    const td = document.createElement("td");
    if (typeof cell === "object" && cell !== null) {
      td.appendChild(cell);
    } else {
      td.textContent = String(cell);
    }
    if (colspan) td.colSpan = colspan;
    tr.appendChild(td);
  });
  return tr;
};

const badge = (text) => {
  const span = document.createElement("span");
  const normalized = String(text).toUpperCase();
  let variant = "";
  if (normalized.includes("REJECT") || normalized.includes("FAIL") || normalized.includes("MISSING")) {
    variant = " danger";
  } else if (normalized.includes("PENDING") || normalized.includes("ISSUED")) {
    variant = " pending";
  }
  span.className = `tableBadge${variant}`;
  span.textContent = text;
  return span;
};

const downloadFile = (filename, content, mimeType) => {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
};

/* ---------------------------------------------------------------
   SECTION 4: Real QR Code SVG Generator & Live Camera Scanner
   --------------------------------------------------------------- */

const buildQrSvgElement = (armoredOrQrText) => {
  if (typeof window.qrcode !== "function") return null;

  let qrText = armoredOrQrText;
  try {
    qrText = toQrArmored(armoredOrQrText);
  } catch {
    qrText = armoredOrQrText;
  }

  const isCompact = qrText.startsWith("OPG2:");
  let qr = null;
  const levels = isCompact ? ["L", "M"] : qrText.length > 650 ? ["L"] : ["M", "L"];
  for (const level of levels) {
    try {
      const candidate = window.qrcode(0, level);
      candidate.addData(qrText, isCompact ? "Alphanumeric" : "Byte");
      candidate.make();
      qr = candidate;
      break;
    } catch {
      // Try next error correction level
    }
  }
  if (!qr) return null;

  const count = qr.getModuleCount();
  const margin = 4;
  const scale = 8;
  const totalModules = count + margin * 2;
  const px = totalModules * scale;

  const canvas = document.createElement("canvas");
  canvas.width = px;
  canvas.height = px;
  const ctx = canvas.getContext("2d");
  ctx.fillStyle = "#ffffff";
  ctx.fillRect(0, 0, px, px);
  ctx.fillStyle = "#000000";

  for (let r = 0; r < count; r++) {
    for (let c = 0; c < count; c++) {
      if (qr.isDark(r, c)) {
        ctx.fillRect((c + margin) * scale, (r + margin) * scale, scale, scale);
      }
    }
  }

  const img = document.createElement("img");
  img.className = "qrImage";
  img.alt = "OfflinePay Guard signed payment QR code";
  img.src = canvas.toDataURL("image/png");
  return img;
};

const openFullscreenQr = (armored) => {
  if (!isPacketString(armored)) {
    toast("Generate a valid signed packet first.", "info");
    return;
  }
  const qrEl = buildQrSvgElement(armored);
  if (!qrEl) {
    toast("QR encoder could not fit this payload.", "error");
    return;
  }
  elements.qrModalMount.innerHTML = "";
  elements.qrModalMount.appendChild(qrEl);
  try {
    const packet = decodePacket(armored);
    elements.qrModalMeta.textContent = `${money(packet.payload.amountPaise)} → ${packet.payload.merchantId} · Seq #${packet.payload.seq ?? "—"} · Expires ${formatTime(packet.payload.expiresAt)}`;
  } catch {
    elements.qrModalMeta.textContent = "";
  }
  elements.qrModal.classList.remove("hidden");
};

let qrScannerInstance = null;
let qrDecodeBusy = false;

const stopQrScanner = () => {
  if (qrScannerInstance) {
    try {
      qrScannerInstance.stop();
      qrScannerInstance.destroy();
    } catch {
      // Ignore cleanup errors
    }
    qrScannerInstance = null;
  }
  qrDecodeBusy = false;
  elements.qrVideo.srcObject = null;
  elements.qrScannerBox.classList.add("hidden");
  elements.qrCameraRow.classList.add("hidden");
  elements.qrFlashBtn.classList.add("hidden");
  elements.stopQrScanBtn.classList.add("hidden");
  elements.startQrScanBtn.classList.remove("hidden");
};

const clearActivePacketUi = (statusMessage = "Packet hash appears after generation.") => {
  elements.packetBox.value = "";
  elements.posPacketInput.value = "";
  elements.packetHash.textContent = statusMessage;
  renderTerminalQr("");
  renderPosQrCard("");
  elements.qrModal.classList.add("hidden");
  if (elements.pageQrBox) {
    elements.pageQrBox.innerHTML = "";
    elements.pageQrBox.classList.add("hidden");
  }
  if (elements.pageQrMeta) {
    elements.pageQrMeta.textContent = statusMessage;
  }
  [elements.pageFullscreenQrBtn, elements.pageCopyPacketBtn, elements.pageDownloadOpgBtn].forEach((btn) => {
    if (btn) btn.classList.add("hidden");
  });
};

const handleDecodedQrText = async (rawText) => {
  const trimmed = String(rawText || "").trim();
  if (!isPacketString(trimmed)) {
    elements.qrScanStatus.textContent = "QR detected, but not an OfflinePay payment QR.";
    return false;
  }
  stopQrScanner();
  elements.posPacketInput.value = trimmed;
  try {
    const payload = await verifyAndAcceptPacket(trimmed, elements.posMerchantSelect.value);
    clearActivePacketUi("Payment accepted via QR — ready for next transaction.");
    toast(
      `QR scanned & verified offline: ${money(payload.amountPaise)} for ${payload.merchantId}.`,
      "success"
    );
    renderAllViews();
    const merchant = loadMerchantState();
    const rowEntry = merchant.pendingMerchantLedger.find((r) => r.txn_id === payload.nonce);
    if (rowEntry) openReceiptModal(rowEntry);
  } catch (err) {
    toast(err.message, "error");
  }
  return true;
};

const populateCameraSelector = async () => {
  if (typeof window.QrScanner !== "function") return;
  try {
    const cameras = await window.QrScanner.listCameras(true);
    if (!cameras || cameras.length <= 1) {
      elements.qrCameraRow.classList.add("hidden");
      return;
    }
    elements.qrCameraSelect.innerHTML = "";
    cameras.forEach((cam, idx) => {
      const opt = document.createElement("option");
      opt.value = cam.id;
      opt.textContent = cam.label || `Camera ${idx + 1}`;
      elements.qrCameraSelect.appendChild(opt);
    });

    // Prefer main rear camera if multiple back cameras exist (skip ultra-wide/macro when labeled)
    const backCam =
      cameras.find((c) => /back|rear|environment/i.test(c.label) && !/wide|ultra|macro|tele|0\.5/i.test(c.label)) ||
      cameras.find((c) => /back|rear|environment/i.test(c.label)) ||
      cameras[cameras.length - 1];
    if (backCam && qrScannerInstance) {
      elements.qrCameraSelect.value = backCam.id;
      await qrScannerInstance.setCamera(backCam.id).catch(() => {});
    }
    elements.qrCameraRow.classList.remove("hidden");
  } catch {
    // Non-fatal
  }
};

const startQrScanner = async () => {
  if (typeof window.QrScanner !== "function") {
    toast("QR scanner library failed to load. Reload once online.", "error");
    return;
  }
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
    toast("Camera API unavailable (use HTTPS or localhost, or click 'Scan QR Image').", "error");
    return;
  }

  stopQrScanner();
  elements.qrScannerBox.classList.remove("hidden");
  elements.stopQrScanBtn.classList.remove("hidden");
  elements.startQrScanBtn.classList.add("hidden");
  elements.qrScanStatus.textContent = "Starting camera...";

  try {
    qrScannerInstance = new window.QrScanner(
      elements.qrVideo,
      async (result) => {
        if (qrDecodeBusy) return;
        const text = typeof result === "string" ? result : result && result.data;
        if (!text) return;
        qrDecodeBusy = true;
        try {
          const accepted = await handleDecodedQrText(text);
          if (!accepted) qrDecodeBusy = false;
        } catch {
          qrDecodeBusy = false;
        }
      },
      {
        preferredCamera: "environment",
        maxScansPerSecond: 20,
        highlightScanRegion: true,
        highlightCodeOutline: true,
        returnDetailedScanResult: true,
        calculateScanRegion: (video) => {
          const vw = video.videoWidth || 640;
          const vh = video.videoHeight || 480;
          const side = Math.round(Math.min(vw, vh) * 0.88);
          const scaled = Math.min(760, side);
          return {
            x: Math.round((vw - side) / 2),
            y: Math.round((vh - side) / 2),
            width: side,
            height: side,
            downScaledWidth: scaled,
            downScaledHeight: scaled
          };
        },
        onDecodeError: () => {}
      }
    );

    await qrScannerInstance.start();
    elements.qrScanStatus.textContent = "Hold steady ~25 cm from QR code (or switch lens below).";
    await populateCameraSelector();

    const hasFlash = await qrScannerInstance.hasFlash().catch(() => false);
    if (hasFlash) {
      elements.qrFlashBtn.classList.remove("hidden");
      elements.qrFlashBtn.textContent = "Flash Off";
    }
  } catch (err) {
    stopQrScanner();
    toast(`Camera access failed (${err.message}). Try 'Scan QR Image' instead.`, "error");
  }
};

const scanQrImageFile = async (file) => {
  if (!file || typeof window.QrScanner !== "function") return;
  try {
    const result = await window.QrScanner.scanImage(file, {
      returnDetailedScanResult: true,
      alsoTryWithoutScanRegion: true
    });
    const text = typeof result === "string" ? result : result && result.data;
    if (!text) throw new Error("No QR code found in that image.");
    await handleDecodedQrText(text);
  } catch (err) {
    const msg = typeof err === "string" ? err : err && err.message ? err.message : "No QR code found in that image.";
    toast(msg, "error");
  } finally {
    elements.scanQrFileInput.value = "";
  }
};

/* ---------------------------------------------------------------
   SECTION 5: Multi-tab routing & Role Mode
   --------------------------------------------------------------- */

const VALID_TABS = ["overview", "preload", "pay", "merchant", "receipts", "security", "risk", "settings"];

const openMobileSidebar = () => {
  if (elements.mobileSidebar) elements.mobileSidebar.classList.add("sidebarOpen");
  if (elements.sidebarBackdrop) elements.sidebarBackdrop.classList.remove("hidden");
};

const closeMobileSidebar = () => {
  if (elements.mobileSidebar) elements.mobileSidebar.classList.remove("sidebarOpen");
  if (elements.sidebarBackdrop) elements.sidebarBackdrop.classList.add("hidden");
};

const applyRoleChrome = () => {
  const merchantOnly = isMerchantMode();
  document.body.classList.toggle("merchantMode", merchantOnly);

  if (elements.customerModeBtn) {
    elements.customerModeBtn.classList.toggle("roleSegmentActive", !merchantOnly);
  }
  if (elements.merchantModeBtn) {
    elements.merchantModeBtn.classList.toggle("roleSegmentActive", merchantOnly);
  }
  if (elements.drawerCustomerBtn) {
    elements.drawerCustomerBtn.classList.toggle("roleSegmentActive", !merchantOnly);
  }
  if (elements.drawerMerchantBtn) {
    elements.drawerMerchantBtn.classList.toggle("roleSegmentActive", merchantOnly);
  }
  if (elements.mobileRoleChip) {
    elements.mobileRoleChip.textContent = merchantOnly ? "Merchant" : "Customer";
  }
  if (elements.drawerSubLabel) {
    elements.drawerSubLabel.textContent = merchantOnly ? "Merchant Mode" : "Customer Mode";
  }

  document.querySelectorAll(".tabButton, .sidebarLink, .bottomNavBtn").forEach((btn) => {
    const role = btn.dataset.role || "both";
    const visible = role === "both" || (merchantOnly ? role === "merchant" : role === "customer");
    btn.classList.toggle("hidden", !visible);
  });

  if (elements.rolePill) {
    elements.rolePill.textContent = merchantOnly
      ? "Merchant Mode · Scan & Settle"
      : "Customer Mode · Pay & Preload";
    elements.rolePill.classList.add("pillActive");
  }
  if (elements.heroModeTag) {
    elements.heroModeTag.textContent = merchantOnly ? "Merchant Terminal" : "Customer Banking Portal";
  }
  if (elements.switchRoleBtn) {
    elements.switchRoleBtn.textContent = merchantOnly ? "Switch to Customer Mode" : "Switch to Merchant Mode";
  }
};

const switchTab = (tabName, updateHash = true) => {
  const merchantOnly = isMerchantMode();
  const allowedCustomer = ["overview", "preload", "pay", "security", "risk", "settings"];
  const allowedMerchant = ["merchant", "receipts", "security", "risk", "settings"];
  const fallback = merchantOnly ? "merchant" : "overview";
  const allowed = merchantOnly ? allowedMerchant : allowedCustomer;
  const target = VALID_TABS.includes(tabName) && allowed.includes(tabName) ? tabName : fallback;

  if (target !== "merchant" && qrScannerInstance) stopQrScanner();
  closeMobileSidebar();

  document.querySelectorAll(".tabButton").forEach((btn) => {
    btn.classList.toggle("tabActive", btn.dataset.tab === target);
  });
  document.querySelectorAll(".sidebarLink").forEach((btn) => {
    btn.classList.toggle("tabActive", btn.dataset.drawerTab === target);
  });
  document.querySelectorAll(".bottomNavBtn[data-bottom-tab]").forEach((btn) => {
    btn.classList.toggle("bottomNavActive", btn.dataset.bottomTab === target);
  });
  document.querySelectorAll(".tabPage").forEach((page) => {
    page.classList.toggle("hidden", page.dataset.tabPage !== target);
  });
  const desiredSearch = merchantOnly ? "?mode=merchant" : "";
  if (updateHash) {
    history.replaceState(null, "", `${window.location.pathname}${desiredSearch}#${target}`);
  }
  if (target === "merchant" || target === "receipts") renderMerchantPos();
  if (target === "preload" || target === "pay") renderDedicatedCustomerPages();
  if (target === "security") renderSecurityVault();
  if (target === "risk") renderRiskAndAudit();
  if (target === "settings") renderPolicyAndHealth();
};

const setActiveRole = async (nextRole, preferredTab = null) => {
  activeRole = nextRole === "merchant" ? "merchant" : "customer";
  applyRoleChrome();
  const targetTab = preferredTab || (activeRole === "merchant" ? "merchant" : "overview");
  switchTab(targetTab, true);

  if (activeRole === "customer" && !deviceKeyPair) {
    try {
      deviceKeyPair = await loadDeviceKeyPair();
      if (isOnline) await refresh();
    } catch {
      // Handled gracefully
    }
  } else {
    renderAllViews();
  }
};

document.querySelectorAll(".tabButton").forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab));
});

window.addEventListener("hashchange", () => {
  const hash = window.location.hash.replace("#", "");
  if (VALID_TABS.includes(hash)) switchTab(hash, false);
});

/* ---------------------------------------------------------------
   SECTION 6: Act 1, Act 2, Act 3 & Ledgers
   --------------------------------------------------------------- */

const renderTerminalQr = (armored, metaText = "") => {
  if (!isPacketString(armored)) {
    elements.terminalQrBox.classList.add("hidden");
    elements.terminalQrBox.innerHTML = "";
    elements.showFullscreenQrBtn.classList.add("hidden");
    if (elements.pageQrBox) {
      elements.pageQrBox.classList.add("hidden");
      elements.pageQrBox.innerHTML = "";
    }
    [elements.pageFullscreenQrBtn, elements.pageCopyPacketBtn, elements.pageDownloadOpgBtn].forEach((b) => {
      if (b) b.classList.add("hidden");
    });
    return;
  }
  const img1 = buildQrSvgElement(armored);
  if (img1) {
    elements.terminalQrBox.innerHTML = "";
    elements.terminalQrBox.appendChild(img1);
    elements.terminalQrBox.classList.remove("hidden");
    elements.showFullscreenQrBtn.classList.remove("hidden");
  }
  if (elements.pageQrBox) {
    const img2 = buildQrSvgElement(armored);
    if (img2) {
      elements.pageQrBox.innerHTML = "";
      elements.pageQrBox.appendChild(img2);
      elements.pageQrBox.classList.remove("hidden");
    }
  }
  if (elements.pageQrMeta && metaText) {
    elements.pageQrMeta.textContent = metaText;
  }
  [elements.pageFullscreenQrBtn, elements.pageCopyPacketBtn, elements.pageDownloadOpgBtn].forEach((b) => {
    if (b) b.classList.remove("hidden");
  });
};

const renderLedgers = () => {
  const customer = loadCustomerState();
  const merchant = loadMerchantState();
  elements.customerLedger.innerHTML = "";
  elements.merchantLedger.innerHTML = "";

  const serverCustomer = (appState && appState.customerLedger) || [];
  const serverMerchant = (appState && appState.merchantTransactions) || [];

  const customerRows = [...customer.pendingCustomerDebits, ...serverCustomer];
  if (!customerRows.length) {
    elements.customerLedger.appendChild(row(["No local wallet entries yet."], 4));
  } else {
    customerRows.forEach((entry) => {
      elements.customerLedger.appendChild(
        row([
          String(entry.txn_id).slice(0, 18),
          entry.direction,
          badge(entry.status),
          money(Number(entry.amount_paise))
        ])
      );
    });
  }

  const merchantRows = [...merchant.pendingMerchantLedger, ...serverMerchant];
  if (!merchantRows.length) {
    elements.merchantLedger.appendChild(row(["No merchant packets accepted yet."], 5));
  } else {
    merchantRows.forEach((entry) => {
      elements.merchantLedger.appendChild(
        row([
          String(entry.txn_id).slice(0, 18),
          entry.merchant_id,
          badge(entry.status),
          money(Number(entry.amount_paise)),
          formatTime(entry.created_at)
        ])
      );
    });
  }

  const pendingLocalCount = merchant.pendingMerchantLedger.length;
  const pendingServerCount = serverMerchant.filter((txn) => txn.status === "PENDING_SYNC").length;
  const totalPending = pendingLocalCount + pendingServerCount;
  elements.pendingCount.textContent = String(totalPending);
  [elements.merchantTabBadge, elements.drawerMerchantBadge, elements.bottomMerchantBadge].forEach((el) => {
    if (!el) return;
    el.textContent = String(totalPending);
    el.classList.toggle("hidden", totalPending === 0);
  });
};

const renderDedicatedCustomerPages = () => {
  const customer = loadCustomerState();
  const capPaise = appConfig ? appConfig.offlineWalletCapPaise : 200000;
  const serverBal = (appState && appState.wallet && appState.wallet.balancePaise) || 0;
  const remaining = Math.max(0, capPaise - serverBal);
  const pct = Math.min(100, Math.round((serverBal / Math.max(1, capPaise)) * 100));

  if (elements.pagePreloadBalance) elements.pagePreloadBalance.textContent = money(serverBal);
  if (elements.pagePreloadCap) elements.pagePreloadCap.textContent = money(capPaise);
  if (elements.pagePreloadRemaining) elements.pagePreloadRemaining.textContent = money(remaining);
  if (elements.pageCapMeterFill) elements.pageCapMeterFill.style.width = `${pct}%`;
  if (elements.pagePreloadBtn) {
    elements.pagePreloadBtn.textContent =
      appConfig && appConfig.hasRazorpayKeys ? "Open Razorpay Checkout" : "Simulate Test Preload";
  }

  if (elements.preloadHistoryBody) {
    elements.preloadHistoryBody.innerHTML = "";
    const preloads = (appState && appState.preloads) || [];
    if (!preloads.length) {
      elements.preloadHistoryBody.appendChild(row(["No preload orders yet."], 5));
    } else {
      preloads.forEach((p) => {
        elements.preloadHistoryBody.appendChild(
          row([
            String(p.order_id).slice(0, 18),
            p.source,
            badge(p.status),
            money(Number(p.amount_paise)),
            formatTime(p.paid_at || p.created_at)
          ])
        );
      });
    }
  }

  if (elements.pagePayBalance) elements.pagePayBalance.textContent = money(customer.balancePaise);
  if (elements.pagePayLimit) elements.pagePayLimit.textContent = money(getEffectiveTxnLimitPaise());

  if (elements.pageCustomerLedger) {
    elements.pageCustomerLedger.innerHTML = "";
    const serverCustomer = (appState && appState.customerLedger) || [];
    const customerRows = [...customer.pendingCustomerDebits, ...serverCustomer];
    if (!customerRows.length) {
      elements.pageCustomerLedger.appendChild(row(["No local wallet entries yet."], 4));
    } else {
      customerRows.forEach((entry) => {
        elements.pageCustomerLedger.appendChild(
          row([
            String(entry.txn_id).slice(0, 18),
            entry.direction,
            badge(entry.status),
            money(Number(entry.amount_paise))
          ])
        );
      });
    }
  }
};

const renderAllViews = () => {
  renderLedgers();
  renderDedicatedCustomerPages();
  renderMerchantPos();
  renderSecurityVault();
  renderRiskAndAudit();
  renderPolicyAndHealth();
};

const refresh = async () => {
  const [config, state] = await Promise.all([api("/api/config"), api("/api/state")]);
  appConfig = config;
  appState = state;

  const customer = loadCustomerState();
  const settledIds = new Set([
    ...((state.centralTransactions || []).map((t) => t.txn_id)),
    ...((state.customerLedger || []).map((t) => t.txn_id)),
    ...((state.merchantTransactions || [])
      .filter((t) => t.status === "SYNCED" || t.status === "REJECTED_SYNC")
      .map((t) => t.txn_id))
  ]);

  const serverWasReset =
    state.wallet.balancePaise === 0 &&
    (state.preloads || []).length === 0 &&
    (state.customerLedger || []).length === 0 &&
    (state.centralTransactions || []).length === 0 &&
    (state.wallet.lastSyncedSeq || 0) === 0;

  if (serverWasReset && customer.pendingCustomerDebits.length > 0) {
    customer.pendingCustomerDebits = [];
    customer.localSeq = 0;
    customer.localPrevHash = "GENESIS";
    saveCustomerState(customer);
  } else if (customer.pendingCustomerDebits.length > 0) {
    const remaining = customer.pendingCustomerDebits.filter((entry) => !settledIds.has(entry.txn_id));
    if (remaining.length !== customer.pendingCustomerDebits.length) {
      customer.pendingCustomerDebits = remaining;
      saveCustomerState(customer);
    }
  }

  const stillPendingDebit = customer.pendingCustomerDebits.reduce(
    (sum, entry) => sum + Number(entry.amount_paise || 0),
    0
  );
  syncLocalBalanceFromServer(Math.max(0, state.wallet.balancePaise - stillPendingDebit));

  if (customer.pendingCustomerDebits.length === 0) {
    const updatedCustomer = loadCustomerState();
    updatedCustomer.localSeq = state.wallet.lastSyncedSeq || 0;
    updatedCustomer.localPrevHash = state.wallet.lastSyncedHash || "GENESIS";
    saveCustomerState(updatedCustomer);
  }

  saveTrustedCerts(state.authorityPublicKeyPem, state.deviceCertificate, state.compactCert);

  elements.walletBalance.textContent = money(loadCustomerState().balancePaise);
  elements.offlineLimit.textContent = money(getEffectiveTxnLimitPaise());
  const rzpText = config.hasRazorpayKeys ? "Razorpay ready" : "Razorpay demo";
  const aiText = config.hasGeminiKey ? "AI Gemini" : "AI heuristic";
  [elements.razorpayPill, elements.drawerRazorpayPill].forEach((el) => {
    if (!el) return;
    el.textContent = rzpText;
    el.classList.toggle("pillActive", config.hasRazorpayKeys);
  });
  [elements.aiPill, elements.drawerAiPill].forEach((el) => {
    if (!el) return;
    el.textContent = aiText;
    el.classList.toggle("pillActive", config.hasGeminiKey);
  });
  elements.preloadBtn.textContent = config.hasRazorpayKeys ? "Open Razorpay Checkout" : "Simulate Test Preload";

  if (!isMerchantMode() && !keyRegistered && deviceKeyPair) {
    try {
      const pem = publicKeyRawToSpkiPem(deviceKeyPair.publicKeyRaw);
      const res = await postJson("/api/wallet/register-key", { publicKeyPem: pem });
      if (res.keyId && appState.wallet) appState.wallet.keyId = res.keyId;
      keyRegistered = true;
      if (res.authorityPublicKeyPem && res.deviceCertificate && res.compactCert) {
        saveTrustedCerts(res.authorityPublicKeyPem, res.deviceCertificate, res.compactCert);
      }
      const refreshed = await api("/api/state");
      appState = refreshed;
      saveTrustedCerts(refreshed.authorityPublicKeyPem, refreshed.deviceCertificate, refreshed.compactCert);
    } catch (err) {
      console.warn("Device key registration will retry on next refresh:", err);
    }
  }

  renderAllViews();
};

const syncNetworkStatusPills = () => {
  const statusText = isOnline ? "Online" : "Offline";
  const btnText = isOnline ? "Go Offline" : "Go Online";
  [elements.networkPill, elements.mobileNetChip].forEach((el) => {
    if (!el) return;
    el.textContent = statusText;
    el.classList.toggle("hdrPillOnline", isOnline);
    el.classList.toggle("hdrPillOffline", !isOnline);
  });
  [elements.networkBtn, elements.drawerNetworkBtn].forEach((btn) => {
    if (btn) btn.textContent = btnText;
  });
};

const applyNetworkUi = async (online) => {
  isOnline = Boolean(online);
  syncNetworkStatusPills();

  if (isOnline && loadPolicy().autoSyncOnReconnect) {
    const merchant = loadMerchantState();
    if (merchant.pendingMerchantLedger.length > 0) {
      toast("Back online — auto-syncing pending merchant queue...", "info");
      await handleSync();
    }
  }
  renderPolicyAndHealth();
};

const setNetwork = () => applyNetworkUi(!isOnline);

window.addEventListener("online", () => applyNetworkUi(true));
window.addEventListener("offline", () => applyNetworkUi(false));

const executePreload = async (amountValue, triggerBtn) => {
  if (!requireOnline("Wallet preload")) return;
  const restoreLabel =
    appConfig && appConfig.hasRazorpayKeys ? "Open Razorpay Checkout" : "Simulate Test Preload";
  setBusy(triggerBtn, true, "");
  try {
    const amountRupees = Number(amountValue);
    const amountPaise = Math.round(amountRupees * 100);
    const serverBalance = appState && appState.wallet ? appState.wallet.balancePaise : 0;
    const capPaise = appConfig ? appConfig.offlineWalletCapPaise : 200000;
    if (serverBalance + amountPaise > capPaise) {
      throw new Error(`Exceeds ₹${capPaise / 100} offline wallet cap.`);
    }
    const created = await postJson("/api/preload/create", { amountRupees });

    if (created.mode === "simulated" || !appConfig.hasRazorpayKeys) {
      await postJson("/api/preload/confirm", { orderId: created.order.id, simulated: true });
      toast(`Simulated preload settled: ${money(created.order.amount)}`, "success");
      await refresh();
      return;
    }

    const loaded = await loadRazorpayCheckout();
    if (!loaded || !window.Razorpay) throw new Error("Could not load Razorpay Checkout.");

    const checkout = new window.Razorpay({
      key: appConfig.razorpayKeyId,
      amount: created.order.amount,
      currency: "INR",
      name: "OfflinePay Guard",
      description: "Buildathon sub-wallet preload",
      order_id: created.order.id,
      theme: { color: "#176B5B" },
      handler: async (response) => {
        await postJson("/api/preload/confirm", {
          orderId: response.razorpay_order_id,
          paymentId: response.razorpay_payment_id,
          signature: response.razorpay_signature
        });
        toast("Razorpay Test Mode preload verified and credited.", "success");
        await refresh();
      }
    });
    checkout.open();
  } catch (error) {
    toast(error.message, "error");
  } finally {
    setBusy(triggerBtn, false, restoreLabel);
  }
};

const handlePreload = () => executePreload(elements.preloadAmount.value, elements.preloadBtn);

const executeGenerate = async (amountValue, merchantValue, triggerBtn, idleLabel) => {
  setBusy(triggerBtn, true, "");
  try {
    if (!deviceKeyPair) throw new Error("Device key not ready yet, try again in a moment.");

    const amountPaise = Math.round(Number(amountValue) * 100);
    const merchantId = String(merchantValue || "MCH1").trim().toUpperCase() || "MCH1";
    const customer = loadCustomerState();
    const effectiveLimit = getEffectiveTxnLimitPaise();

    if (!amountPaise || amountPaise <= 0) throw new Error("Enter a valid amount.");
    if (amountPaise > effectiveLimit) {
      throw new Error(`Exceeds ₹${effectiveLimit / 100} offline limit.`);
    }
    if (amountPaise > customer.balancePaise) {
      throw new Error("Insufficient offline sub-wallet balance.");
    }

    const myPubB64u = bytesToBase64Url(deviceKeyPair.publicKeyRaw);
    let trusted = loadTrustedCerts();
    if (!trusted || !trusted.compactCert || trusted.compactCert.payload.p !== myPubB64u) {
      if (isOnline) {
        const pem = publicKeyRawToSpkiPem(deviceKeyPair.publicKeyRaw);
        const res = await postJson("/api/wallet/register-key", { publicKeyPem: pem });
        if (res.keyId && appState && appState.wallet) appState.wallet.keyId = res.keyId;
        keyRegistered = true;
        if (res.authorityPublicKeyPem && res.deviceCertificate && res.compactCert) {
          saveTrustedCerts(res.authorityPublicKeyPem, res.deviceCertificate, res.compactCert);
        }
        trusted = loadTrustedCerts();
      } else {
        throw new Error("Device certificate out of sync with key — click Refresh once while online.");
      }
    }

    const expiryMinutes = Number(loadPolicy().expiryMinutes || 10);
    const issuedAt = new Date();
    const expiresAt = new Date(issuedAt.getTime() + expiryMinutes * 60 * 1000);
    const nonce = crypto.randomUUID();
    const nextSeq = (customer.localSeq || 0) + 1;
    const prevHash = customer.localPrevHash || "GENESIS";

    const payload = {
      type: "OFFLINE_IOU",
      version: 1,
      userId: (appState && appState.wallet && appState.wallet.userId) || "USER1",
      merchantId,
      amountPaise,
      currency: "INR",
      nonce,
      issuedAt: issuedAt.toISOString(),
      expiresAt: expiresAt.toISOString(),
      previousBalancePaise: customer.balancePaise,
      keyId:
        (trusted && trusted.compactCert && trusted.compactCert.payload.k) ||
        (appState && appState.wallet && appState.wallet.keyId) ||
        "USER1-DEVICE-ED25519",
      seq: nextSeq,
      prevHash
    };

    const signature = await signPayloadLocally(payload);
    const packet = {
      payload,
      signature,
      algorithm: "Ed25519",
      ...(trusted && trusted.compactCert ? { cert: trusted.compactCert } : {})
    };
    const armored = encodePacket(packet);
    const packetHash = await packetChainHash(packet);

    customer.balancePaise -= amountPaise;
    customer.localSeq = nextSeq;
    customer.localPrevHash = packetHash;
    customer.pendingCustomerDebits.push({
      txn_id: nonce,
      amount_paise: amountPaise,
      direction: "DEBIT",
      status: "OFFLINE_ISSUED"
    });
    saveCustomerState(customer);

    const summaryText = `Seq #${nextSeq} · ${money(amountPaise)} → ${merchantId} · Expires ${formatTime(expiresAt)} · Hash ${packetHash.slice(0, 14)}...`;
    elements.packetBox.value = armored;
    elements.packetHash.textContent = summaryText;
    elements.walletBalance.textContent = money(customer.balancePaise);
    renderTerminalQr(armored, summaryText);
    toast("Offline signed payment packet & QR generated — no network used.", "success");
    renderAllViews();
  } catch (error) {
    toast(error.message, "error");
  } finally {
    setBusy(triggerBtn, false, idleLabel);
  }
};

const handleGenerate = () =>
  executeGenerate(elements.payAmount.value, elements.merchantId.value, elements.generateBtn, "Generate Signed Packet");

const verifyAndAcceptPacket = async (armoredRaw, merchantIdRaw) => {
  const armored = armoredRaw.trim();
  if (!armored) throw new Error("No packet to accept.");

  const merchantId = merchantIdRaw.trim().toUpperCase() || "MCH1";
  let packet;
  try {
    packet = decodePacket(armored);
  } catch {
    throw new Error("Malformed offline packet.");
  }

  const payload = packet.payload;
  if (!payload || payload.type !== "OFFLINE_IOU" || payload.currency !== "INR") {
    throw new Error("Unsupported payment payload.");
  }
  const serverLimit = appConfig ? appConfig.offlineTxnLimitPaise : 50000;
  if (payload.amountPaise > serverLimit) {
    throw new Error("Exceeds offline transaction limit.");
  }
  if (payload.merchantId !== merchantId) {
    throw new Error(`Merchant mismatch. Packet is payable to ${payload.merchantId}, not ${merchantId}.`);
  }
  if (Date.parse(payload.expiresAt) < Date.now()) {
    throw new Error("Expired offline packet.");
  }

  const merchant = loadMerchantState();
  if (merchant.seenNonces.includes(payload.nonce)) {
    throw new Error("Duplicate transaction. Replay attack blocked.");
  }
  if (typeof payload.seq === "number" && (merchant.seenMerchantSeqs || []).includes(payload.seq)) {
    throw new Error(`Chain fork / double-spend blocked: Seq #${payload.seq} was already spent.`);
  }

  const certCheck = await verifyCertificateAndPacket(packet);
  if (!certCheck.sigValid) {
    throw new Error(`Data tampered or untrusted key. ${certCheck.certReason}.`);
  }

  merchant.seenNonces.push(payload.nonce);
  if (typeof payload.seq === "number") {
    merchant.seenMerchantSeqs = [...(merchant.seenMerchantSeqs || []), payload.seq];
  }
  merchant.pendingMerchantLedger.push({
    txn_id: payload.nonce,
    merchant_id: payload.merchantId,
    amount_paise: payload.amountPaise,
    status: "PENDING_SYNC",
    created_at: new Date().toISOString(),
    packet: armored
  });
  saveMerchantState(merchant);
  return payload;
};

const handleAccept = async () => {
  setBusy(elements.acceptBtn, true, "");
  try {
    await verifyAndAcceptPacket(elements.packetBox.value, elements.merchantId.value);
    clearActivePacketUi("Payment accepted offline — QR cleared. Ready for next payment.");
    toast("Merchant verified signature locally and queued for sync.", "success");
    renderAllViews();
  } catch (error) {
    toast(error.message, "error");
  } finally {
    setBusy(elements.acceptBtn, false, "Merchant Accept");
  }
};

const handleTamper = () => {
  const packet = elements.packetBox.value;
  if (!packet) return;
  const index = Math.max(8, packet.length - 8);
  elements.packetBox.value = `${packet.slice(0, index)}A${packet.slice(index + 1)}`;
  toast("Packet changed. Accepting it should now fail signature validation.", "info");
};

const renderRiskInto = (targetEl, report) => {
  if (!targetEl) return;
  targetEl.classList.remove("hidden");
  targetEl.innerHTML = "";

  const scoreLine = document.createElement("div");
  const label = document.createElement("span");
  const score = document.createElement("strong");
  label.textContent = `AI Risk Score (${report.model || "heuristic"})`;
  score.textContent = `${report.score}/100`;
  scoreLine.append(label, score);

  const summary = document.createElement("p");
  summary.textContent = report.summary;
  targetEl.append(scoreLine, summary);

  (report.findings || []).slice(0, 3).forEach((finding) => {
    const small = document.createElement("small");
    small.textContent = finding;
    targetEl.appendChild(small);
  });
};

const renderRisk = (report) => {
  renderRiskInto(elements.riskBox, report);
  renderRiskInto(elements.posRiskBox, report);
};

const handleSync = async () => {
  if (!requireOnline("Ledger reconciliation")) return;
  setBusy(elements.syncBtn, true, "");
  setBusy(elements.posSyncNowBtn, true, "");
  try {
    const merchant = loadMerchantState();
    const packets = merchant.pendingMerchantLedger.map((entry) => ({
      txnId: entry.txn_id,
      armored: entry.packet
    }));

    const result = await postJson("/api/sync/merchant", { packets });
    renderRisk(result.riskReport);

    saveMerchantState(defaultMerchantState());
    const customer = loadCustomerState();
    customer.pendingCustomerDebits = [];
    saveCustomerState(customer);
    clearActivePacketUi("Ledger synced — ready for next offline payment.");

    if (result.rejected > 0) {
      toast(`${result.synced} synced, ${result.rejected} rejected in ${result.batchId}.`, "error");
    } else {
      toast(`${result.synced} transaction(s) synced · AI Risk ${result.riskReport.score}/100.`, "success");
    }
    await refresh();
  } catch (error) {
    toast(error.message, "error");
  } finally {
    setBusy(elements.syncBtn, false, "Sync & Run AI Risk Review");
    setBusy(elements.posSyncNowBtn, false, "Settle & Run AI Risk Review");
  }
};

/* ---------------------------------------------------------------
   SECTION 7: Merchant POS & Receipts tab
   --------------------------------------------------------------- */

const getMerchantName = (id) => {
  const list = (appState && appState.merchants) || [
    { id: "MCH1", name: "Campus Canteen" },
    { id: "MCH2", name: "Metro Kiosk" },
    { id: "MCH3", name: "Patel Kirana Store" }
  ];
  const found = list.find((m) => m.id === id);
  return found ? `${found.id} — ${found.name}` : id;
};

const renderPosQrCard = async (armored) => {
  elements.posTokenPreview.innerHTML = "";
  if (!isPacketString(armored)) {
    const div = document.createElement("div");
    div.className = "tokenPlaceholder";
    div.textContent =
      "Generate an offline payment on the Terminal tab to display a scannable QR code for a second merchant device.";
    elements.posTokenPreview.appendChild(div);
    return;
  }

  let packet;
  try {
    packet = decodePacket(armored);
  } catch {
    return;
  }

  const svg = buildQrSvgElement(armored);
  const hash = await sha256Hex(armored);
  const card = document.createElement("div");
  card.className = "tokenCard";

  const qrMount = document.createElement("div");
  qrMount.className = "qrSvgMount";
  if (svg) qrMount.appendChild(svg);

  const meta = document.createElement("div");
  meta.className = "tokenMeta";
  const rows = [
    ["Amount", money(packet.payload.amountPaise)],
    ["Payee", packet.payload.merchantId],
    ["Sequence", packet.payload.seq ? `#${packet.payload.seq}` : "—"],
    ["Expires", formatTime(packet.payload.expiresAt)],
    ["Hash", `${hash.slice(0, 14)}...`]
  ];
  rows.forEach(([k, v]) => {
    const line = document.createElement("div");
    const s = document.createElement("span");
    const b = document.createElement("strong");
    s.textContent = k;
    b.textContent = v;
    line.append(s, b);
    meta.appendChild(line);
  });

  card.append(qrMount, meta);
  elements.posTokenPreview.appendChild(card);
};

const openReceiptModal = (entry) => {
  elements.receiptBody.innerHTML = "";
  const pairs = [
    ["Transaction ID", entry.txn_id],
    ["Merchant", getMerchantName(entry.merchant_id)],
    ["Amount", money(Number(entry.amount_paise))],
    ["Status", entry.status],
    ...(entry.risk_summary ? [["Verification Note", entry.risk_summary]] : []),
    ["Created", formatTime(entry.created_at) || "—"],
    ["Synced", entry.synced_at ? formatTime(entry.synced_at) : "Pending"]
  ];
  pairs.forEach(([k, v]) => {
    const div = document.createElement("div");
    const s = document.createElement("span");
    const b = document.createElement("strong");
    s.textContent = k;
    b.textContent = v;
    div.append(s, b);
    elements.receiptBody.appendChild(div);
  });
  elements.receiptPacketPreview.textContent = entry.packet || "Packet archived on server.";
  elements.receiptModal.classList.remove("hidden");
};

const renderMerchantPos = () => {
  const activeMerchant = elements.posMerchantSelect.value || "MCH1";
  elements.posMerchantLabel.textContent = getMerchantName(activeMerchant);

  const trusted = loadTrustedCerts();
  if (trusted && trusted.authorityPublicKeyPem && trusted.deviceCertificate && Date.parse(trusted.deviceCertificate.payload.expiresAt) > Date.now()) {
    elements.posCertBadge.textContent = "Cert Cached";
    elements.posCertBadge.className = "tableBadge";
    sha256Hex(trusted.authorityPublicKeyPem).then((fp) => {
      elements.posCertBadge.textContent = `Cert Cached · ${fp.slice(0, 6).toUpperCase()}`;
    }).catch(() => {});
  } else {
    elements.posCertBadge.textContent = "Cert Missing";
    elements.posCertBadge.className = "tableBadge danger";
  }

  const merchant = loadMerchantState();
  const serverMerchant = (appState && appState.merchantTransactions) || [];
  const allRows = [...merchant.pendingMerchantLedger, ...serverMerchant];

  const pendingVol = allRows
    .filter((r) => r.status === "PENDING_SYNC")
    .reduce((sum, r) => sum + Number(r.amount_paise || 0), 0);
  const settledVol = allRows
    .filter((r) => r.status === "SYNCED")
    .reduce((sum, r) => sum + Number(r.amount_paise || 0), 0);

  elements.posPendingVolume.textContent = money(pendingVol);
  elements.posSettledVolume.textContent = money(settledVol);
  elements.posPacketCount.textContent = String(allRows.length);

  const filter = elements.posStatusFilter.value || "ALL";
  const filtered = filter === "ALL" ? allRows : allRows.filter((r) => r.status === filter);

  elements.posLedgerBody.innerHTML = "";
  if (!filtered.length) {
    elements.posLedgerBody.appendChild(row(["No merchant transactions match this filter."], 6));
  } else {
    filtered.forEach((entry) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "tableLinkBtn";
      btn.textContent = "Receipt";
      btn.addEventListener("click", () => openReceiptModal(entry));

      elements.posLedgerBody.appendChild(
        row([
          String(entry.txn_id).slice(0, 16),
          entry.merchant_id,
          badge(entry.status),
          money(Number(entry.amount_paise)),
          formatTime(entry.created_at),
          btn
        ])
      );
    });
  }

  renderPosQrCard(elements.packetBox.value.trim());
};

/* ---------------------------------------------------------------
   SECTION 8: Security & Key Vault tab
   --------------------------------------------------------------- */

const renderSecurityVault = async () => {
  const trusted = loadTrustedCerts();
  const customer = loadCustomerState();

  elements.secKeyId.textContent = (appState && appState.wallet && appState.wallet.keyId) || "USER1-DEVICE-ED25519";
  elements.secKeyCustody.textContent = isMerchantMode() ? "Merchant Device (No Private Key)" : keyCustodyLabel;
  elements.secKeyRegStatus.textContent = isMerchantMode()
    ? "Verifies via Cached Cert"
    : keyRegistered
      ? "Verified on Server"
      : "Local Only (Pending Sync)";
  elements.secCertStatus.textContent =
    trusted && trusted.deviceCertificate
      ? `Valid until ${formatTime(trusted.deviceCertificate.payload.expiresAt)}`
      : "Not Cached";
  elements.secChainHead.textContent = `Seq #${customer.localSeq || 0} · ${(customer.localPrevHash || "GENESIS").slice(0, 12)}`;

  if (!deviceKeyPair) {
    const fallbackPem = trusted && trusted.deviceCertificate ? trusted.deviceCertificate.payload.publicKeyPem : "";
    elements.secPublicKeyPem.value = fallbackPem;
    elements.secKeyFingerprint.textContent = fallbackPem ? (await sha256Hex(fallbackPem)).slice(0, 24).toUpperCase() : "—";
    return;
  }

  const pem = publicKeyRawToSpkiPem(deviceKeyPair.publicKeyRaw);
  const fp = await sha256Hex(pem);
  elements.secKeyFingerprint.textContent = fp.slice(0, 24).toUpperCase();
  elements.secPublicKeyPem.value = pem;
};

const runPacketInspection = async (armoredRaw) => {
  const armored = armoredRaw.trim();
  if (!armored) {
    toast("Paste an OPG1... packet to inspect.", "info");
    return;
  }

  elements.inspectorResult.classList.remove("hidden");
  elements.inspectorChecklist.innerHTML = "";
  elements.inspectorPayload.textContent = "";

  const addCheck = (label, pass, detail) => {
    const li = document.createElement("li");
    const left = document.createElement("span");
    const right = document.createElement("span");
    left.textContent = detail ? `${label} (${detail})` : label;
    right.className = pass ? "checkPass" : "checkFail";
    right.textContent = pass ? "PASS" : "FAIL";
    li.append(left, right);
    elements.inspectorChecklist.appendChild(li);
  };

  let packet;
  try {
    packet = decodePacket(armored);
    addCheck("OPG1 Armor Format", true);
  } catch (err) {
    addCheck("OPG1 Armor Format", false, err.message);
    return;
  }

  const payload = packet.payload || {};
  const certCheck = await verifyCertificateAndPacket(packet);
  const withinLimit = Number(payload.amountPaise) <= (appConfig ? appConfig.offlineTxnLimitPaise : 50000);
  const notExpired = Date.parse(payload.expiresAt) >= Date.now();
  const merchant = loadMerchantState();
  const notReplayed = !merchant.seenNonces.includes(payload.nonce);
  const seqOk =
    typeof payload.seq !== "number" || !(merchant.seenMerchantSeqs || []).includes(payload.seq);

  addCheck("Server Certificate Trust", certCheck.certVerified, certCheck.certReason);
  addCheck("Ed25519 Signature", certCheck.sigValid);
  addCheck("Offline Limit", withinLimit, money(Number(payload.amountPaise || 0)));
  addCheck("Expiry Window", notExpired, formatTime(payload.expiresAt));
  addCheck("Nonce Replay Check", notReplayed);
  addCheck("Hash-Chain Sequence", seqOk, typeof payload.seq === "number" ? `Seq #${payload.seq}` : "Legacy");

  elements.inspectorPayload.textContent = JSON.stringify(packet, null, 2);
};

const runThreatSimulation = async (mode) => {
  if (!deviceKeyPair) {
    toast("Switch to Full Demo Mode to sign synthetic attack vectors.", "info");
    return;
  }
  let sampleArmored = elements.packetBox.value.trim();

  if (!sampleArmored) {
    const issued = new Date();
    const payload = {
      type: "OFFLINE_IOU",
      version: 1,
      userId: "USER1",
      merchantId: "MCH1",
      amountPaise: 15000,
      currency: "INR",
      nonce: crypto.randomUUID(),
      issuedAt: issued.toISOString(),
      expiresAt: new Date(issued.getTime() + 10 * 60 * 1000).toISOString(),
      previousBalancePaise: 50000,
      keyId: (appState && appState.wallet && appState.wallet.keyId) || "USER1-DEVICE-ED25519",
      seq: 1,
      prevHash: "GENESIS"
    };
    const signature = await signPayloadLocally(payload);
    sampleArmored = encodePacket({ payload, signature, algorithm: "Ed25519" });
  }

  const packet = decodePacket(sampleArmored);
  let testPacket = JSON.parse(JSON.stringify(packet));
  let expectedMerchant = packet.payload.merchantId;

  if (mode === "tamper") {
    testPacket.payload.amountPaise = packet.payload.amountPaise + 10000;
  } else if (mode === "expired") {
    testPacket.payload.expiresAt = new Date(Date.now() - 60 * 1000).toISOString();
    testPacket.signature = await signPayloadLocally(testPacket.payload);
  } else if (mode === "merchant") {
    expectedMerchant = packet.payload.merchantId === "MCH1" ? "MCH2" : "MCH1";
  } else if (mode === "replay") {
    const merchant = loadMerchantState();
    if (!merchant.seenNonces.includes(testPacket.payload.nonce)) {
      merchant.seenNonces.push(testPacket.payload.nonce);
      saveMerchantState(merchant);
    }
  } else if (mode === "fork") {
    const forkedSeq = typeof testPacket.payload.seq === "number" ? testPacket.payload.seq : 1;
    const merchant = loadMerchantState();
    if (!(merchant.seenMerchantSeqs || []).includes(forkedSeq)) {
      merchant.seenMerchantSeqs = [...(merchant.seenMerchantSeqs || []), forkedSeq];
      saveMerchantState(merchant);
    }
    testPacket.payload.nonce = crypto.randomUUID();
    testPacket.payload.seq = forkedSeq;
    testPacket.signature = await signPayloadLocally(testPacket.payload);
  }

  const testArmored = encodePacket(testPacket);
  elements.inspectorInput.value = testArmored;

  let outcome = "Accepted";
  let blocked = false;
  try {
    await verifyAndAcceptPacket(testArmored, expectedMerchant);
  } catch (err) {
    outcome = err.message;
    blocked = true;
  }

  elements.simResultBox.classList.remove("hidden");
  elements.simResultBox.classList.toggle("blocked", blocked);
  elements.simResultBox.textContent = blocked
    ? `Blocked by OfflinePay Guard: ${outcome}`
    : `Unexpectedly accepted: ${outcome}`;
  await runPacketInspection(testArmored);
};

/* ---------------------------------------------------------------
   SECTION 9: Risk & Audit Log tab
   --------------------------------------------------------------- */

const renderRiskAndAudit = () => {
  const reports = (appState && appState.riskReports) || [];
  const central = (appState && appState.centralTransactions) || [];
  const preloads = (appState && appState.preloads) || [];
  const auditEvents = (appState && appState.auditEvents) || [];

  elements.auditCentralCount.textContent = String(central.length);
  const centralVol = central.reduce((sum, t) => sum + Number(t.amount_paise || 0), 0);
  elements.auditCentralVolume.textContent = money(centralVol);
  elements.auditPreloadCount.textContent = String(preloads.length);
  elements.auditEventCount.textContent = String(auditEvents.length);

  elements.riskDetailCard.innerHTML = "";
  if (!reports.length) {
    const p = document.createElement("p");
    p.className = "mutedCopy";
    p.textContent =
      "No reconciliation batch has been analyzed yet. Sync pending transactions from Terminal or Merchant POS to generate a report.";
    elements.riskDetailCard.appendChild(p);
  } else {
    const latest = reports[0];
    let parsed = {};
    try {
      parsed = JSON.parse(latest.raw_json || "{}");
    } catch {
      parsed = {};
    }
    const score = Number(latest.score || 0);
    const tier = score >= 60 ? "high" : score >= 30 ? "medium" : "low";

    const top = document.createElement("div");
    top.className = "kvList";
    [
      ["Batch ID", latest.batch_id],
      ["Risk Score", `${score}/100 (${tier.toUpperCase()})`],
      ["Model", parsed.model || "heuristic"]
    ].forEach(([k, v]) => {
      const line = document.createElement("div");
      const s = document.createElement("span");
      const b = document.createElement("strong");
      s.textContent = k;
      b.textContent = String(v);
      line.append(s, b);
      top.appendChild(line);
    });

    const meter = document.createElement("div");
    meter.className = "riskMeterTrack";
    const fill = document.createElement("div");
    fill.className = `riskMeterFill ${tier}`;
    fill.style.width = `${Math.max(4, score)}%`;
    meter.appendChild(fill);

    const summary = document.createElement("p");
    summary.className = "mutedCopy";
    summary.textContent = latest.summary;

    elements.riskDetailCard.append(top, meter, summary);

    if (Array.isArray(parsed.findings) && parsed.findings.length) {
      const list = document.createElement("ul");
      list.className = "checkList";
      parsed.findings.forEach((f) => {
        const li = document.createElement("li");
        li.textContent = String(f);
        list.appendChild(li);
      });
      elements.riskDetailCard.appendChild(list);
    }
  }

  elements.centralLedgerBody.innerHTML = "";
  if (!central.length) {
    elements.centralLedgerBody.appendChild(row(["No centrally verified transactions yet."], 5));
  } else {
    central.forEach((t) => {
      elements.centralLedgerBody.appendChild(
        row([
          String(t.txn_id).slice(0, 16),
          t.merchant_id,
          money(Number(t.amount_paise)),
          String(t.packet_hash).slice(0, 14) + "...",
          formatTime(t.verified_at)
        ])
      );
    });
  }

  elements.riskHistoryBody.innerHTML = "";
  if (!reports.length) {
    elements.riskHistoryBody.appendChild(row(["No risk reports recorded yet."], 4));
  } else {
    reports.forEach((r) => {
      elements.riskHistoryBody.appendChild(
        row([r.batch_id, badge(`${r.score}/100`), r.summary, formatTime(r.created_at)])
      );
    });
  }

  elements.auditEventsBody.innerHTML = "";
  if (!auditEvents.length) {
    elements.auditEventsBody.appendChild(row(["No audit events recorded yet."], 4));
  } else {
    auditEvents.forEach((ev) => {
      elements.auditEventsBody.appendChild(
        row([badge(ev.event_type), ev.actor, ev.summary, formatTime(ev.created_at)])
      );
    });
  }
};

/* ---------------------------------------------------------------
   SECTION 10: Policy & Health tab
   --------------------------------------------------------------- */

const renderPolicyAndHealth = () => {
  const policy = loadPolicy();
  const serverMaxRupees = appConfig ? appConfig.offlineTxnLimitPaise / 100 : 500;
  elements.serverMaxLimitLabel.textContent = `₹${serverMaxRupees}`;
  elements.policyTxnLimit.max = String(serverMaxRupees);
  elements.policyTxnLimit.value = String(Math.min(policy.localTxnLimitRupees, serverMaxRupees));
  elements.policyExpiryMinutes.value = String(policy.expiryMinutes);
  elements.policyAutoSync.checked = Boolean(policy.autoSyncOnReconnect);

  elements.diagWebCrypto.textContent =
    window.crypto && window.crypto.subtle ? `Ed25519 (${keyCustodyLabel})` : "Unavailable";
  elements.diagNavigatorOnline.textContent = navigator.onLine ? "Browser Online" : "Browser Offline";
  elements.diagRazorpay.textContent = appConfig && appConfig.hasRazorpayKeys ? "Test Mode Configured" : "Simulated Demo";
  elements.diagGemini.textContent = appConfig && appConfig.hasGeminiKey ? "Gemini API Configured" : "Local Heuristic Fallback";
  elements.diagWalletCap.textContent = appConfig ? money(appConfig.offlineWalletCapPaise) : "₹2,000";
};

const runHealthCheck = async (showToast = false) => {
  try {
    const res = await api("/api/health");
    elements.diagApi.textContent = res.ok ? `Healthy (${formatTime(res.time)})` : "Degraded";
    if (showToast) toast("Backend health check passed.", "success");
  } catch (err) {
    elements.diagApi.textContent = "Unreachable";
    if (showToast) toast(err.message, "error");
  }
};

/* ---------------------------------------------------------------
   SECTION 11: Wiring + boot
   --------------------------------------------------------------- */

elements.networkBtn.addEventListener("click", setNetwork);
elements.drawerNetworkBtn.addEventListener("click", () => {
  setNetwork();
  closeMobileSidebar();
});
elements.mobileMenuBtn.addEventListener("click", openMobileSidebar);
elements.bottomMenuBtn.addEventListener("click", openMobileSidebar);
elements.closeSidebarBtn.addEventListener("click", closeMobileSidebar);
elements.sidebarBackdrop.addEventListener("click", closeMobileSidebar);
elements.mobileRoleChip.addEventListener("click", () => {
  setActiveRole(isMerchantMode() ? "customer" : "merchant");
});
elements.customerModeBtn.addEventListener("click", () => setActiveRole("customer", "overview"));
elements.merchantModeBtn.addEventListener("click", () => setActiveRole("merchant", "merchant"));
elements.drawerCustomerBtn.addEventListener("click", () => setActiveRole("customer", "overview"));
elements.drawerMerchantBtn.addEventListener("click", () => setActiveRole("merchant", "merchant"));
document.querySelectorAll("[data-drawer-tab]").forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.dataset.drawerTab));
});
document.querySelectorAll("[data-bottom-tab]").forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.dataset.bottomTab));
});
elements.brandHomeLink.addEventListener("click", (e) => {
  e.preventDefault();
  switchTab(isMerchantMode() ? "merchant" : "overview");
});
elements.hubMerchantCard.addEventListener("click", () => setActiveRole("merchant", "merchant"));
elements.switchRoleBtn.addEventListener("click", () => {
  setActiveRole(isMerchantMode() ? "customer" : "merchant");
});

document.querySelectorAll("[data-goto-tab]").forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.dataset.gotoTab));
});
document.querySelectorAll("[data-page-preload]").forEach((btn) => {
  btn.addEventListener("click", () => {
    elements.pagePreloadAmount.value = btn.dataset.pagePreload;
  });
});
document.querySelectorAll("[data-page-pay]").forEach((btn) => {
  btn.addEventListener("click", () => {
    elements.pagePayAmount.value = btn.dataset.pagePay;
  });
});

elements.pagePreloadBtn.addEventListener("click", () =>
  executePreload(elements.pagePreloadAmount.value, elements.pagePreloadBtn)
);
elements.pageGenerateBtn.addEventListener("click", () =>
  executeGenerate(elements.pagePayAmount.value, elements.pageMerchantId.value, elements.pageGenerateBtn, "Generate Payment QR")
);
elements.pageFullscreenQrBtn.addEventListener("click", () => openFullscreenQr(elements.packetBox.value.trim()));
elements.pageCopyPacketBtn.addEventListener("click", async () => {
  const val = elements.packetBox.value.trim();
  if (!val) return toast("No packet to copy.", "info");
  await navigator.clipboard.writeText(val);
  toast("Signed packet copied to clipboard.", "info");
});
elements.pageDownloadOpgBtn.addEventListener("click", () => {
  const val = elements.packetBox.value.trim();
  if (!val) return toast("Generate a packet first.", "info");
  downloadFile(`offlinepay-${Date.now()}.opg`, val, "text/plain");
});
const handleRefreshAction = () => {
  if (!requireOnline("Refresh")) return;
  closeMobileSidebar();
  refresh().catch((error) => toast(error.message, "error"));
};

const handleResetAction = async () => {
  if (!requireOnline("Demo reset")) return;
  closeMobileSidebar();
  await api("/api/demo/reset", { method: "POST" });
  localStorage.removeItem(LOCAL_WALLET_STORAGE);
  localStorage.removeItem(MERCHANT_DEVICE_STORAGE);
  clearActivePacketUi("Packet hash appears after generation.");
  elements.riskBox.className = "riskBox hidden";
  elements.posRiskBox.className = "riskBox hidden";
  toast("Demo state reset.", "info");
  await refresh();
};

elements.refreshBtn.addEventListener("click", handleRefreshAction);
elements.drawerRefreshBtn.addEventListener("click", handleRefreshAction);
elements.preloadBtn.addEventListener("click", handlePreload);
elements.generateBtn.addEventListener("click", handleGenerate);
elements.acceptBtn.addEventListener("click", handleAccept);
elements.tamperBtn.addEventListener("click", handleTamper);
elements.copyPacketBtn.addEventListener("click", async () => {
  const val = elements.packetBox.value.trim();
  if (!val) return toast("No packet to copy.", "info");
  await navigator.clipboard.writeText(val);
  toast("Signed packet copied to clipboard.", "info");
});
elements.showFullscreenQrBtn.addEventListener("click", () => openFullscreenQr(elements.packetBox.value.trim()));
elements.syncBtn.addEventListener("click", handleSync);

elements.resetBtn.addEventListener("click", handleResetAction);
elements.drawerResetBtn.addEventListener("click", handleResetAction);

// Preset chips
document.querySelectorAll("[data-preload-preset]").forEach((btn) => {
  btn.addEventListener("click", () => {
    elements.preloadAmount.value = btn.dataset.preloadPreset;
  });
});
document.querySelectorAll("[data-pay-preset]").forEach((btn) => {
  btn.addEventListener("click", () => {
    elements.payAmount.value = btn.dataset.payPreset;
  });
});

// Merchant POS wiring
elements.posMerchantSelect.addEventListener("change", () => {
  elements.merchantId.value = elements.posMerchantSelect.value;
  renderMerchantPos();
});
elements.posStatusFilter.addEventListener("change", renderMerchantPos);
elements.startQrScanBtn.addEventListener("click", startQrScanner);
elements.stopQrScanBtn.addEventListener("click", stopQrScanner);
elements.qrCameraSelect.addEventListener("change", async () => {
  if (qrScannerInstance && elements.qrCameraSelect.value) {
    await qrScannerInstance.setCamera(elements.qrCameraSelect.value).catch((err) => toast(err.message, "error"));
  }
});
elements.qrFlashBtn.addEventListener("click", async () => {
  if (!qrScannerInstance) return;
  try {
    await qrScannerInstance.toggleFlash();
    elements.qrFlashBtn.textContent = qrScannerInstance.isFlashOn() ? "Flash On" : "Flash Off";
  } catch (err) {
    toast(err.message, "error");
  }
});
elements.scanQrFileBtn.addEventListener("click", () => elements.scanQrFileInput.click());
elements.scanQrFileInput.addEventListener("change", (e) => {
  const file = e.target.files && e.target.files[0];
  if (file) scanQrImageFile(file);
});
elements.posLoadLatestBtn.addEventListener("click", () => {
  const latest = elements.packetBox.value.trim();
  if (!latest) return toast("No packet generated yet on the Terminal tab.", "info");
  elements.posPacketInput.value = latest;
});
elements.posClearBtn.addEventListener("click", () => {
  elements.posPacketInput.value = "";
});
elements.posAcceptBtn.addEventListener("click", async () => {
  try {
    await verifyAndAcceptPacket(elements.posPacketInput.value, elements.posMerchantSelect.value);
    clearActivePacketUi("Payment accepted at Merchant POS — QR cleared.");
    toast("POS verified signature offline and queued for settlement.", "success");
    renderAllViews();
  } catch (err) {
    toast(err.message, "error");
  }
});
elements.posFullscreenQrBtn.addEventListener("click", () => openFullscreenQr(elements.packetBox.value.trim()));
elements.posDownloadPacketBtn.addEventListener("click", () => {
  const val = elements.packetBox.value.trim();
  if (!val) return toast("Generate a packet first.", "info");
  downloadFile(`offlinepay-${Date.now()}.opg`, val, "text/plain");
});
elements.posSyncNowBtn.addEventListener("click", handleSync);
elements.copyMerchantUrlBtn.addEventListener("click", async () => {
  const url = `${window.location.origin}/?mode=merchant#merchant`;
  await navigator.clipboard.writeText(url);
  toast("Merchant Terminal URL copied — open it on Phone 2 while online.", "info");
});
elements.exportCsvBtn.addEventListener("click", () => {
  const merchant = loadMerchantState();
  const serverMerchant = (appState && appState.merchantTransactions) || [];
  const rows = [...merchant.pendingMerchantLedger, ...serverMerchant];
  const csv = [
    "txn_id,merchant_id,amount_paise,status,created_at",
    ...rows.map((r) => `${r.txn_id},${r.merchant_id},${r.amount_paise},${r.status},${r.created_at || ""}`)
  ].join("\n");
  downloadFile(`merchant-settlement-${Date.now()}.csv`, csv, "text/csv");
  toast("Merchant settlement CSV exported.", "success");
});

// Security & Keys wiring
elements.copyPubKeyBtn.addEventListener("click", async () => {
  if (!elements.secPublicKeyPem.value) return;
  await navigator.clipboard.writeText(elements.secPublicKeyPem.value);
  toast("Public key PEM copied.", "info");
});
elements.rotateKeyBtn.addEventListener("click", async () => {
  if (isMerchantMode()) {
    toast("Key rotation is only available on the Customer device.", "info");
    return;
  }
  if (!requireOnline("Key rotation")) return;
  const merchant = loadMerchantState();
  const customer = loadCustomerState();
  if (merchant.pendingMerchantLedger.length > 0 || customer.pendingCustomerDebits.length > 0) {
    toast("Sync pending offline packets before rotating device keys so existing IOUs remain verifiable.", "error");
    return;
  }
  try {
    deviceKeyPair = await generateDeviceKeyPair();
    const pem = publicKeyRawToSpkiPem(deviceKeyPair.publicKeyRaw);
    const res = await postJson("/api/wallet/register-key", { publicKeyPem: pem, rotated: true });
    keyRegistered = true;
    if (res.authorityPublicKeyPem && res.deviceCertificate && res.compactCert) {
      saveTrustedCerts(res.authorityPublicKeyPem, res.deviceCertificate, res.compactCert);
    }
    toast(`Device Ed25519 keypair rotated (${res.keyId}).`, "success");
    await refresh();
  } catch (err) {
    toast(err.message, "error");
  }
});
elements.inspectCurrentBtn.addEventListener("click", () => {
  const val = elements.packetBox.value.trim();
  if (!val) return toast("Generate a packet first.", "info");
  elements.inspectorInput.value = val;
  runPacketInspection(val);
});
elements.runInspectBtn.addEventListener("click", () => runPacketInspection(elements.inspectorInput.value));
elements.simTamperAmountBtn.addEventListener("click", () => runThreatSimulation("tamper"));
elements.simExpiredBtn.addEventListener("click", () => runThreatSimulation("expired"));
elements.simWrongMerchantBtn.addEventListener("click", () => runThreatSimulation("merchant"));
elements.simReplayBtn.addEventListener("click", () => runThreatSimulation("replay"));
elements.simChainForkBtn.addEventListener("click", () => runThreatSimulation("fork"));

// Risk & Audit wiring
elements.exportAuditJsonBtn.addEventListener("click", () => {
  const payload = {
    exportedAt: new Date().toISOString(),
    wallet: appState ? appState.wallet : null,
    centralTransactions: appState ? appState.centralTransactions : [],
    riskReports: appState ? appState.riskReports : [],
    auditEvents: appState ? appState.auditEvents : []
  };
  downloadFile(`offlinepay-audit-${Date.now()}.json`, JSON.stringify(payload, null, 2), "application/json");
  toast("Audit log JSON exported.", "success");
});
elements.exportCentralCsvBtn.addEventListener("click", () => {
  const central = (appState && appState.centralTransactions) || [];
  const csv = [
    "txn_id,user_id,merchant_id,amount_paise,status,verified_at,packet_hash",
    ...central.map(
      (t) => `${t.txn_id},${t.user_id},${t.merchant_id},${t.amount_paise},${t.status},${t.verified_at},${t.packet_hash}`
    )
  ].join("\n");
  downloadFile(`central-ledger-${Date.now()}.csv`, csv, "text/csv");
  toast("Central verified ledger CSV exported.", "success");
});

// Policy & Health wiring
elements.savePolicyBtn.addEventListener("click", () => {
  const maxRupees = appConfig ? appConfig.offlineTxnLimitPaise / 100 : 500;
  const requested = Math.max(50, Math.min(maxRupees, Number(elements.policyTxnLimit.value) || maxRupees));
  savePolicy({
    localTxnLimitRupees: requested,
    expiryMinutes: Number(elements.policyExpiryMinutes.value) || 10,
    autoSyncOnReconnect: Boolean(elements.policyAutoSync.checked)
  });
  elements.offlineLimit.textContent = money(getEffectiveTxnLimitPaise());
  toast("Offline risk policy saved.", "success");
});
elements.resetPolicyBtn.addEventListener("click", () => {
  localStorage.removeItem(LOCAL_POLICY_STORAGE);
  renderPolicyAndHealth();
  elements.offlineLimit.textContent = money(getEffectiveTxnLimitPaise());
  toast("Policy restored to defaults.", "info");
});
elements.runHealthCheckBtn.addEventListener("click", () => runHealthCheck(true));

// Modals wiring
elements.closeReceiptBtn.addEventListener("click", () => elements.receiptModal.classList.add("hidden"));
elements.receiptModal.addEventListener("click", (e) => {
  if (e.target === elements.receiptModal) elements.receiptModal.classList.add("hidden");
});
elements.closeQrModalBtn.addEventListener("click", () => elements.qrModal.classList.add("hidden"));
elements.qrModal.addEventListener("click", (e) => {
  if (e.target === elements.qrModal) elements.qrModal.classList.add("hidden");
});

(async () => {
  applyRoleChrome();
  syncNetworkStatusPills();
  const initialTab = window.location.hash.replace("#", "");
  switchTab(initialTab || (isMerchantMode() ? "merchant" : "overview"), false);

  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("/sw.js").catch(() => {});
  }

  if (!isMerchantMode()) {
    try {
      deviceKeyPair = await loadDeviceKeyPair();
    } catch (err) {
      console.error("Ed25519 key setup failed — this browser may not support Web Crypto Ed25519.", err);
      toast(
        "This browser doesn't support the crypto needed for offline signing. Try a recent Chrome/Edge/Firefox/Safari.",
        "error"
      );
    }
  } else {
    keyCustodyLabel = "Merchant Device (No Private Key)";
  }

  await refresh().catch((error) => {
    toast("Loaded offline shell — connect once to cache certificates.", "info");
    renderAllViews();
  });
  runHealthCheck(false).catch(() => {});
})();
