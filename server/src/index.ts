
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import cors from "cors";
import express from "express";
import { z } from "zod";
import { canonicalJson } from "./canonical.js";
import { config, hasGeminiKey, hasRazorpayKeys } from "./config.js";
import { db, getAuthorityKeys, nowIso } from "./db.js";
import {
  decodePacket,
  encodePacket,
  OfflinePacket,
  OfflinePayload,
  packetChainHash,
  sha256Hex,
  signCertificate,
  signCompactCertificate,
  signPayload,
  verifyPacket
} from "./cryptoEngine.js";
import { analyzeRisk } from "./risk.js";
import { createRazorpayOrder, verifyRazorpayPaymentSignature } from "./razorpay.js";

const app = express();

app.use(cors({ origin: config.clientOrigin, credentials: true }));
app.use(express.json({ limit: "1mb" }));

const rupeesToPaise = (value: number) => Math.round(value * 100);
const paiseToRupees = (value: number) => value / 100;

const getWallet = () =>
  db.prepare("SELECT * FROM wallets WHERE user_id = ?").get("USER1") as {
    user_id: string;
    display_name: string;
    balance_paise: number;
    reserved_paise: number;
    public_key_pem: string;
    private_key_pem: string;
    key_id: string;
    last_synced_seq: number;
    last_synced_hash: string;
    updated_at: string;
  };

const issueDeviceCertificate = (wallet: ReturnType<typeof getWallet>) => {
  const issuedAt = new Date();
  const expiresAt = new Date(issuedAt.getTime() + 24 * 60 * 60 * 1000);
  return signCertificate(
    {
      type: "OPG_DEVICE_CERT",
      version: 1,
      userId: wallet.user_id,
      keyId: wallet.key_id,
      publicKeyPem: wallet.public_key_pem,
      maxTxnPaise: config.offlineTxnLimitPaise,
      walletCapPaise: config.offlineWalletCapPaise,
      lastSyncedSeq: wallet.last_synced_seq ?? 0,
      lastSyncedHash: wallet.last_synced_hash ?? "GENESIS",
      issuedAt: issuedAt.toISOString(),
      expiresAt: expiresAt.toISOString()
    },
    getAuthorityKeys().privateKeyPem
  );
};

const issueCompactCert = (wallet: ReturnType<typeof getWallet>) => {
  const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
  return signCompactCertificate(
    wallet.user_id,
    wallet.key_id,
    wallet.public_key_pem,
    config.offlineTxnLimitPaise,
    expiresAt,
    getAuthorityKeys().privateKeyPem
  );
};

const getPublicKeyForUser = (userId: string, keyId?: string) => {
  if (keyId) {
    const devRow = db
      .prepare("SELECT public_key_pem FROM device_keys WHERE user_id = ? AND key_id = ?")
      .get(userId, keyId) as { public_key_pem: string } | undefined;
    if (devRow?.public_key_pem) return devRow.public_key_pem;
  }
  const row = db.prepare("SELECT public_key_pem FROM wallets WHERE user_id = ?").get(userId) as
    | { public_key_pem: string }
    | undefined;
  return row?.public_key_pem;
};

const logAuditEvent = (
  eventType: string,
  actor: string,
  summary: string,
  details?: Record<string, unknown>
) => {
  db.prepare(
    "INSERT INTO audit_events (event_type, actor, summary, details_json, created_at) VALUES (?, ?, ?, ?, ?)"
  ).run(eventType, actor, summary, details ? JSON.stringify(details) : null, nowIso());
};

const MERCHANTS = [
  { id: "MCH1", name: "Campus Canteen", category: "Food & Beverage", location: "Block A" },
  { id: "MCH2", name: "Metro Kiosk", category: "Transit & Tickets", location: "Gate 2" },
  { id: "MCH3", name: "Patel Kirana Store", category: "Daily Essentials", location: "Market Rd" }
];

const asyncHandler =
  (handler: express.RequestHandler): express.RequestHandler =>
  (req, res, next) =>
    Promise.resolve(handler(req, res, next)).catch(next);

app.get("/api/health", (_req, res) => {
  res.json({
    ok: true,
    service: "OfflinePay Guard",
    time: nowIso(),
    integrations: {
      razorpay: hasRazorpayKeys ? "configured" : "demo-mode",
      gemini: hasGeminiKey ? "configured" : "heuristic-fallback"
    }
  });
});

app.get("/api/config", (_req, res) => {
  res.json({
    razorpayKeyId: hasRazorpayKeys ? config.razorpayKeyId : "",
    hasRazorpayKeys,
    hasGeminiKey,
    offlineTxnLimitPaise: config.offlineTxnLimitPaise,
    offlineWalletCapPaise: config.offlineWalletCapPaise,
    allowSimulatedPreload: config.allowSimulatedPreload
  });
});

app.get("/api/state", (_req, res) => {
  const wallet = getWallet();
  const customerLedger = db
    .prepare("SELECT * FROM customer_ledger ORDER BY id DESC LIMIT 20")
    .all();
  const merchantTransactions = db
    .prepare("SELECT * FROM merchant_transactions ORDER BY created_at DESC LIMIT 40")
    .all();
  const centralTransactions = db
    .prepare("SELECT * FROM central_transactions ORDER BY verified_at DESC LIMIT 40")
    .all();
  const riskReports = db.prepare("SELECT * FROM risk_reports ORDER BY id DESC LIMIT 10").all();
  const preloads = db.prepare("SELECT * FROM preloads ORDER BY created_at DESC LIMIT 10").all();
  const auditEvents = db.prepare("SELECT * FROM audit_events ORDER BY id DESC LIMIT 30").all();

  res.json({
    wallet: {
      userId: wallet.user_id,
      displayName: wallet.display_name,
      balancePaise: wallet.balance_paise,
      reservedPaise: wallet.reserved_paise,
      keyId: wallet.key_id,
      publicKeyPem: wallet.public_key_pem,
      lastSyncedSeq: wallet.last_synced_seq ?? 0,
      lastSyncedHash: wallet.last_synced_hash ?? "GENESIS",
      updatedAt: wallet.updated_at
    },
    authorityPublicKeyPem: getAuthorityKeys().publicKeyPem,
    deviceCertificate: issueDeviceCertificate(wallet),
    compactCert: issueCompactCert(wallet),
    merchants: MERCHANTS,
    customerLedger,
    merchantTransactions,
    centralTransactions,
    riskReports,
    preloads,
    auditEvents
  });
});

app.post(
  "/api/demo/reset",
  asyncHandler(async (_req, res) => {
    db.exec(`
      DELETE FROM preloads;
      DELETE FROM customer_ledger;
      DELETE FROM merchant_transactions;
      DELETE FROM central_transactions;
      DELETE FROM risk_reports;
      DELETE FROM audit_events;
      DELETE FROM spent_sequences;
      UPDATE wallets SET balance_paise = 0, reserved_paise = 0, last_synced_seq = 0, last_synced_hash = 'GENESIS', updated_at = '${nowIso()}' WHERE user_id = 'USER1';
    `);
    logAuditEvent("DEMO_RESET", "OPERATOR", "Demo state and ledgers reset to zero.");
    res.json({ ok: true });
  })
);

/* ----------------------------------------------------------------
   NEW: device public-key registration.
   The browser generates its own Ed25519 keypair (Web Crypto API),
   keeps the private key local, and calls this once to tell the
   server which public key to verify future packets against.
   This intentionally overwrites public_key_pem only — it never
   touches private_key_pem, so the old server-side signing routes
   below still work if you ever want them for a fallback demo.
   ---------------------------------------------------------------- */
app.post(
  "/api/wallet/register-key",
  asyncHandler(async (req, res) => {
    const parsed = z
      .object({
        publicKeyPem: z.string().min(20).max(2000),
        keyId: z.string().min(4).max(64).optional(),
        rotated: z.boolean().optional()
      })
      .parse(req.body);

    // Sanity-check it's actually a usable Ed25519 public key before storing it.
    let fingerprint = "";
    try {
      const keyObj = crypto.createPublicKey(parsed.publicKeyPem);
      const der = keyObj.export({ type: "spki", format: "der" });
      fingerprint = sha256Hex(der.toString("base64")).slice(0, 16);
    } catch {
      res.status(400).json({ error: "Invalid public key format." });
      return;
    }

    const nextKeyId = parsed.keyId ?? `USER1-DEV-${fingerprint.slice(0, 6).toUpperCase()}`;
    const now = nowIso();
    db.prepare("UPDATE wallets SET public_key_pem = ?, key_id = ?, updated_at = ? WHERE user_id = ?").run(
      parsed.publicKeyPem,
      nextKeyId,
      now,
      "USER1"
    );
    db.prepare(
      "INSERT OR REPLACE INTO device_keys (key_id, user_id, public_key_pem, created_at) VALUES (?, ?, ?, ?)"
    ).run(nextKeyId, "USER1", parsed.publicKeyPem, now);
    logAuditEvent(
      parsed.rotated ? "KEY_ROTATED" : "KEY_REGISTERED",
      "USER1",
      parsed.rotated
        ? `Device Ed25519 public key rotated (${nextKeyId}).`
        : `Device Ed25519 public key registered (${nextKeyId}).`,
      { keyId: nextKeyId, fingerprint }
    );
    const updatedWallet = getWallet();
    res.json({
      ok: true,
      keyId: nextKeyId,
      fingerprint,
      authorityPublicKeyPem: getAuthorityKeys().publicKeyPem,
      deviceCertificate: issueDeviceCertificate(updatedWallet),
      compactCert: issueCompactCert(updatedWallet)
    });
  })
);

app.post(
  "/api/preload/create",
  asyncHandler(async (req, res) => {
    const parsed = z.object({ amountRupees: z.number().positive().max(2000) }).parse(req.body);
    const amountPaise = rupeesToPaise(parsed.amountRupees);
    const wallet = getWallet();
    if (wallet.balance_paise + amountPaise > config.offlineWalletCapPaise) {
      const remaining = Math.max(0, config.offlineWalletCapPaise - wallet.balance_paise);
      res.status(400).json({
        error: `Preload exceeds the ₹${paiseToRupees(config.offlineWalletCapPaise)} offline wallet cap (₹${paiseToRupees(remaining)} remaining).`
      });
      return;
    }

    if (!hasRazorpayKeys) {
      if (!config.allowSimulatedPreload) {
        res.status(400).json({ error: "Razorpay keys are required and simulated preload is disabled." });
        return;
      }
      const orderId = `order_demo_${crypto.randomUUID().slice(0, 8)}`;
      db.prepare(
        "INSERT INTO preloads (order_id, amount_paise, source, status, raw_json, created_at) VALUES (?, ?, ?, ?, ?, ?)"
      ).run(orderId, amountPaise, "SIMULATED", "CREATED", JSON.stringify({ id: orderId }), nowIso());
      res.json({
        order: { id: orderId, amount: amountPaise, currency: "INR", status: "created" },
        mode: "simulated"
      });
      return;
    }

    const order = await createRazorpayOrder(amountPaise);
    db.prepare(
      "INSERT INTO preloads (order_id, amount_paise, source, status, raw_json, created_at) VALUES (?, ?, ?, ?, ?, ?)"
    ).run(order.id, amountPaise, "RAZORPAY_TEST", "CREATED", JSON.stringify(order), nowIso());
    res.json({ order, mode: "razorpay" });
  })
);

app.post(
  "/api/preload/confirm",
  asyncHandler(async (req, res) => {
    const parsed = z
      .object({
        orderId: z.string(),
        paymentId: z.string().optional(),
        signature: z.string().optional(),
        simulated: z.boolean().optional()
      })
      .parse(req.body);

    const preload = db.prepare("SELECT * FROM preloads WHERE order_id = ?").get(parsed.orderId) as
      | { order_id: string; amount_paise: number; source: string; status: string }
      | undefined;

    if (!preload) {
      res.status(404).json({ error: "Preload order not found." });
      return;
    }
    if (preload.status === "PAID") {
      res.json({ ok: true, alreadyPaid: true });
      return;
    }

    const isSimulated = parsed.simulated && preload.source === "SIMULATED" && config.allowSimulatedPreload;
    const isVerified =
      parsed.paymentId &&
      parsed.signature &&
      verifyRazorpayPaymentSignature({
        orderId: parsed.orderId,
        paymentId: parsed.paymentId,
        signature: parsed.signature
      });

    if (!isSimulated && !isVerified) {
      res.status(400).json({ error: "Razorpay payment signature verification failed." });
      return;
    }

    const wallet = getWallet();
    if (wallet.balance_paise + preload.amount_paise > config.offlineWalletCapPaise) {
      res.status(400).json({ error: "Wallet balance would exceed the offline wallet cap." });
      return;
    }

    const now = nowIso();
    db.exec("BEGIN");
    try {
      db.prepare("UPDATE preloads SET status = ?, payment_id = ?, paid_at = ? WHERE order_id = ?").run(
        "PAID",
        parsed.paymentId ?? "pay_demo_success",
        now,
        parsed.orderId
      );
      db.prepare("UPDATE wallets SET balance_paise = balance_paise + ?, updated_at = ? WHERE user_id = ?").run(
        preload.amount_paise,
        now,
        "USER1"
      );
      db.prepare(
        "INSERT INTO customer_ledger (txn_id, amount_paise, direction, status, payload, created_at) VALUES (?, ?, ?, ?, ?, ?)"
      ).run(`PRELOAD-${parsed.orderId}`, preload.amount_paise, "CREDIT", "SETTLED", parsed.orderId, now);
      logAuditEvent(
        "PRELOAD_SETTLED",
        "USER1",
        `Preloaded ₹${(preload.amount_paise / 100).toFixed(2)} via ${preload.source}.`,
        { orderId: parsed.orderId, amountPaise: preload.amount_paise, source: preload.source }
      );
      db.exec("COMMIT");
      res.json({ ok: true, addedPaise: preload.amount_paise });
    } catch (error) {
      db.exec("ROLLBACK");
      throw error;
    }
  })
);

/* ----------------------------------------------------------------
   UNCHANGED (kept as a fallback / reference — the new client no
   longer calls this route, since signing now happens in-browser).
   ---------------------------------------------------------------- */
app.post(
  "/api/offline/create-payment",
  asyncHandler(async (req, res) => {
    const parsed = z
      .object({
        amountRupees: z.number().positive(),
        merchantId: z.string().min(2).default("MCH1")
      })
      .parse(req.body);
    const amountPaise = rupeesToPaise(parsed.amountRupees);

    if (amountPaise > config.offlineTxnLimitPaise) {
      res.status(400).json({ error: `Exceeds ₹${paiseToRupees(config.offlineTxnLimitPaise)} offline limit.` });
      return;
    }

    const wallet = getWallet();
    if (wallet.balance_paise < amountPaise) {
      res.status(400).json({ error: "Insufficient offline sub-wallet balance." });
      return;
    }

    const issuedAt = new Date();
    const expiresAt = new Date(issuedAt.getTime() + 10 * 60 * 1000);
    const nonce = crypto.randomUUID();
    const payload: OfflinePayload = {
      type: "OFFLINE_IOU",
      version: 1,
      userId: wallet.user_id,
      merchantId: parsed.merchantId,
      amountPaise,
      currency: "INR",
      nonce,
      issuedAt: issuedAt.toISOString(),
      expiresAt: expiresAt.toISOString(),
      previousBalancePaise: wallet.balance_paise,
      keyId: wallet.key_id
    };
    const packet = signPayload(payload, wallet.private_key_pem);
    const armored = encodePacket(packet);

    const now = nowIso();
    db.exec("BEGIN");
    try {
      db.prepare("UPDATE wallets SET balance_paise = balance_paise - ?, updated_at = ? WHERE user_id = ?").run(
        amountPaise,
        now,
        wallet.user_id
      );
      db.prepare(
        "INSERT INTO customer_ledger (txn_id, amount_paise, direction, status, payload, created_at) VALUES (?, ?, ?, ?, ?, ?)"
      ).run(nonce, amountPaise, "DEBIT", "OFFLINE_ISSUED", armored, now);
      db.exec("COMMIT");
    } catch (error) {
      db.exec("ROLLBACK");
      throw error;
    }

    res.json({
      ok: true,
      packet: armored,
      payload,
      signaturePreview: packet.signature.slice(0, 20),
      packetHash: sha256Hex(armored)
    });
  })
);

/* ----------------------------------------------------------------
   UNCHANGED (kept as a fallback / reference — the new client now
   validates merchant-accept locally instead of calling this route).
   ---------------------------------------------------------------- */
app.post(
  "/api/merchant/accept",
  asyncHandler(async (req, res) => {
    const parsed = z.object({ packet: z.string().min(10), merchantId: z.string().default("MCH1") }).parse(req.body);
    let packet: OfflinePacket;
    try {
      packet = decodePacket(parsed.packet.trim());
    } catch {
      res.status(400).json({ error: "Malformed offline packet." });
      return;
    }

    const payload = packet.payload;
    if (payload.type !== "OFFLINE_IOU" || payload.currency !== "INR") {
      res.status(400).json({ error: "Unsupported payment payload." });
      return;
    }
    if (payload.amountPaise > config.offlineTxnLimitPaise) {
      res.status(400).json({ error: "Exceeds offline transaction limit." });
      return;
    }
    if (payload.merchantId !== parsed.merchantId) {
      res.status(400).json({ error: "Merchant mismatch. Packet is not payable to this merchant." });
      return;
    }
    if (Date.parse(payload.expiresAt) < Date.now()) {
      res.status(400).json({ error: "Expired offline packet." });
      return;
    }

    const publicKey = getPublicKeyForUser(payload.userId);
    if (!publicKey || !verifyPacket(packet, publicKey)) {
      res.status(400).json({ error: "Data tampered. Signature validation failed." });
      return;
    }

    const duplicate = db
      .prepare("SELECT txn_id FROM merchant_transactions WHERE nonce = ? OR txn_id = ?")
      .get(payload.nonce, payload.nonce);
    if (duplicate) {
      res.status(409).json({ error: "Duplicate transaction. Replay attack blocked." });
      return;
    }

    const now = nowIso();
    db.prepare(
      `INSERT INTO merchant_transactions (
        txn_id, user_id, merchant_id, amount_paise, nonce, packet,
        signature_status, status, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      payload.nonce,
      payload.userId,
      payload.merchantId,
      payload.amountPaise,
      payload.nonce,
      parsed.packet.trim(),
      "VALID",
      "PENDING_SYNC",
      now
    );

    res.json({
      ok: true,
      message: "Verified offline payment committed to merchant ledger.",
      transaction: {
        txnId: payload.nonce,
        amountPaise: payload.amountPaise,
        status: "PENDING_SYNC",
        createdAt: now
      }
    });
  })
);

/* ----------------------------------------------------------------
   REWORKED: now receives packets the client generated AND accepted
   fully offline. Every signature is independently re-verified here
   against the public key on file — the server never trusts the
   client's word that a packet is valid. This is also where the
   wallet debit finally happens (since the server had no visibility
   into the transaction until this point).
   ---------------------------------------------------------------- */
app.post(
  "/api/sync/merchant",
  asyncHandler(async (req, res) => {
    const parsed = z
      .object({
        packets: z
          .array(
            z.object({
              txnId: z.string(),
              armored: z.string().min(10)
            })
          )
          .default([])
      })
      .parse(req.body);

    // Also pick up any legacy rows created via the old /api/merchant/accept
    // route, if present, so nothing that used the old path silently vanishes.
    const legacyPending = db
      .prepare("SELECT * FROM merchant_transactions WHERE status = ? ORDER BY created_at ASC")
      .all("PENDING_SYNC") as Array<{
      txn_id: string;
      user_id: string;
      merchant_id: string;
      amount_paise: number;
      packet: string;
      created_at: string;
    }>;

    const batchId = `BATCH-${Date.now()}`;
    const rejectedSignals: string[] = [];
    const rejectedDetails: Array<{ txnId: string; reason: string }> = [];
    let synced = 0;

    const wallet = getWallet();
    let runningBalance = wallet.balance_paise;
    let runningSeq = wallet.last_synced_seq ?? 0;
    let runningHash = wallet.last_synced_hash ?? "GENESIS";

    const riskTransactions: Array<{
      txnId: string;
      userId: string;
      merchantId: string;
      amountPaise: number;
      status: string;
      createdAt: string;
    }> = [];

    db.exec("BEGIN");
    try {
      // Sort packets by sequence number ascending so multi-merchant batches
      // arriving in mixed order still verify their hash chain cleanly.
      const orderedPackets = [...parsed.packets].sort((a, b) => {
        try {
          const seqA = decodePacket(a.armored).payload.seq ?? Number.MAX_SAFE_INTEGER;
          const seqB = decodePacket(b.armored).payload.seq ?? Number.MAX_SAFE_INTEGER;
          return seqA - seqB;
        } catch {
          return 0;
        }
      });

      // 1) New-style: client-signed-and-accepted packets submitted directly.
      for (const item of orderedPackets) {
        let packet: OfflinePacket;
        try {
          packet = decodePacket(item.armored);
        } catch {
          rejectedSignals.push(`rejected:${item.txnId}:malformed`);
          rejectedDetails.push({ txnId: item.txnId, reason: "Malformed packet" });
          continue;
        }
        const payload = packet.payload;

        riskTransactions.push({
          txnId: payload.nonce,
          userId: payload.userId,
          merchantId: payload.merchantId,
          amountPaise: payload.amountPaise,
          status: "PENDING_SYNC",
          createdAt: nowIso()
        });

        const publicKey = getPublicKeyForUser(payload.userId, payload.keyId);
        const alreadyCentral = db
          .prepare("SELECT txn_id FROM central_transactions WHERE txn_id = ?")
          .get(payload.nonce);

        const withinLimit = payload.amountPaise <= config.offlineTxnLimitPaise;
        const notExpired = Date.parse(payload.expiresAt) >= Date.parse(payload.issuedAt);
        const sigValid = Boolean(publicKey) && verifyPacket(packet, publicKey as string);
        const balanceOk = runningBalance - payload.amountPaise >= 0;

        const hasChainMeta = typeof payload.seq === "number" && typeof payload.prevHash === "string";
        let chainOk = true;
        let chainReason = "";
        if (hasChainMeta) {
          const seqNum = payload.seq as number;
          if (seqNum < 1 || !Number.isInteger(seqNum)) {
            chainOk = false;
            chainReason = `Invalid sequence number (${seqNum})`;
          } else {
            const dupSeq = db
              .prepare("SELECT packet_hash FROM spent_sequences WHERE user_id = ? AND seq = ?")
              .get(payload.userId, seqNum) as { packet_hash: string } | undefined;
            if (dupSeq) {
              chainOk = false;
              chainReason = `Chain fork / duplicate sequence #${seqNum} (double-spend attempt)`;
            } else if (seqNum > 1) {
              const prevSeqRow = db
                .prepare("SELECT packet_hash FROM spent_sequences WHERE user_id = ? AND seq = ?")
                .get(payload.userId, seqNum - 1) as { packet_hash: string } | undefined;
              if (prevSeqRow && payload.prevHash !== prevSeqRow.packet_hash) {
                chainOk = false;
                chainReason = `Broken hash chain at sequence #${seqNum}`;
              }
            } else if (seqNum === 1 && payload.prevHash !== "GENESIS") {
              chainOk = false;
              chainReason = "Invalid genesis prevHash for sequence #1";
            }
          }
        }

        if (!sigValid || alreadyCentral || !withinLimit || !notExpired || !balanceOk || !chainOk) {
          const reason = !sigValid
            ? "Invalid Ed25519 signature"
            : alreadyCentral
              ? "Replay detected (already settled)"
              : !chainOk
                ? chainReason
                : !withinLimit
                  ? "Exceeds offline transaction limit"
                  : !notExpired
                    ? "Invalid expiry window"
                    : "Insufficient confirmed wallet balance";
          rejectedSignals.push(`rejected:${payload.nonce}:${reason}`);
          rejectedDetails.push({ txnId: payload.nonce, reason });

          const existingMerchantRow = db
            .prepare("SELECT txn_id FROM merchant_transactions WHERE txn_id = ? OR nonce = ?")
            .get(payload.nonce, payload.nonce);
          if (!existingMerchantRow) {
            db.prepare(
              `INSERT INTO merchant_transactions (
                txn_id, user_id, merchant_id, amount_paise, nonce, packet,
                signature_status, status, risk_score, risk_summary, created_at
              ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
            ).run(
              payload.nonce,
              payload.userId,
              payload.merchantId,
              payload.amountPaise,
              payload.nonce,
              item.armored,
              sigValid ? "VALID" : "INVALID",
              "REJECTED_SYNC",
              95,
              reason,
              nowIso()
            );
          }
          logAuditEvent("SYNC_PACKET_REJECTED", payload.merchantId, `Packet ${payload.nonce.slice(0, 12)} rejected: ${reason}`, {
            txnId: payload.nonce,
            reason
          });
          continue;
        }

        runningBalance -= payload.amountPaise;
        const itemHash = packetChainHash(packet);
        if (hasChainMeta) {
          const seqNum = payload.seq as number;
          db.prepare(
            "INSERT INTO spent_sequences (user_id, seq, packet_hash, created_at) VALUES (?, ?, ?, ?)"
          ).run(payload.userId, seqNum, itemHash, nowIso());
          if (seqNum >= runningSeq) {
            runningSeq = seqNum;
            runningHash = itemHash;
          }
        }

        db.prepare(
          "INSERT INTO central_transactions (txn_id, user_id, merchant_id, amount_paise, status, verified_at, packet_hash) VALUES (?, ?, ?, ?, ?, ?, ?)"
        ).run(
          payload.nonce,
          payload.userId,
          payload.merchantId,
          payload.amountPaise,
          "VERIFIED",
          nowIso(),
          sha256Hex(canonicalJson(packet))
        );

        db.prepare(
          `INSERT INTO customer_ledger (txn_id, amount_paise, direction, status, payload, created_at)
           VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT(txn_id) DO UPDATE SET status = 'SYNCED'`
        ).run(payload.nonce, payload.amountPaise, "DEBIT", "SYNCED", item.armored, nowIso());

        const alreadyInMerchantLedger = db
          .prepare("SELECT txn_id FROM merchant_transactions WHERE txn_id = ?")
          .get(payload.nonce);

        if (!alreadyInMerchantLedger) {
          db.prepare(
            `INSERT INTO merchant_transactions (
              txn_id, user_id, merchant_id, amount_paise, nonce, packet,
              signature_status, status, created_at, synced_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          ).run(
            payload.nonce,
            payload.userId,
            payload.merchantId,
            payload.amountPaise,
            payload.nonce,
            item.armored,
            "VALID",
            "SYNCED",
            nowIso(),
            nowIso()
          );
        } else {
          db.prepare("UPDATE merchant_transactions SET status = ?, synced_at = ? WHERE txn_id = ?").run(
            "SYNCED",
            nowIso(),
            payload.nonce
          );
        }

        synced += 1;
      }

      // 2) Legacy-style: rows already sitting in merchant_transactions from
      //    the old /api/merchant/accept route (harmless to keep supporting).
      for (const txn of legacyPending) {
        const packet = decodePacket(txn.packet);
        const publicKey = getPublicKeyForUser(packet.payload.userId);
        const alreadyCentral = db
          .prepare("SELECT txn_id FROM central_transactions WHERE txn_id = ?")
          .get(txn.txn_id);

        riskTransactions.push({
          txnId: txn.txn_id,
          userId: txn.user_id,
          merchantId: txn.merchant_id,
          amountPaise: txn.amount_paise,
          status: "PENDING_SYNC",
          createdAt: txn.created_at
        });

        const balanceOk = runningBalance - txn.amount_paise >= 0;

        if (!publicKey || !verifyPacket(packet, publicKey) || alreadyCentral || !balanceOk) {
          rejectedSignals.push(`rejected:${txn.txn_id}`);
          db.prepare("UPDATE merchant_transactions SET status = ?, risk_score = ? WHERE txn_id = ?").run(
            "REJECTED_SYNC",
            95,
            txn.txn_id
          );
          continue;
        }

        runningBalance -= txn.amount_paise;

        db.prepare(
          "INSERT INTO central_transactions (txn_id, user_id, merchant_id, amount_paise, status, verified_at, packet_hash) VALUES (?, ?, ?, ?, ?, ?, ?)"
        ).run(
          txn.txn_id,
          txn.user_id,
          txn.merchant_id,
          txn.amount_paise,
          "VERIFIED",
          nowIso(),
          sha256Hex(canonicalJson(packet))
        );
        db.prepare("UPDATE merchant_transactions SET status = ?, synced_at = ? WHERE txn_id = ?").run(
          "SYNCED",
          nowIso(),
          txn.txn_id
        );
        synced += 1;
      }

      db.prepare(
        "UPDATE wallets SET balance_paise = ?, last_synced_seq = ?, last_synced_hash = ?, updated_at = ? WHERE user_id = ?"
      ).run(runningBalance, runningSeq, runningHash, nowIso(), "USER1");

      db.exec("COMMIT");
    } catch (error) {
      db.exec("ROLLBACK");
      throw error;
    }

    const riskReport = await analyzeRisk({
      batchId,
      rejectedSignals,
      transactions: riskTransactions
    });

    db.prepare(
      "INSERT INTO risk_reports (batch_id, score, summary, raw_json, created_at) VALUES (?, ?, ?, ?, ?)"
    ).run(batchId, riskReport.score, riskReport.summary, JSON.stringify(riskReport), nowIso());

    logAuditEvent(
      "SYNC_BATCH",
      "MERCHANT_SYNC",
      `Batch ${batchId}: ${synced} synced, ${rejectedSignals.length} rejected (risk ${riskReport.score}/100).`,
      { batchId, synced, rejected: rejectedSignals.length, riskScore: riskReport.score, rejectedDetails }
    );

    res.json({
      ok: true,
      batchId,
      pending: parsed.packets.length + legacyPending.length,
      synced,
      rejected: rejectedSignals.length,
      rejectedDetails,
      riskReport
    });
  })
);

app.use((err: unknown, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
  if (err instanceof z.ZodError) {
    res.status(400).json({ error: err.errors.map((item) => item.message).join(", ") });
    return;
  }
  const message = err instanceof Error ? err.message : "Unexpected server error";
  res.status(500).json({ error: message });
});

const serverRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const projectRoot = path.resolve(serverRoot, "..");
const builtClient = path.join(projectRoot, "client", "dist");
const staticClient = path.join(projectRoot, "client", "static");
const staticDir = fs.existsSync(path.join(builtClient, "index.html")) ? builtClient : staticClient;
app.use(express.static(staticDir));
app.get("*", (_req, res) => {
  res.sendFile(path.join(staticDir, "index.html"));
});

app.listen(config.port, () => {
  console.log(`OfflinePay Guard API running on http://localhost:${config.port}`);
});
