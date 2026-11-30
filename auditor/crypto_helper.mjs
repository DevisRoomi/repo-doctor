/**
 * Zero-dependency AES-256-GCM + PBKDF2-SHA256 helper using built-in node:crypto.
 * Produces payload 100% compatible with browser Web Crypto API (window.crypto.subtle).
 *
 * Usage (reads JSON from stdin, writes JSON to stdout):
 *   node crypto_helper.mjs encrypt   -> stdin: { "password": "...", "plaintext": "..." }
 *   node crypto_helper.mjs decrypt   -> stdin: { "password": "...", "envelope": { ... } }
 */
import crypto from "node:crypto";

const ITERATIONS = 200000;
const KEY_LEN = 32; // 256-bit

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

function encryptText(plaintext, password) {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = crypto.pbkdf2Sync(password, salt, ITERATIONS, KEY_LEN, "sha256");
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const authTag = cipher.getAuthTag(); // 16 bytes
  // Web Crypto API expects ciphertext + authTag concatenated
  const combined = Buffer.concat([encrypted, authTag]);

  return {
    alg: "AES-256-GCM",
    kdf: "PBKDF2-SHA256",
    iterations: ITERATIONS,
    salt: salt.toString("base64"),
    iv: iv.toString("base64"),
    data: combined.toString("base64"),
  };
}

function decryptEnvelope(envelope, password) {
  const salt = Buffer.from(envelope.salt, "base64");
  const iv = Buffer.from(envelope.iv, "base64");
  const combined = Buffer.from(envelope.data, "base64");
  const iterations = Number(envelope.iterations || ITERATIONS);

  if (combined.length < 16) {
    throw new Error("Invalid ciphertext payload");
  }
  const ciphertext = combined.subarray(0, combined.length - 16);
  const authTag = combined.subarray(combined.length - 16);

  const key = crypto.pbkdf2Sync(password, salt, iterations, KEY_LEN, "sha256");
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(authTag);
  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return decrypted.toString("utf8");
}

const mode = process.argv[2];
try {
  const raw = await readStdin();
  const input = JSON.parse(raw);

  if (mode === "encrypt") {
    const envelope = encryptText(String(input.plaintext ?? ""), String(input.password ?? ""));
    process.stdout.write(JSON.stringify(envelope));
  } else if (mode === "decrypt") {
    const plaintext = decryptEnvelope(input.envelope, String(input.password ?? ""));
    process.stdout.write(JSON.stringify({ plaintext }));
  } else {
    throw new Error(`Unknown mode: ${mode}`);
  }
} catch (err) {
  process.stderr.write(String(err?.message || err));
  process.exit(1);
}
