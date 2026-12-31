// Pure Web Crypto API module for independent local Tracker authentication and AES-256-GCM encryption.
// Never uses localStorage, never talks to any backend, and never stores plaintext passwords or keys.

export const CRYPTO_VERSION = 1;
export const KDF_ALGORITHM = "PBKDF2-SHA-256";
export const ENCRYPTION_ALGORITHM = "AES-256-GCM";
export const DEFAULT_ITERATIONS = 600_000;
export const MIN_ITERATIONS = 600_000;
export const SALT_BYTES = 32;
export const IV_BYTES = 12;
export const DEK_BYTES = 32;
export const MIN_PASSWORD_LENGTH = 8;
export const MAX_PASSWORD_LENGTH = 256;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function getCrypto() {
  const c = globalThis.crypto;
  if (!c || !c.subtle || !c.getRandomValues) {
    throw new Error("Web Crypto API is unavailable in this browser context.");
  }
  return c;
}

export function isWebCryptoSupported() {
  return Boolean(globalThis.crypto && globalThis.crypto.subtle && globalThis.crypto.getRandomValues);
}

export function randomBytes(length) {
  const buf = new Uint8Array(length);
  getCrypto().getRandomValues(buf);
  return buf;
}

export function bytesToBase64(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const chunkSize = 0x8000;
  let binary = "";
  for (let i = 0; i < arr.length; i += chunkSize) {
    const slice = arr.subarray(i, i + chunkSize);
    binary += String.fromCharCode.apply(null, slice);
  }
  return btoa(binary);
}

export function base64ToBytes(b64) {
  if (typeof b64 !== "string" || !b64) {
    throw new Error("Invalid base64 input.");
  }
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function constantTimeEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) return false;
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export function validatePassword(password) {
  if (typeof password !== "string" || password.length === 0) {
    return { ok: false, message: "Enter a password." };
  }
  if (password.length < MIN_PASSWORD_LENGTH) {
    return {
      ok: false,
      message: `Password must be at least ${MIN_PASSWORD_LENGTH} characters long.`,
    };
  }
  if (password.length > MAX_PASSWORD_LENGTH) {
    return {
      ok: false,
      message: `Password must be at most ${MAX_PASSWORD_LENGTH} characters long.`,
    };
  }
  return { ok: true, message: "" };
}

export function assessPasswordStrength(password) {
  const value = typeof password === "string" ? password : "";
  if (!value) return { score: 0, label: "" };
  let score = 0;
  if (value.length >= MIN_PASSWORD_LENGTH) score += 1;
  if (value.length >= 12) score += 1;
  const classes =
    (/[a-z]/.test(value) ? 1 : 0) +
    (/[A-Z]/.test(value) ? 1 : 0) +
    (/\d/.test(value) ? 1 : 0) +
    (/[^a-zA-Z0-9]/.test(value) ? 1 : 0);
  if (classes >= 2) score += 1;
  if (classes >= 3 || value.length >= 16) score += 1;
  score = Math.min(4, Math.max(1, value.length < MIN_PASSWORD_LENGTH ? 1 : score));
  const labels = ["", "Too short", "Fair", "Good", "Strong"];
  if (value.length < MIN_PASSWORD_LENGTH) return { score: 1, label: "Too short" };
  return { score, label: labels[score] };
}

/**
 * Derive 512 bits from the user password using PBKDF2-SHA-256:
 * - First 256 bits -> verification hash (stored as password_hash; never used for encryption)
 * - Next 256 bits  -> AES-256-GCM key-encryption key (KEK; non-extractable, held only in memory)
 */
export async function deriveKeyMaterial(password, saltBytes, iterations = DEFAULT_ITERATIONS) {
  const c = getCrypto();
  if (typeof password !== "string" || !password.length) {
    throw new Error("Password is required for key derivation.");
  }
  if (!(saltBytes instanceof Uint8Array) || saltBytes.length < 16) {
    throw new Error("A valid cryptographic salt is required.");
  }
  const safeIterations = Math.max(MIN_ITERATIONS, Math.floor(Number(iterations) || DEFAULT_ITERATIONS));

  const pwBytes = encoder.encode(password);
  let baseKey;
  let bits;
  try {
    baseKey = await c.subtle.importKey("raw", pwBytes, "PBKDF2", false, ["deriveBits"]);
    bits = await c.subtle.deriveBits(
      {
        name: "PBKDF2",
        hash: "SHA-256",
        salt: saltBytes,
        iterations: safeIterations,
      },
      baseKey,
      512
    );
  } finally {
    pwBytes.fill(0);
  }

  const full = new Uint8Array(bits);
  const verifier = full.slice(0, 32);
  const kekRaw = full.slice(32, 64);

  let kekKey;
  try {
    kekKey = await c.subtle.importKey(
      "raw",
      kekRaw,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  } finally {
    kekRaw.fill(0);
    full.fill(0);
  }

  return {
    verificationHashBytes: verifier,
    verificationHashB64: bytesToBase64(verifier),
    kekKey,
    iterations: safeIterations,
  };
}

export async function generateRawDek() {
  return randomBytes(DEK_BYTES);
}

export async function importDek(rawBytes) {
  const c = getCrypto();
  if (!(rawBytes instanceof Uint8Array) || rawBytes.length !== DEK_BYTES) {
    throw new Error("Invalid data encryption key length.");
  }
  return c.subtle.importKey(
    "raw",
    rawBytes,
    { name: "AES-GCM", length: 256 },
    false, // non-extractable once imported into runtime memory
    ["encrypt", "decrypt"]
  );
}

export async function wrapDek(rawDekBytes, kekKey, recordId) {
  const c = getCrypto();
  const iv = randomBytes(IV_BYTES);
  const aad = encoder.encode(`tracker-dek:v${CRYPTO_VERSION}:${recordId}`);
  const ciphertext = await c.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
    kekKey,
    rawDekBytes
  );
  return {
    wrapped_dek: bytesToBase64(new Uint8Array(ciphertext)),
    dek_iv: bytesToBase64(iv),
  };
}

export async function unwrapDek(wrappedDekB64, dekIvB64, kekKey, recordId) {
  const c = getCrypto();
  const wrapped = base64ToBytes(wrappedDekB64);
  const iv = base64ToBytes(dekIvB64);
  const aad = encoder.encode(`tracker-dek:v${CRYPTO_VERSION}:${recordId}`);
  const rawBuf = await c.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
    kekKey,
    wrapped
  );
  const rawBytes = new Uint8Array(rawBuf);
  try {
    return await importDek(rawBytes);
  } finally {
    rawBytes.fill(0);
  }
}

export async function createCredentialEnvelope(password, recordId = "tracker-primary") {
  const saltBytes = randomBytes(SALT_BYTES);
  const now = new Date().toISOString();
  const { verificationHashB64, kekKey, iterations } = await deriveKeyMaterial(
    password,
    saltBytes,
    DEFAULT_ITERATIONS
  );

  const rawDek = await generateRawDek();
  let dekKey;
  let wrapped;
  try {
    wrapped = await wrapDek(rawDek, kekKey, recordId);
    dekKey = await importDek(rawDek);
  } finally {
    rawDek.fill(0);
  }

  const record = {
    id: recordId,
    app_name: "tracker",
    salt: bytesToBase64(saltBytes),
    password_hash: verificationHashB64,
    wrapped_dek: wrapped.wrapped_dek,
    dek_iv: wrapped.dek_iv,
    algorithm: KDF_ALGORITHM,
    encryption_algorithm: ENCRYPTION_ALGORITHM,
    iterations,
    version: CRYPTO_VERSION,
    created_at: now,
    updated_at: now,
  };

  return { record, dekKey };
}

export async function verifyAndUnwrapCredential(password, record) {
  if (
    !record ||
    record.app_name !== "tracker" ||
    typeof record.salt !== "string" ||
    typeof record.password_hash !== "string" ||
    typeof record.wrapped_dek !== "string" ||
    typeof record.dek_iv !== "string"
  ) {
    return { ok: false, error: "INVALID_CREDENTIAL_RECORD" };
  }

  const saltBytes = base64ToBytes(record.salt);
  const expectedHash = base64ToBytes(record.password_hash);
  const iterations = Math.max(MIN_ITERATIONS, Number(record.iterations) || DEFAULT_ITERATIONS);

  const derived = await deriveKeyMaterial(password, saltBytes, iterations);
  const match = constantTimeEqual(derived.verificationHashBytes, expectedHash);
  derived.verificationHashBytes.fill(0);

  if (!match) {
    return { ok: false, error: "INCORRECT_PASSWORD" };
  }

  try {
    const dekKey = await unwrapDek(record.wrapped_dek, record.dek_iv, derived.kekKey, record.id);
    return { ok: true, dekKey };
  } catch {
    return { ok: false, error: "DEK_UNWRAP_FAILED" };
  }
}

export async function encryptJsonPayload(payload, dekKey, recordKey) {
  const c = getCrypto();
  const iv = randomBytes(IV_BYTES);
  const aad = encoder.encode(`tracker-data:v${CRYPTO_VERSION}:${recordKey}`);
  const plaintext = encoder.encode(JSON.stringify(payload));
  let ciphertext;
  try {
    ciphertext = await c.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
      dekKey,
      plaintext
    );
  } finally {
    plaintext.fill(0);
  }

  return {
    key: recordKey,
    app_name: "tracker",
    encrypted: true,
    algorithm: ENCRYPTION_ALGORITHM,
    version: CRYPTO_VERSION,
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
    updated_at: new Date().toISOString(),
  };
}

export async function decryptJsonPayload(envelope, dekKey, recordKey) {
  const c = getCrypto();
  if (!envelope || !envelope.encrypted || !envelope.iv || !envelope.ciphertext) {
    throw new Error("Invalid encrypted record envelope.");
  }
  const iv = base64ToBytes(envelope.iv);
  const ciphertext = base64ToBytes(envelope.ciphertext);
  const aad = encoder.encode(`tracker-data:v${CRYPTO_VERSION}:${recordKey}`);
  const plainBuf = await c.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
    dekKey,
    ciphertext
  );
  const plainBytes = new Uint8Array(plainBuf);
  try {
    return JSON.parse(decoder.decode(plainBytes));
  } finally {
    plainBytes.fill(0);
  }
}
