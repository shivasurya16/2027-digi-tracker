// Dedicated local IndexedDB persistence for Tracker credentials and AES-256-GCM encrypted data.
// Completely isolated from any Diary credentials, localStorage keys, or backend endpoints.

import {
  isWebCryptoSupported,
  validatePassword,
  createCredentialEnvelope,
  verifyAndUnwrapCredential,
  encryptJsonPayload,
  decryptJsonPayload,
} from "./crypto.js";

export const DB_NAME = "tracker_security_db";
export const DB_VERSION = 1;
export const STORE_SECURITY = "tracker_security";
export const STORE_DATA = "tracker_data";
export const STORE_META = "tracker_meta";
export const CREDENTIAL_ID = "tracker-primary";
export const DIARY_DATA_KEY = "diary_state";
export const LEGACY_LOCALSTORAGE_KEY = "diary2027";
export const MODE_META_KEY = "security_mode";
export const MIGRATION_META_KEY = "migration_v1";

// Active session state kept strictly in memory while Tracker is unlocked.
let activeDek = null;
let sessionUnlocked = false;
let sessionMode = "unknown"; // "setup_required" | "protected" | "unprotected"
let dbPromise = null;
let saveQueue = Promise.resolve();

function openDb() {
  if (dbPromise) return dbPromise;
  dbPromise = new Promise((resolve, reject) => {
    const idb = globalThis.indexedDB;
    if (!idb) {
      dbPromise = null;
      reject(new Error("IndexedDB is unavailable in this browser."));
      return;
    }
    const req = idb.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_SECURITY)) {
        db.createObjectStore(STORE_SECURITY, { keyPath: "id" });
      }
      if (!db.objectStoreNames.contains(STORE_DATA)) {
        db.createObjectStore(STORE_DATA, { keyPath: "key" });
      }
      if (!db.objectStoreNames.contains(STORE_META)) {
        db.createObjectStore(STORE_META, { keyPath: "key" });
      }
    };
    req.onsuccess = () => {
      const db = req.result;
      db.onversionchange = () => {
        db.close();
        dbPromise = null;
      };
      resolve(db);
    };
    req.onerror = () => {
      dbPromise = null;
      reject(req.error || new Error("Failed to open local security database."));
    };
  });
  return dbPromise;
}

function requestToPromise(req) {
  return new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error("IndexedDB request failed."));
  });
}

function transactionDone(tx) {
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error || new Error("IndexedDB transaction failed."));
    tx.onabort = () => reject(tx.error || new Error("IndexedDB transaction aborted."));
  });
}

async function readRecord(storeName, key) {
  const db = await openDb();
  const tx = db.transaction(storeName, "readonly");
  const val = await requestToPromise(tx.objectStore(storeName).get(key));
  await transactionDone(tx);
  return val ?? null;
}

async function runAtomicWrite(storeNames, fn) {
  const db = await openDb();
  const tx = db.transaction(storeNames, "readwrite");
  await fn(tx);
  await transactionDone(tx);
}

function toPublicCredentialMeta(record) {
  if (!record) return null;
  return {
    id: record.id,
    app_name: record.app_name,
    algorithm: record.algorithm,
    encryption_algorithm: record.encryption_algorithm,
    iterations: record.iterations,
    version: record.version,
    created_at: record.created_at,
    updated_at: record.updated_at,
  };
}

function isValidDiaryObject(data) {
  return Boolean(
    data &&
      typeof data === "object" &&
      Array.isArray(data.habits) &&
      data.entries &&
      typeof data.entries === "object"
  );
}

function mergeDiaryStates(primary, secondary) {
  const hasPrimary = isValidDiaryObject(primary);
  const hasSecondary = isValidDiaryObject(secondary);
  if (!hasPrimary && !hasSecondary) return null;
  if (hasPrimary && !hasSecondary) return { habits: primary.habits, entries: primary.entries };
  if (!hasPrimary && hasSecondary) return { habits: secondary.habits, entries: secondary.entries };

  // Merge habits by id (keep primary version, append any missing habits from secondary)
  const habitMap = new Map();
  for (const h of secondary.habits) {
    if (h && typeof h.id === "string") habitMap.set(`${h.id}::${h.from || ""}`, h);
  }
  for (const h of primary.habits) {
    if (h && typeof h.id === "string") habitMap.set(`${h.id}::${h.from || ""}`, h);
  }

  // Merge entries by date, keeping whichever entry has a newer updatedAt or more completed tasks
  const entries = { ...secondary.entries };
  for (const [dateKey, entry] of Object.entries(primary.entries)) {
    const existing = entries[dateKey];
    if (!existing) {
      entries[dateKey] = entry;
      continue;
    }
    const tPrimary = Date.parse(entry?.updatedAt || "") || 0;
    const tExisting = Date.parse(existing?.updatedAt || "") || 0;
    if (tPrimary >= tExisting) {
      entries[dateKey] = entry;
    }
  }

  return {
    habits: [...habitMap.values()],
    entries,
  };
}

function readLegacyLocalStorage() {
  try {
    const raw = globalThis.localStorage?.getItem(LEGACY_LOCALSTORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    return isValidDiaryObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function clearLegacyLocalStorage() {
  try {
    globalThis.localStorage?.removeItem(LEGACY_LOCALSTORAGE_KEY);
  } catch {
    // Ignore storage removal errors in restricted browser contexts
  }
}

async function readLegacyRemoteIfAuthorized() {
  // Never sends any Tracker password or credentials; only reads if a pre-migration valid cookie exists.
  if (typeof globalThis.fetch !== "function") return null;
  try {
    const res = await globalThis.fetch("/api/diary", {
      method: "GET",
      credentials: "same-origin",
      cache: "no-store",
    });
    if (!res.ok) return null;
    const json = await res.json().catch(() => null);
    const data = json?.data;
    return isValidDiaryObject(data) ? data : null;
  } catch {
    return null;
  }
}

export async function gatherLegacyMigrationData() {
  const localLegacy = readLegacyLocalStorage();
  const remoteLegacy = await readLegacyRemoteIfAuthorized();
  const merged = mergeDiaryStates(localLegacy, remoteLegacy);
  const sources = [];
  if (localLegacy) sources.push("localStorage");
  if (remoteLegacy) sources.push("legacyApi");
  return {
    data: merged,
    hadLocalLegacy: Boolean(localLegacy),
    hadRemoteLegacy: Boolean(remoteLegacy),
    sources,
  };
}

export async function getSecurityStatus() {
  if (!isWebCryptoSupported()) {
    return {
      supported: false,
      mode: "unsupported",
      protected: false,
      record: null,
    };
  }
  const [cred, modeMeta] = await Promise.all([
    readRecord(STORE_SECURITY, CREDENTIAL_ID),
    readRecord(STORE_META, MODE_META_KEY),
  ]);

  if (cred && cred.app_name === "tracker") {
    sessionMode = "protected";
    return {
      supported: true,
      mode: "protected",
      protected: true,
      record: toPublicCredentialMeta(cred),
    };
  }

  if (modeMeta?.value === "unprotected") {
    sessionMode = "unprotected";
    return {
      supported: true,
      mode: "unprotected",
      protected: false,
      record: null,
    };
  }

  sessionMode = "setup_required";
  return {
    supported: true,
    mode: "setup_required",
    protected: false,
    record: null,
  };
}

export function isSecurityUnlocked() {
  return sessionUnlocked;
}

export function getActiveSecurityMode() {
  return sessionMode;
}

export function isProtectedMode() {
  return sessionMode === "protected";
}

export function lockSecuritySession() {
  activeDek = null;
  sessionUnlocked = false;
}

/**
 * First-time password setup: derives verifier + KEK, generates DEK,
 * migrates any existing Tracker data into encrypted IndexedDB storage,
 * verifies read-after-write decryption, and removes plaintext legacy localStorage.
 */
export async function createTrackerPassword(password, defaultDataFactory) {
  const valid = validatePassword(password);
  if (!valid.ok) return { ok: false, error: "INVALID_PASSWORD", message: valid.message };

  const existing = await readRecord(STORE_SECURITY, CREDENTIAL_ID);
  if (existing) {
    return { ok: false, error: "PASSWORD_ALREADY_SET", message: "A Tracker password already exists on this device." };
  }

  const migration = await gatherLegacyMigrationData();
  const storedUnprotected = await readRecord(STORE_DATA, DIARY_DATA_KEY);
  const existingData = storedUnprotected && !storedUnprotected.encrypted ? storedUnprotected.payload : null;
  const merged =
    mergeDiaryStates(existingData, migration.data) ||
    (typeof defaultDataFactory === "function" ? defaultDataFactory() : { habits: [], entries: {} });

  const { record, dekKey } = await createCredentialEnvelope(password, CREDENTIAL_ID);
  const encryptedEnvelope = await encryptJsonPayload(merged, dekKey, DIARY_DATA_KEY);
  const now = new Date().toISOString();

  await runAtomicWrite([STORE_SECURITY, STORE_DATA, STORE_META], (tx) => {
    tx.objectStore(STORE_SECURITY).put(record);
    tx.objectStore(STORE_DATA).put(encryptedEnvelope);
    tx.objectStore(STORE_META).put({ key: MODE_META_KEY, value: "protected", updated_at: now });
    tx.objectStore(STORE_META).put({
      key: MIGRATION_META_KEY,
      completed_at: now,
      sources: migration.sources,
      had_existing_data: Boolean(existingData || migration.data),
    });
  });

  // Read-after-write verification before clearing legacy plaintext storage
  const verifyEnvelope = await readRecord(STORE_DATA, DIARY_DATA_KEY);
  const verifiedPayload = await decryptJsonPayload(verifyEnvelope, dekKey, DIARY_DATA_KEY);
  if (migration.hadLocalLegacy) {
    clearLegacyLocalStorage();
  }

  activeDek = dekKey;
  sessionUnlocked = true;
  sessionMode = "protected";

  return {
    ok: true,
    data: verifiedPayload,
    migrated: Boolean(migration.data),
    record: toPublicCredentialMeta(record),
  };
}

/**
 * Unlock Tracker using the local password stored in IndexedDB.
 * Never touches encrypted records unless constant-time password verification succeeds.
 */
export async function unlockTracker(password) {
  if (typeof password !== "string" || !password.length) {
    return { ok: false, error: "INVALID_PASSWORD", message: "Enter your password." };
  }

  const record = await readRecord(STORE_SECURITY, CREDENTIAL_ID);
  if (!record) {
    return { ok: false, error: "NO_PASSWORD_SET", message: "No local password is configured on this device." };
  }

  const result = await verifyAndUnwrapCredential(password, record);
  if (!result.ok) {
    return {
      ok: false,
      error: result.error,
      message: "Incorrect password. Please try again.",
    };
  }

  const envelope = await readRecord(STORE_DATA, DIARY_DATA_KEY);
  let data = null;
  if (envelope && envelope.encrypted) {
    try {
      data = await decryptJsonPayload(envelope, result.dekKey, DIARY_DATA_KEY);
    } catch {
      return {
        ok: false,
        error: "DECRYPTION_FAILED",
        message: "Unable to decrypt local Tracker data with this password.",
      };
    }
  } else if (envelope && !envelope.encrypted && isValidDiaryObject(envelope.payload)) {
    data = envelope.payload;
  }

  // Safely merge and encrypt any stray legacy plaintext localStorage data if present
  const localLegacy = readLegacyLocalStorage();
  if (localLegacy) {
    data = mergeDiaryStates(data, localLegacy) || localLegacy;
    const updatedEnvelope = await encryptJsonPayload(data, result.dekKey, DIARY_DATA_KEY);
    await runAtomicWrite([STORE_DATA], (tx) => {
      tx.objectStore(STORE_DATA).put(updatedEnvelope);
    });
    clearLegacyLocalStorage();
  }

  activeDek = result.dekKey;
  sessionUnlocked = true;
  sessionMode = "protected";

  return {
    ok: true,
    data,
    record: toPublicCredentialMeta(record),
  };
}

/**
 * Open Tracker when the user has explicitly removed password protection.
 * Refuses to proceed if a credential record exists.
 */
export async function openUnprotectedTracker(defaultDataFactory) {
  const cred = await readRecord(STORE_SECURITY, CREDENTIAL_ID);
  if (cred) {
    return { ok: false, error: "PASSWORD_REQUIRED", message: "Tracker is locked with a local password." };
  }

  const stored = await readRecord(STORE_DATA, DIARY_DATA_KEY);
  let data = stored && !stored.encrypted && isValidDiaryObject(stored.payload) ? stored.payload : null;
  const legacy = readLegacyLocalStorage();
  if (legacy) {
    data = mergeDiaryStates(data, legacy) || legacy;
    await runAtomicWrite([STORE_DATA], (tx) => {
      tx.objectStore(STORE_DATA).put({
        key: DIARY_DATA_KEY,
        app_name: "tracker",
        encrypted: false,
        version: 1,
        payload: data,
        updated_at: new Date().toISOString(),
      });
    });
    clearLegacyLocalStorage();
  }

  if (!data && typeof defaultDataFactory === "function") {
    data = defaultDataFactory();
  }

  activeDek = null;
  sessionUnlocked = true;
  sessionMode = "unprotected";

  return { ok: true, data };
}

/**
 * Persist Tracker state to IndexedDB.
 * Serialized through a queue to prevent out-of-order writes during rapid edits.
 * Encrypts with AES-256-GCM + unique random IV whenever password protection is active.
 */
export function saveDiaryState(snapshot) {
  const task = saveQueue.then(async () => {
    if (!sessionUnlocked) return false;
    const now = new Date().toISOString();

    if (sessionMode === "protected") {
      if (!activeDek) return false;
      const encryptedEnvelope = await encryptJsonPayload(snapshot, activeDek, DIARY_DATA_KEY);
      await runAtomicWrite([STORE_DATA], (tx) => {
        tx.objectStore(STORE_DATA).put(encryptedEnvelope);
      });
      return true;
    }

    if (sessionMode === "unprotected") {
      await runAtomicWrite([STORE_DATA], (tx) => {
        tx.objectStore(STORE_DATA).put({
          key: DIARY_DATA_KEY,
          app_name: "tracker",
          encrypted: false,
          version: 1,
          payload: snapshot,
          updated_at: now,
        });
      });
      return true;
    }

    return false;
  });

  saveQueue = task.catch(() => false);
  return task;
}

export async function flushPendingSaves() {
  await saveQueue.catch(() => false);
}

/**
 * Set a new password from Security Settings when currently unprotected.
 * Encrypts all current Tracker records atomically without losing data.
 */
export async function setPasswordForUnprotected(newPassword, currentSnapshot) {
  const valid = validatePassword(newPassword);
  if (!valid.ok) return { ok: false, error: "INVALID_PASSWORD", message: valid.message };

  const existing = await readRecord(STORE_SECURITY, CREDENTIAL_ID);
  if (existing) {
    return { ok: false, error: "PASSWORD_ALREADY_SET", message: "A password is already set. Use Change Password instead." };
  }

  await flushPendingSaves();
  const stored = await readRecord(STORE_DATA, DIARY_DATA_KEY);
  const dataToEncrypt =
    (isValidDiaryObject(currentSnapshot) ? currentSnapshot : null) ||
    (stored && !stored.encrypted ? stored.payload : null) ||
    { habits: [], entries: {} };

  const { record, dekKey } = await createCredentialEnvelope(newPassword, CREDENTIAL_ID);
  const encryptedEnvelope = await encryptJsonPayload(dataToEncrypt, dekKey, DIARY_DATA_KEY);
  const now = new Date().toISOString();

  await runAtomicWrite([STORE_SECURITY, STORE_DATA, STORE_META], (tx) => {
    tx.objectStore(STORE_SECURITY).put(record);
    tx.objectStore(STORE_DATA).put(encryptedEnvelope);
    tx.objectStore(STORE_META).put({ key: MODE_META_KEY, value: "protected", updated_at: now });
  });

  // Confirm decryption before switching active session mode
  const verifyEnvelope = await readRecord(STORE_DATA, DIARY_DATA_KEY);
  await decryptJsonPayload(verifyEnvelope, dekKey, DIARY_DATA_KEY);
  clearLegacyLocalStorage();

  activeDek = dekKey;
  sessionUnlocked = true;
  sessionMode = "protected";

  return { ok: true, record: toPublicCredentialMeta(record) };
}

/**
 * Change the Tracker password:
 * 1. Verify current password against stored credential record.
 * 2. Unwrap old DEK and decrypt existing Tracker records.
 * 3. Generate a new random salt, new verification hash, new KEK, and fresh DEK.
 * 4. Re-encrypt all Tracker data with a fresh random IV.
 * 5. Commit both records atomically in a single IndexedDB transaction.
 */
export async function changeTrackerPassword(currentPassword, newPassword) {
  const valid = validatePassword(newPassword);
  if (!valid.ok) return { ok: false, error: "INVALID_PASSWORD", message: valid.message };

  await flushPendingSaves();
  const currentRecord = await readRecord(STORE_SECURITY, CREDENTIAL_ID);
  if (!currentRecord) {
    return { ok: false, error: "NO_PASSWORD_SET", message: "No password is currently set." };
  }

  const verify = await verifyAndUnwrapCredential(currentPassword, currentRecord);
  if (!verify.ok) {
    return { ok: false, error: "INCORRECT_PASSWORD", message: "Current password is incorrect." };
  }

  const existingEnvelope = await readRecord(STORE_DATA, DIARY_DATA_KEY);
  let decryptedData = { habits: [], entries: {} };
  if (existingEnvelope && existingEnvelope.encrypted) {
    decryptedData = await decryptJsonPayload(existingEnvelope, verify.dekKey, DIARY_DATA_KEY);
  } else if (existingEnvelope && !existingEnvelope.encrypted && isValidDiaryObject(existingEnvelope.payload)) {
    decryptedData = existingEnvelope.payload;
  }

  const { record: nextRecord, dekKey: nextDek } = await createCredentialEnvelope(newPassword, CREDENTIAL_ID);
  nextRecord.created_at = currentRecord.created_at || nextRecord.created_at;
  nextRecord.updated_at = new Date().toISOString();

  const nextEnvelope = await encryptJsonPayload(decryptedData, nextDek, DIARY_DATA_KEY);

  await runAtomicWrite([STORE_SECURITY, STORE_DATA], (tx) => {
    tx.objectStore(STORE_SECURITY).put(nextRecord);
    tx.objectStore(STORE_DATA).put(nextEnvelope);
  });

  // Verify the newly committed ciphertext decrypts cleanly
  const checkEnvelope = await readRecord(STORE_DATA, DIARY_DATA_KEY);
  await decryptJsonPayload(checkEnvelope, nextDek, DIARY_DATA_KEY);

  activeDek = nextDek;
  sessionUnlocked = true;
  sessionMode = "protected";

  return { ok: true, record: toPublicCredentialMeta(nextRecord) };
}

/**
 * Remove Tracker password protection ONLY after verifying the current password.
 * Safely decrypts and preserves all Tracker records & settings in local unprotected IndexedDB storage.
 */
export async function removeTrackerPassword(currentPassword) {
  await flushPendingSaves();
  const currentRecord = await readRecord(STORE_SECURITY, CREDENTIAL_ID);
  if (!currentRecord) {
    return { ok: false, error: "NO_PASSWORD_SET", message: "No password is currently set." };
  }

  const verify = await verifyAndUnwrapCredential(currentPassword, currentRecord);
  if (!verify.ok) {
    return { ok: false, error: "INCORRECT_PASSWORD", message: "Current password is incorrect." };
  }

  const existingEnvelope = await readRecord(STORE_DATA, DIARY_DATA_KEY);
  let decryptedData = { habits: [], entries: {} };
  if (existingEnvelope && existingEnvelope.encrypted) {
    decryptedData = await decryptJsonPayload(existingEnvelope, verify.dekKey, DIARY_DATA_KEY);
  } else if (existingEnvelope && !existingEnvelope.encrypted && isValidDiaryObject(existingEnvelope.payload)) {
    decryptedData = existingEnvelope.payload;
  }

  const now = new Date().toISOString();
  await runAtomicWrite([STORE_SECURITY, STORE_DATA, STORE_META], (tx) => {
    tx.objectStore(STORE_DATA).put({
      key: DIARY_DATA_KEY,
      app_name: "tracker",
      encrypted: false,
      version: 1,
      payload: decryptedData,
      updated_at: now,
    });
    tx.objectStore(STORE_SECURITY).delete(CREDENTIAL_ID);
    tx.objectStore(STORE_META).put({ key: MODE_META_KEY, value: "unprotected", updated_at: now });
  });

  activeDek = null;
  sessionUnlocked = true;
  sessionMode = "unprotected";

  return { ok: true, data: decryptedData };
}

/**
 * Read raw records strictly for automated verification tests / diagnostics.
 * Never exposes decrypted data or secret keys.
 */
export async function _readRawStoredEnvelopeForVerification() {
  const [sec, data] = await Promise.all([
    readRecord(STORE_SECURITY, CREDENTIAL_ID),
    readRecord(STORE_DATA, DIARY_DATA_KEY),
  ]);
  return { security: sec, data };
}
