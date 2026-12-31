// Local-only 4-digit PIN authentication controller for 2027 Progress Diary (Tracker).
// Uses IndexedDB + Web Crypto API (PBKDF2-SHA-256, 600,000 iterations + AES-256-GCM).
// Never stores plaintext PINs, never uses localStorage for credentials,
// and never transmits PINs to any backend endpoint.

import { PIN_LENGTH } from "./crypto.js";
import {
  getSecurityStatus,
  createTrackerPassword,
  unlockTracker,
  openUnprotectedTracker,
  lockSecuritySession,
  isProtectedMode,
  isSecurityUnlocked,
} from "./security-store.js";

const overlay = document.getElementById("authOverlay");
const subtitleEl = document.getElementById("authSubtitle");
const promptEl = document.getElementById("authPrompt");
const statusEl = document.getElementById("authStatus");
const footnoteEl = document.getElementById("authFootnote");
const pinRow = document.getElementById("authPinRow");
const keypadEl = document.getElementById("authKeypad");
const toolbarEl = document.getElementById("authToolbar");
const lockBtn = document.getElementById("authLockBtn");
const securityBtn = document.getElementById("authSecurityBtn");
const flatEl = document.getElementById("flat");

const MAX_FAST_ATTEMPTS = 5;
const COOLDOWN_MS = 30_000;

const slots = [];
const inputs = [];
const keypadButtons = keypadEl ? [...keypadEl.querySelectorAll("button")] : [];
const isTouch = () => matchMedia("(pointer: coarse)").matches;

let state = "LOCKED"; // LOCKED | SETUP_REQUIRED | VERIFYING | UNLOCKING | UNLOCKED | ERROR
let setupPhase = null; // null | "create" | "confirm"
let pendingPin = "";
let busy = false;
let transitioning = false;
let failedAttempts = 0;
let cooldownUntilMs = 0;
let cooldownTimer = 0;
let beforeLockHook = null;
let afterUnlockHook = null;
let defaultDataProvider = null;
let unlockResolvers = [];
const lockListeners = new Set();
const unlockListeners = new Set();

function buildInputs() {
  if (inputs.length) return;
  pinRow.replaceChildren();
  for (let i = 0; i < PIN_LENGTH; i++) {
    const slot = document.createElement("div");
    slot.className = "auth-slot";

    const input = document.createElement("input");
    input.type = "password";
    input.inputMode = isTouch() ? "none" : "numeric";
    input.pattern = "[0-9]*";
    input.maxLength = 1;
    input.autocomplete = "off";
    input.setAttribute("aria-label", `PIN digit ${i + 1} of ${PIN_LENGTH}`);

    input.addEventListener("focus", () => {
      syncDots();
      const firstEmpty = inputs.findIndex((el) => !el.value);
      if (firstEmpty !== -1 && i > firstEmpty && !input.value) {
        inputs[firstEmpty].focus({ preventScroll: true });
      }
    });
    input.addEventListener("blur", syncDots);

    input.addEventListener("keydown", (e) => {
      e.stopPropagation();
      if (busy || isCoolingDown()) {
        e.preventDefault();
        return;
      }
      if (e.key === "Backspace") {
        e.preventDefault();
        deleteLastDigit();
        return;
      }
      if (e.key === "Escape") {
        e.preventDefault();
        clearPin({ focus: !isTouch() });
        return;
      }
      if (e.key === "ArrowLeft" && i > 0) {
        e.preventDefault();
        inputs[i - 1].focus({ preventScroll: true });
        return;
      }
      if (e.key === "ArrowRight" && i < PIN_LENGTH - 1) {
        e.preventDefault();
        inputs[i + 1].focus({ preventScroll: true });
        return;
      }
      if (/^\d$/.test(e.key)) {
        e.preventDefault();
        enterDigit(e.key);
        return;
      }
      if (e.key.length === 1 && !e.metaKey && !e.ctrlKey && !e.altKey) {
        e.preventDefault();
      }
    });

    input.addEventListener("input", () => {
      if (busy || isCoolingDown()) {
        input.value = "";
        syncDots();
        return;
      }
      const digits = input.value.replace(/\D/g, "");
      if (digits.length > 1) {
        fillDigits(digits, i);
        return;
      }
      input.value = digits;
      syncDots();
      if (digits && i < PIN_LENGTH - 1) inputs[i + 1].focus({ preventScroll: true });
      void maybeSubmit();
    });

    input.addEventListener("paste", (e) => {
      e.preventDefault();
      e.stopPropagation();
      if (busy || isCoolingDown()) return;
      const text = (e.clipboardData?.getData("text") || "").replace(/\D/g, "");
      if (!text) return;
      fillDigits(text, 0);
    });

    slot.append(input);
    pinRow.append(slot);
    slots.push(slot);
    inputs.push(input);
  }
  syncDots();
}

function enterDigit(digit) {
  if (busy || isCoolingDown()) return;
  const idx = inputs.findIndex((el) => !el.value);
  if (idx === -1) return;
  const keyBtn = keypadEl?.querySelector(`button[data-digit="${digit}"]`);
  if (keyBtn) {
    keyBtn.classList.add("is-pressed");
    setTimeout(() => keyBtn.classList.remove("is-pressed"), 110);
  }
  inputs[idx].value = digit;
  syncDots();
  if (!isTouch()) {
    const next = Math.min(idx + 1, PIN_LENGTH - 1);
    inputs[next]?.focus({ preventScroll: true });
  }
  void maybeSubmit();
}

function deleteLastDigit() {
  if (busy || isCoolingDown()) return;
  let idx = -1;
  for (let i = PIN_LENGTH - 1; i >= 0; i--) {
    if (inputs[i].value) {
      idx = i;
      break;
    }
  }
  if (idx === -1) return;
  inputs[idx].value = "";
  syncDots();
  if (!isTouch()) inputs[idx]?.focus({ preventScroll: true });
}

function fillDigits(digits, startIndex) {
  let idx = startIndex;
  for (const ch of digits) {
    if (idx >= PIN_LENGTH) break;
    inputs[idx].value = ch;
    idx++;
  }
  syncDots();
  if (!isTouch()) {
    (inputs[Math.min(idx, PIN_LENGTH - 1)] || inputs[0])?.focus({ preventScroll: true });
  }
  void maybeSubmit();
}

function syncDots() {
  const activeIdx = inputs.findIndex((el) => !el.value);
  for (let i = 0; i < PIN_LENGTH; i++) {
    const filled = inputs[i]?.value.length === 1;
    slots[i]?.classList.toggle("is-filled", filled);
    slots[i]?.classList.toggle("is-active", !busy && !isCoolingDown() && i === activeIdx);
  }
}

function getPin() {
  return inputs.map((el) => el.value).join("");
}

function clearPin({ focus = !isTouch() } = {}) {
  for (const el of inputs) el.value = "";
  syncDots();
  if (focus && !isCoolingDown() && !overlay.hidden) {
    setTimeout(() => inputs[0]?.focus({ preventScroll: true }), 30);
  }
}

function focusCurrent() {
  if (busy || isCoolingDown() || isTouch()) return;
  const firstEmpty = inputs.findIndex((el) => !el.value);
  (inputs[firstEmpty === -1 ? PIN_LENGTH - 1 : firstEmpty] || inputs[0])?.focus({ preventScroll: true });
}

function setDisabled(disabled) {
  for (const el of inputs) el.disabled = disabled;
  for (const btn of keypadButtons) btn.disabled = disabled;
  syncDots();
}

function isCoolingDown() {
  return cooldownUntilMs > Date.now();
}

function formatCountdown(sec) {
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  return `${m}:${String(s).padStart(2, "0")}`;
}

function setStatus(text, tone = "") {
  statusEl.textContent = text;
  statusEl.className = "auth-status" + (tone ? " " + tone : "");
}

function setState(next) {
  state = next;
  overlay.dataset.authState = next;
  syncDots();
}

function startCooldown() {
  clearInterval(cooldownTimer);
  cooldownUntilMs = Date.now() + COOLDOWN_MS;
  setDisabled(true);
  const tick = () => {
    const left = Math.max(0, Math.ceil((cooldownUntilMs - Date.now()) / 1000));
    if (left <= 0) {
      clearInterval(cooldownTimer);
      cooldownTimer = 0;
      cooldownUntilMs = 0;
      failedAttempts = 0;
      setDisabled(false);
      setState(setupPhase ? "SETUP_REQUIRED" : "LOCKED");
      overlay.classList.remove("is-error");
      setStatus("");
      clearPin();
      return;
    }
    setStatus(`Too many attempts · try again in ${formatCountdown(left)}`, "is-error");
  };
  tick();
  cooldownTimer = setInterval(tick, 1000);
}

function applyConcealed(concealed) {
  document.body.classList.toggle("auth-locked", concealed);
  document.body.classList.toggle("auth-unlocked", !concealed);
  if (flatEl) {
    if (concealed) {
      flatEl.setAttribute("inert", "");
      flatEl.setAttribute("aria-hidden", "true");
    } else {
      flatEl.removeAttribute("inert");
      flatEl.removeAttribute("aria-hidden");
    }
  }
  syncToolbarVisibility();
}

export function syncToolbarVisibility() {
  const showToolbar = state === "UNLOCKED";
  if (toolbarEl) toolbarEl.hidden = !showToolbar;
  if (lockBtn) lockBtn.hidden = !showToolbar || !isProtectedMode();
  if (securityBtn) securityBtn.hidden = !showToolbar;
}

function updatePromptCopy() {
  if (setupPhase === "create") {
    subtitleEl.textContent = "Independent local PIN protection";
    promptEl.textContent = "Create your 4-digit PIN";
    footnoteEl.textContent =
      "Stored & encrypted exclusively on this device. No PIN is sent to any server, and forgotten PINs cannot be recovered.";
  } else if (setupPhase === "confirm") {
    subtitleEl.textContent = "Independent local PIN protection";
    promptEl.textContent = "Confirm your 4-digit PIN";
    footnoteEl.textContent = "Re-enter the same four digits to encrypt your Tracker.";
  } else {
    subtitleEl.textContent = "Your progress. Your journey.";
    promptEl.textContent = "Enter your 4-digit PIN";
    footnoteEl.textContent =
      "Local device security · your encryption key stays strictly in memory while unlocked.";
  }
}

function showOverlay() {
  buildInputs();
  overlay.hidden = false;
  overlay.classList.remove("is-leaving", "is-success");
  requestAnimationFrame(() => {
    requestAnimationFrame(() => {
      overlay.classList.add("is-visible");
      syncDots();
      if (!isCoolingDown()) focusCurrent();
    });
  });
}

function hideOverlayImmediate() {
  overlay.hidden = true;
  overlay.classList.remove("is-visible", "is-leaving", "is-error", "is-success");
}

function hideOverlayAnimated() {
  if (overlay.hidden) {
    hideOverlayImmediate();
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    overlay.classList.remove("is-visible");
    overlay.classList.add("is-leaving");
    setTimeout(() => {
      hideOverlayImmediate();
      resolve();
    }, 480);
  });
}

function resolveUnlocked() {
  const pending = unlockResolvers;
  unlockResolvers = [];
  for (const fn of pending) fn();
  for (const fn of unlockListeners) fn();
}

function triggerError(message, { clear = true } = {}) {
  setState("ERROR");
  overlay.classList.remove("is-error");
  void overlay.offsetWidth;
  overlay.classList.add("is-error");
  setStatus(message, "is-error");
  if (clear) {
    setTimeout(() => {
      overlay.classList.remove("is-error");
      if (!isCoolingDown() && state === "ERROR") {
        setState(setupPhase ? "SETUP_REQUIRED" : "LOCKED");
        clearPin();
      }
    }, 460);
  }
}

async function handleUnlockSuccess(decryptedData, { migrated = false } = {}) {
  transitioning = true;
  failedAttempts = 0;
  setState("UNLOCKING");
  overlay.classList.remove("is-error");
  overlay.classList.add("is-success");
  setStatus(
    migrated ? "Encrypted & ready. Welcome." : "Welcome back.",
    "is-success"
  );

  try {
    const ready = afterUnlockHook ? afterUnlockHook(decryptedData) : Promise.resolve(true);
    await new Promise((r) => setTimeout(r, 460));
    await hideOverlayAnimated();
    clearPin({ focus: false });
    await ready;

    setState("UNLOCKED");
    applyConcealed(false);
    resolveUnlocked();
  } finally {
    transitioning = false;
  }
}

async function maybeSubmit() {
  if (busy || transitioning || isCoolingDown()) return;
  const pin = getPin();
  if (pin.length !== PIN_LENGTH) return;

  if (setupPhase === "create") {
    pendingPin = pin;
    setupPhase = "confirm";
    updatePromptCopy();
    setStatus("Enter your PIN once more to confirm.");
    clearPin();
    return;
  }

  if (setupPhase === "confirm") {
    if (pin !== pendingPin) {
      pendingPin = "";
      setupPhase = "create";
      updatePromptCopy();
      triggerError("PINs did not match. Please try again.");
      return;
    }
    const chosen = pendingPin;
    pendingPin = "";
    busy = true;
    setDisabled(true);
    setState("VERIFYING");
    setStatus("Encrypting locally…");
    try {
      const result = await createTrackerPassword(chosen, defaultDataProvider);
      if (!result.ok) {
        setupPhase = "create";
        updatePromptCopy();
        triggerError(result.message || "Could not save PIN. Please try again.");
        return;
      }
      setupPhase = null;
      await handleUnlockSuccess(result.data, { migrated: result.migrated });
    } catch {
      setupPhase = "create";
      updatePromptCopy();
      triggerError("Could not initialize local encryption on this browser.");
    } finally {
      busy = false;
      if (!isCoolingDown() && state !== "UNLOCKED" && state !== "UNLOCKING") setDisabled(false);
    }
    return;
  }

  // Unlock mode
  busy = true;
  setDisabled(true);
  setState("VERIFYING");
  setStatus("Verifying locally…");
  try {
    const result = await unlockTracker(pin);
    if (!result.ok) {
      failedAttempts += 1;
      if (failedAttempts >= MAX_FAST_ATTEMPTS) {
        clearPin({ focus: false });
        overlay.classList.add("is-error");
        startCooldown();
        return;
      }
      const left = MAX_FAST_ATTEMPTS - failedAttempts;
      triggerError(
        left <= 2
          ? `Incorrect PIN · ${left} ${left === 1 ? "attempt" : "attempts"} left`
          : "Incorrect PIN. Please try again."
      );
      return;
    }
    await handleUnlockSuccess(result.data);
  } catch {
    triggerError("Unable to verify local PIN. Please try again.");
  } finally {
    busy = false;
    if (!isCoolingDown() && state !== "UNLOCKED" && state !== "UNLOCKING") setDisabled(false);
  }
}

export async function checkLocalSecurity() {
  try {
    const status = await getSecurityStatus();
    if (!status.supported) {
      return { state: "UNSUPPORTED", protected: false };
    }
    if (status.mode === "protected") {
      return { state: "LOCKED", protected: true, record: status.record };
    }
    if (status.mode === "unprotected") {
      return { state: "UNPROTECTED", protected: false };
    }
    return { state: "SETUP_REQUIRED", protected: false };
  } catch {
    return { state: "SETUP_REQUIRED", protected: false };
  }
}

export async function unlockUnprotected() {
  const result = await openUnprotectedTracker(defaultDataProvider);
  if (!result.ok) return { ok: false, error: result.error };
  if (afterUnlockHook) await afterUnlockHook(result.data);
  setState("UNLOCKED");
  applyConcealed(false);
  hideOverlayImmediate();
  resolveUnlocked();
  return { ok: true, data: result.data };
}

export function isUnlocked() {
  return state === "UNLOCKED" && isSecurityUnlocked();
}

export function onLock(fn) {
  lockListeners.add(fn);
  return () => lockListeners.delete(fn);
}

export function onUnlock(fn) {
  unlockListeners.add(fn);
  return () => unlockListeners.delete(fn);
}

export function setBeforeLock(fn) {
  beforeLockHook = fn;
}

export function setAfterUnlock(fn) {
  afterUnlockHook = fn;
}

export function setDefaultDataProvider(fn) {
  defaultDataProvider = fn;
}

export function isTransitioning() {
  return transitioning;
}

export function isPinVisible() {
  return !overlay.hidden;
}

export function presentPasswordScreen(securityInfo = {}) {
  clearInterval(cooldownTimer);
  cooldownTimer = 0;
  cooldownUntilMs = 0;
  applyConcealed(true);
  buildInputs();
  setupPhase = securityInfo.state === "SETUP_REQUIRED" ? "create" : null;
  pendingPin = "";
  overlay.classList.remove("is-error", "is-success", "is-leaving");
  updatePromptCopy();
  setDisabled(false);
  setState(setupPhase ? "SETUP_REQUIRED" : "LOCKED");
  setStatus(setupPhase ? "Choose four digits to lock your Tracker." : "");
  clearPin({ focus: false });
  showOverlay();

  return new Promise((resolve) => {
    unlockResolvers.push(resolve);
  });
}

export async function lockNow({ skipClose = false, reason = "LOCKED" } = {}) {
  if (transitioning) return;
  if (!isProtectedMode()) return;

  const hadOverlay = !overlay.hidden;
  transitioning = true;
  clearInterval(cooldownTimer);
  cooldownTimer = 0;
  cooldownUntilMs = 0;
  unlockResolvers = [];

  if (toolbarEl) toolbarEl.hidden = true;
  if (flatEl) flatEl.setAttribute("inert", "");
  applyConcealed(true);

  try {
    if (hadOverlay) {
      await hideOverlayAnimated();
      clearPin({ focus: false });
    } else {
      hideOverlayImmediate();
    }

    if (beforeLockHook) {
      await beforeLockHook(reason, { skipClose, immediateConceal: false });
    }

    // Wipe encryption key and sensitive decrypted state strictly from memory.
    lockSecuritySession();
    setupPhase = null;
    pendingPin = "";
    clearPin({ focus: false });
    for (const fn of lockListeners) fn(reason);
    setState("LOCKED");
    hideOverlayImmediate();
    applyConcealed(true);
  } finally {
    transitioning = false;
  }
}

// Wire on-screen capsule keypad (0–9, clear, backspace)
if (keypadEl) {
  keypadEl.addEventListener("pointerdown", (e) => {
    const btn = e.target.closest("button");
    if (btn && !btn.disabled) e.preventDefault();
  });
  keypadEl.addEventListener("click", (e) => {
    const btn = e.target.closest("button");
    if (!btn || btn.disabled || busy || isCoolingDown()) return;
    const digit = btn.dataset.digit;
    const action = btn.dataset.action;
    if (digit !== undefined) enterDigit(digit);
    else if (action === "clear") clearPin();
    else if (action === "backspace") deleteLastDigit();
  });
}

// Physical keyboard support even when focus is on overlay or keypad button
addEventListener("keydown", (e) => {
  if (overlay.hidden || !overlay.classList.contains("is-visible")) return;
  if (e.target instanceof HTMLInputElement && inputs.includes(e.target)) return;
  if (e.metaKey || e.ctrlKey || e.altKey) return;

  if (/^\d$/.test(e.key)) {
    e.preventDefault();
    e.stopPropagation();
    enterDigit(e.key);
  } else if (e.key === "Backspace") {
    e.preventDefault();
    e.stopPropagation();
    deleteLastDigit();
  } else if (e.key === "Escape") {
    e.preventDefault();
    e.stopPropagation();
    clearPin();
  }
});

overlay.addEventListener("keydown", (e) => {
  if (!overlay.hidden) e.stopPropagation();
});

if (lockBtn) {
  lockBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    void lockNow();
  });
}

hideOverlayImmediate();
applyConcealed(true);
