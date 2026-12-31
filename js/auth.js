// Local-only authentication controller for 2027 Progress Diary (Tracker).
// Uses IndexedDB + Web Crypto API (PBKDF2-SHA-256, 600,000 iterations + AES-256-GCM).
// Never stores plaintext passwords, never uses localStorage for credentials,
// and never transmits passwords to any backend endpoint.

import { validatePassword, assessPasswordStrength } from "./crypto.js";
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
const formEl = document.getElementById("authForm");
const subtitleEl = document.getElementById("authSubtitle");
const promptEl = document.getElementById("authPrompt");
const pwLabelEl = document.getElementById("authPasswordLabel");
const pwInput = document.getElementById("authPassword");
const confirmGroup = document.getElementById("authConfirmGroup");
const confirmInput = document.getElementById("authConfirmPassword");
const strengthEl = document.getElementById("authStrength");
const strengthFill = document.getElementById("authStrengthFill");
const strengthLabel = document.getElementById("authStrengthLabel");
const statusEl = document.getElementById("authStatus");
const submitBtn = document.getElementById("authSubmitBtn");
const submitLabel = document.getElementById("authSubmitLabel");
const footnoteEl = document.getElementById("authFootnote");
const toolbarEl = document.getElementById("authToolbar");
const lockBtn = document.getElementById("authLockBtn");
const securityBtn = document.getElementById("authSecurityBtn");
const flatEl = document.getElementById("flat");

const MAX_FAST_ATTEMPTS = 5;
const COOLDOWN_MS = 30_000;

let state = "LOCKED"; // LOCKED | SETUP_REQUIRED | VERIFYING | UNLOCKING | UNLOCKED | ERROR
let mode = "unlock"; // "unlock" | "setup"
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

function setStatus(text, tone = "") {
  statusEl.textContent = text;
  statusEl.className = "auth-status" + (tone ? " " + tone : "");
}

function setState(next) {
  state = next;
  overlay.dataset.authState = next;
}

function setBusy(nextBusy, labelText) {
  busy = nextBusy;
  pwInput.disabled = nextBusy || isCoolingDown();
  confirmInput.disabled = nextBusy || isCoolingDown();
  submitBtn.disabled = nextBusy || isCoolingDown();
  submitBtn.classList.toggle("is-loading", nextBusy);
  if (labelText) submitLabel.textContent = labelText;
  for (const btn of overlay.querySelectorAll(".auth-eye")) {
    btn.disabled = nextBusy;
  }
}

function resetPasswordFields() {
  pwInput.value = "";
  confirmInput.value = "";
  pwInput.type = "password";
  confirmInput.type = "password";
  for (const btn of overlay.querySelectorAll(".auth-eye")) {
    btn.setAttribute("aria-pressed", "false");
    btn.setAttribute(
      "aria-label",
      btn.dataset.toggleFor === "authConfirmPassword" ? "Show confirm password" : "Show password"
    );
  }
  updateStrengthMeter("");
}

function updateStrengthMeter(value) {
  const { score, label } = assessPasswordStrength(value);
  const colors = ["", "#982f32", "#b87932", "#4e7a5b", "#244b38"];
  strengthFill.style.width = `${score * 25}%`;
  strengthFill.style.backgroundColor = colors[score] || "#982f32";
  strengthLabel.textContent = label;
}

function isCoolingDown() {
  return cooldownUntilMs > Date.now();
}

function startCooldown() {
  clearInterval(cooldownTimer);
  cooldownUntilMs = Date.now() + COOLDOWN_MS;
  setBusy(false, "Please wait…");
  const tick = () => {
    const left = Math.max(0, Math.ceil((cooldownUntilMs - Date.now()) / 1000));
    if (left <= 0) {
      clearInterval(cooldownTimer);
      cooldownTimer = 0;
      cooldownUntilMs = 0;
      failedAttempts = 0;
      submitBtn.disabled = false;
      pwInput.disabled = false;
      confirmInput.disabled = false;
      submitLabel.textContent = mode === "setup" ? "Create Password & Unlock" : "Unlock Tracker";
      setStatus("");
      setState(mode === "setup" ? "SETUP_REQUIRED" : "LOCKED");
      pwInput.focus({ preventScroll: true });
      return;
    }
    submitBtn.disabled = true;
    pwInput.disabled = true;
    setStatus(`Too many incorrect attempts · try again in ${left}s`, "is-error");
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

function applyFormMode(nextMode) {
  mode = nextMode;
  resetPasswordFields();
  overlay.classList.remove("is-error", "is-success", "is-leaving");

  if (mode === "setup") {
    subtitleEl.textContent = "Independent local password protection";
    promptEl.textContent = "Create your Tracker password";
    pwLabelEl.textContent = "New Password";
    pwInput.placeholder = "At least 8 characters";
    pwInput.autocomplete = "new-password";
    confirmGroup.hidden = false;
    strengthEl.hidden = false;
    submitLabel.textContent = "Create Password & Unlock";
    footnoteEl.textContent =
      "Stored & encrypted exclusively on this device. No password is sent to any server, and forgotten passwords cannot be recovered.";
    setState("SETUP_REQUIRED");
  } else {
    subtitleEl.textContent = "Your progress. Your journey.";
    promptEl.textContent = "Enter your local Tracker password";
    pwLabelEl.textContent = "Password";
    pwInput.placeholder = "Enter your password";
    pwInput.autocomplete = "current-password";
    confirmGroup.hidden = true;
    strengthEl.hidden = true;
    submitLabel.textContent = "Unlock Tracker";
    footnoteEl.textContent =
      "Local device security · your encryption key stays strictly in memory while unlocked.";
    setState("LOCKED");
  }
}

function showOverlay() {
  overlay.hidden = false;
  overlay.classList.remove("is-leaving", "is-success");
  requestAnimationFrame(() => {
    requestAnimationFrame(() => {
      overlay.classList.add("is-visible");
      if (!isCoolingDown()) {
        pwInput.focus({ preventScroll: true });
      }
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

function triggerError(message) {
  setState("ERROR");
  overlay.classList.remove("is-error");
  void overlay.offsetWidth;
  overlay.classList.add("is-error");
  setStatus(message, "is-error");
  setTimeout(() => {
    overlay.classList.remove("is-error");
    if (!isCoolingDown() && state === "ERROR") {
      setState(mode === "setup" ? "SETUP_REQUIRED" : "LOCKED");
    }
  }, 440);
}

function resolveUnlocked() {
  const pending = unlockResolvers;
  unlockResolvers = [];
  for (const fn of pending) fn();
  for (const fn of unlockListeners) fn();
}

async function handleUnlockSuccess(decryptedData, { migrated = false } = {}) {
  transitioning = true;
  failedAttempts = 0;
  setState("UNLOCKING");
  overlay.classList.remove("is-error");
  overlay.classList.add("is-success");
  setStatus(
    migrated ? "Encrypted & ready. Welcome." : mode === "setup" ? "Password saved. Welcome." : "Welcome back.",
    "is-success"
  );

  try {
    const ready = afterUnlockHook ? afterUnlockHook(decryptedData) : Promise.resolve(true);
    await new Promise((r) => setTimeout(r, 420));
    await hideOverlayAnimated();
    resetPasswordFields();
    await ready;

    setState("UNLOCKED");
    applyConcealed(false);
    resolveUnlocked();
  } finally {
    transitioning = false;
  }
}

async function handleSubmit(ev) {
  ev.preventDefault();
  if (busy || transitioning || isCoolingDown()) return;

  const password = pwInput.value;
  if (mode === "setup") {
    const check = validatePassword(password);
    if (!check.ok) {
      triggerError(check.message);
      pwInput.focus({ preventScroll: true });
      return;
    }
    if (password !== confirmInput.value) {
      triggerError("Passwords do not match.");
      confirmInput.focus({ preventScroll: true });
      return;
    }

    setState("VERIFYING");
    setBusy(true, "Encrypting locally…");
    setStatus("Deriving key & encrypting local Tracker data…");
    try {
      const result = await createTrackerPassword(password, defaultDataProvider);
      if (!result.ok) {
        setBusy(false, "Create Password & Unlock");
        triggerError(result.message || "Could not create local password.");
        return;
      }
      setBusy(false, "Unlocked");
      await handleUnlockSuccess(result.data, { migrated: result.migrated });
    } catch {
      setBusy(false, "Create Password & Unlock");
      triggerError("Could not initialize local encryption on this browser.");
    }
    return;
  }

  // Unlock mode
  if (!password) {
    triggerError("Enter your password.");
    pwInput.focus({ preventScroll: true });
    return;
  }

  setState("VERIFYING");
  setBusy(true, "Verifying…");
  setStatus("Verifying locally & decrypting…");
  try {
    const result = await unlockTracker(password);
    if (!result.ok) {
      failedAttempts += 1;
      setBusy(false, "Unlock Tracker");
      pwInput.value = "";
      if (failedAttempts >= MAX_FAST_ATTEMPTS) {
        startCooldown();
      } else {
        const left = MAX_FAST_ATTEMPTS - failedAttempts;
        triggerError(
          left <= 2
            ? `Incorrect password · ${left} ${left === 1 ? "try" : "tries"} before cooldown`
            : "Incorrect password. Please try again."
        );
        pwInput.focus({ preventScroll: true });
      }
      return;
    }
    setBusy(false, "Unlocked");
    await handleUnlockSuccess(result.data);
  } catch {
    setBusy(false, "Unlock Tracker");
    triggerError("Unable to verify local password. Please try again.");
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

  const nextMode = securityInfo.state === "SETUP_REQUIRED" ? "setup" : "unlock";
  applyFormMode(nextMode);
  setBusy(false, nextMode === "setup" ? "Create Password & Unlock" : "Unlock Tracker");
  setStatus("");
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
      resetPasswordFields();
    } else {
      hideOverlayImmediate();
    }

    if (beforeLockHook) {
      await beforeLockHook(reason, { skipClose, immediateConceal: false });
    }

    // Wipe encryption key and sensitive decrypted state strictly from memory.
    lockSecuritySession();
    resetPasswordFields();
    for (const fn of lockListeners) fn(reason);
    setState("LOCKED");
    hideOverlayImmediate();
    applyConcealed(true);
  } finally {
    transitioning = false;
  }
}

// Wire form and password visibility toggles
if (formEl) {
  formEl.addEventListener("submit", (e) => {
    void handleSubmit(e);
  });
}

if (pwInput) {
  pwInput.addEventListener("input", () => {
    if (mode === "setup") updateStrengthMeter(pwInput.value);
    if (statusEl.classList.contains("is-error")) setStatus("");
  });
}

if (confirmInput) {
  confirmInput.addEventListener("input", () => {
    if (statusEl.classList.contains("is-error")) setStatus("");
  });
}

for (const btn of overlay.querySelectorAll(".auth-eye")) {
  btn.addEventListener("click", () => {
    const target = document.getElementById(btn.dataset.toggleFor);
    if (!target) return;
    const showing = target.type === "text";
    target.type = showing ? "password" : "text";
    btn.setAttribute("aria-pressed", String(!showing));
    const base = target.id === "authConfirmPassword" ? "confirm password" : "password";
    btn.setAttribute("aria-label", showing ? `Show ${base}` : `Hide ${base}`);
    target.focus({ preventScroll: true });
  });
}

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
