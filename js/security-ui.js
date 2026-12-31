// Dedicated Tracker Security Settings dialog: Set, Change, and Remove local 4-digit PIN.
// All operations run exclusively on this device via Web Crypto API and IndexedDB.

import { ui } from "./util.js";
import { validatePin, PIN_LENGTH } from "./crypto.js";
import {
  getSecurityStatus,
  setPasswordForUnprotected,
  changeTrackerPassword,
  removeTrackerPassword,
} from "./security-store.js";
import { getDiaryStateSnapshot } from "./diary.js";
import { syncToolbarVisibility } from "./auth.js";

const el = (tag, cls, text) => {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text;
  return n;
};

function makeEyeButton(input, baseLabel) {
  const btn = el("button", "auth-eye");
  btn.type = "button";
  btn.setAttribute("aria-label", `Show ${baseLabel}`);
  btn.setAttribute("aria-pressed", "false");
  btn.innerHTML =
    '<svg class="eye-open" viewBox="0 0 24 24" aria-hidden="true"><path d="M2 12s3.8-6.5 10-6.5S22 12 22 12s-3.8 6.5-10 6.5S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg>' +
    '<svg class="eye-off" viewBox="0 0 24 24" aria-hidden="true"><path d="M3 3l18 18M10.6 6.2A9.9 9.9 0 0 1 12 6c6.2 0 10 6 10 6a16.8 16.8 0 0 1-4.1 4.6M6.6 6.6C3.9 8.4 2 12 2 12s3.8 6.5 10 6.5a9.9 9.9 0 0 0 4.3-.9M9.9 9.9a3 3 0 0 0 4.2 4.2"/></svg>';
  btn.addEventListener("click", () => {
    const showing = input.type === "text";
    input.type = showing ? "password" : "text";
    btn.setAttribute("aria-pressed", String(!showing));
    btn.setAttribute("aria-label", showing ? `Show ${baseLabel}` : `Hide ${baseLabel}`);
    input.focus({ preventScroll: true });
  });
  return btn;
}

function makePinField(labelText, placeholder) {
  const field = el("div", "sec-field");
  const id = "sec-" + Math.random().toString(36).slice(2, 9);
  const label = el("label", null, labelText);
  label.htmlFor = id;
  const wrap = el("div", "sec-input-wrap");
  const input = el("input");
  input.id = id;
  input.type = "password";
  input.inputMode = "numeric";
  input.pattern = "[0-9]*";
  input.maxLength = PIN_LENGTH;
  input.placeholder = placeholder;
  input.autocomplete = "off";
  input.spellcheck = false;
  input.style.letterSpacing = "0.28em";
  input.style.fontVariantNumeric = "tabular-nums";
  input.addEventListener("input", () => {
    const digits = input.value.replace(/\D/g, "").slice(0, PIN_LENGTH);
    if (input.value !== digits) input.value = digits;
  });
  wrap.append(input, makeEyeButton(input, labelText.toLowerCase()));
  field.append(label, wrap);
  return { field, input };
}

function makeSubmitButton(label, danger = false) {
  const btn = el("button", "sec-btn" + (danger ? " is-danger" : ""));
  btn.type = "submit";
  const spinner = el("span", "auth-spinner");
  spinner.setAttribute("aria-hidden", "true");
  const text = el("span", null, label);
  btn.append(spinner, text);
  return {
    btn,
    setLoading(loading, nextLabel) {
      btn.disabled = loading;
      btn.classList.toggle("is-loading", loading);
      if (nextLabel) text.textContent = nextLabel;
    },
  };
}

function formatDate(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

let openDialog = null;

export async function openSecuritySettings({ onModeChange } = {}) {
  if (openDialog) return;

  const statusInfo = await getSecurityStatus();
  const dlg = el("dialog", "sec-dlg");
  dlg.setAttribute("aria-label", "Tracker Security Settings");
  openDialog = dlg;

  const closeBtn = el("button", "sec-close", "×");
  closeBtn.type = "button";
  closeBtn.setAttribute("aria-label", "Close security settings");
  closeBtn.onclick = () => dlg.close();

  const head = el("div", "sec-head");
  head.append(
    el("h2", null, "Tracker Security"),
    el("p", "sec-sub", "Independent local 4-digit PIN & AES-256-GCM encryption.")
  );

  const summary = el("div", "sec-summary");
  const body = el("div");

  function renderSummary(info) {
    summary.replaceChildren();
    const badge = el(
      "span",
      "sec-badge " + (info.protected ? "is-protected" : "is-unprotected"),
      info.protected ? "PIN Protected & Encrypted" : "No PIN Set (Unprotected)"
    );
    summary.append(badge);
    if (info.protected && info.record) {
      const meta = el(
        "p",
        "sec-meta",
        `${info.record.encryption_algorithm} · ${info.record.algorithm} (${Number(info.record.iterations).toLocaleString()} iterations) · v${info.record.version}\nCreated ${formatDate(info.record.created_at)} · Updated ${formatDate(info.record.updated_at)}`
      );
      meta.style.whiteSpace = "pre-line";
      summary.append(meta);
    } else {
      summary.append(
        el(
          "p",
          "sec-meta",
          "Your Tracker records remain preserved locally on this device. Set a 4-digit PIN to encrypt them."
        )
      );
    }
  }

  function renderBody(info) {
    body.replaceChildren();
    renderSummary(info);
    syncToolbarVisibility();
    if (onModeChange) onModeChange(info);

    if (!info.protected) {
      // SET PIN PANEL
      const form = el("form", "sec-panel");
      form.noValidate = true;
      const newField = makePinField("New 4-digit PIN", "••••");
      const confirmField = makePinField("Confirm 4-digit PIN", "••••");
      const msg = el("p", "sec-status");
      msg.setAttribute("role", "status");
      const submit = makeSubmitButton("Set PIN & Encrypt Data");

      form.append(newField.field, confirmField.field, msg, submit.btn);
      form.onsubmit = async (ev) => {
        ev.preventDefault();
        const pin = newField.input.value;
        const valid = validatePin(pin);
        if (!valid.ok) {
          msg.className = "sec-status is-error";
          msg.textContent = valid.message;
          newField.input.focus();
          return;
        }
        if (pin !== confirmField.input.value) {
          msg.className = "sec-status is-error";
          msg.textContent = "PINs do not match.";
          confirmField.input.focus();
          return;
        }

        msg.className = "sec-status";
        msg.textContent = "Encrypting your local Tracker records…";
        submit.setLoading(true, "Setting PIN…");
        newField.input.disabled = confirmField.input.disabled = true;

        try {
          const result = await setPasswordForUnprotected(pin, getDiaryStateSnapshot());
          if (!result.ok) {
            msg.className = "sec-status is-error";
            msg.textContent = result.message || "Could not set PIN.";
            submit.setLoading(false, "Set PIN & Encrypt Data");
            newField.input.disabled = confirmField.input.disabled = false;
            return;
          }
          const updated = await getSecurityStatus();
          renderBody(updated);
          const okNote = el("p", "sec-status is-success", "PIN set and all Tracker records encrypted locally.");
          body.prepend(okNote);
        } catch {
          msg.className = "sec-status is-error";
          msg.textContent = "Encryption failed. Your existing records were not modified.";
          submit.setLoading(false, "Set PIN & Encrypt Data");
          newField.input.disabled = confirmField.input.disabled = false;
        }
      };

      body.append(form);
      return;
    }

    // PROTECTED: CHANGE PIN + REMOVE PIN TABS
    const tabs = el("div", "sec-tabs");
    const changeTab = el("button", "sec-tab is-active", "Change PIN");
    const removeTab = el("button", "sec-tab is-danger", "Remove PIN");
    changeTab.type = removeTab.type = "button";
    tabs.append(changeTab, removeTab);

    // Change PIN form
    const changeForm = el("form", "sec-panel");
    changeForm.noValidate = true;
    const curField = makePinField("Current 4-digit PIN", "••••");
    const nextField = makePinField("New 4-digit PIN", "••••");
    const nextConfirm = makePinField("Confirm New 4-digit PIN", "••••");
    const changeMsg = el("p", "sec-status");
    changeMsg.setAttribute("role", "status");
    const changeSubmit = makeSubmitButton("Change PIN & Re-encrypt");
    changeForm.append(curField.field, nextField.field, nextConfirm.field, changeMsg, changeSubmit.btn);

    changeForm.onsubmit = async (ev) => {
      ev.preventDefault();
      const cur = curField.input.value;
      const next = nextField.input.value;
      if (!validatePin(cur).ok) {
        changeMsg.className = "sec-status is-error";
        changeMsg.textContent = "Enter your current 4-digit PIN.";
        curField.input.focus();
        return;
      }
      const valid = validatePin(next);
      if (!valid.ok) {
        changeMsg.className = "sec-status is-error";
        changeMsg.textContent = valid.message;
        nextField.input.focus();
        return;
      }
      if (next !== nextConfirm.input.value) {
        changeMsg.className = "sec-status is-error";
        changeMsg.textContent = "New PINs do not match.";
        nextConfirm.input.focus();
        return;
      }

      changeMsg.className = "sec-status";
      changeMsg.textContent = "Verifying current PIN & re-encrypting records…";
      changeSubmit.setLoading(true, "Updating PIN…");
      curField.input.disabled = nextField.input.disabled = nextConfirm.input.disabled = true;

      try {
        const result = await changeTrackerPassword(cur, next);
        if (!result.ok) {
          changeMsg.className = "sec-status is-error";
          changeMsg.textContent = result.message || "Could not change PIN.";
          changeSubmit.setLoading(false, "Change PIN & Re-encrypt");
          curField.input.disabled = nextField.input.disabled = nextConfirm.input.disabled = false;
          return;
        }
        curField.input.value = nextField.input.value = nextConfirm.input.value = "";
        const updated = await getSecurityStatus();
        renderSummary(updated);
        changeMsg.className = "sec-status is-success";
        changeMsg.textContent = "PIN changed with a new salt and all local records re-encrypted.";
      } catch {
        changeMsg.className = "sec-status is-error";
        changeMsg.textContent = "PIN change failed. Your previous PIN and records remain intact.";
      } finally {
        changeSubmit.setLoading(false, "Change PIN & Re-encrypt");
        curField.input.disabled = nextField.input.disabled = nextConfirm.input.disabled = false;
      }
    };

    // Remove PIN form (requires verification + explicit confirmation)
    const removeForm = el("form", "sec-panel");
    removeForm.hidden = true;
    removeForm.noValidate = true;
    const remCur = makePinField("Current 4-digit PIN", "••••");
    const remMsg = el("p", "sec-status");
    remMsg.setAttribute("role", "status");
    const remAskBtn = el("button", "sec-btn is-danger", "Remove PIN Protection");
    remAskBtn.type = "submit";

    const confirmBox = el("div", "sec-confirm-box");
    confirmBox.hidden = true;
    confirmBox.append(
      el(
        "p",
        null,
        "Remove PIN protection from this device? Your Tracker records and settings will be decrypted and preserved locally, without encryption."
      )
    );
    const confirmActions = el("div", "sec-confirm-actions");
    const cancelRem = el("button", "sec-btn is-ghost", "Keep PIN");
    cancelRem.type = "button";
    const confirmRem = makeSubmitButton("Yes, Remove PIN", true);
    confirmActions.append(cancelRem, confirmRem.btn);
    confirmBox.append(confirmActions);

    let pendingRemovalPin = "";

    removeForm.onsubmit = (ev) => {
      ev.preventDefault();
      if (!validatePin(remCur.input.value).ok) {
        remMsg.className = "sec-status is-error";
        remMsg.textContent = "Enter your current 4-digit PIN first.";
        remCur.input.focus();
        return;
      }
      pendingRemovalPin = remCur.input.value;
      remMsg.className = "sec-status";
      remMsg.textContent = "";
      remAskBtn.hidden = true;
      remCur.input.disabled = true;
      confirmBox.hidden = false;
    };

    cancelRem.onclick = () => {
      pendingRemovalPin = "";
      confirmBox.hidden = true;
      remAskBtn.hidden = false;
      remCur.input.disabled = false;
    };

    confirmRem.btn.onclick = async () => {
      remMsg.className = "sec-status";
      remMsg.textContent = "Verifying PIN & decrypting records safely…";
      confirmRem.setLoading(true, "Removing…");
      cancelRem.disabled = true;

      try {
        const result = await removeTrackerPassword(pendingRemovalPin);
        if (!result.ok) {
          remMsg.className = "sec-status is-error";
          remMsg.textContent = result.message || "Could not remove PIN.";
          pendingRemovalPin = "";
          confirmBox.hidden = true;
          remAskBtn.hidden = false;
          remCur.input.disabled = false;
          remCur.input.value = "";
          remCur.input.focus();
          return;
        }
        pendingRemovalPin = "";
        const updated = await getSecurityStatus();
        renderBody(updated);
        const okNote = el("p", "sec-status is-success", "PIN removed. All Tracker records and settings have been preserved.");
        body.prepend(okNote);
      } catch {
        remMsg.className = "sec-status is-error";
        remMsg.textContent = "Could not remove PIN. Your records remain encrypted and intact.";
        confirmBox.hidden = true;
        remAskBtn.hidden = false;
        remCur.input.disabled = false;
      } finally {
        confirmRem.setLoading(false, "Yes, Remove PIN");
        cancelRem.disabled = false;
      }
    };

    removeForm.append(remCur.field, remMsg, remAskBtn, confirmBox);

    changeTab.onclick = () => {
      changeTab.classList.add("is-active");
      removeTab.classList.remove("is-active");
      changeForm.hidden = false;
      removeForm.hidden = true;
    };
    removeTab.onclick = () => {
      removeTab.classList.add("is-active");
      changeTab.classList.remove("is-active");
      changeForm.hidden = true;
      removeForm.hidden = false;
    };

    body.append(tabs, changeForm, removeForm);
  }

  const note = el(
    "p",
    "sec-note",
    "Isolation notice: Different browser profiles and devices maintain separate local PINs and encrypted records. Anyone sharing this same browser profile and OS account can access the same browser storage. Forgotten PINs cannot be recovered."
  );

  dlg.append(closeBtn, head, summary, body, note);
  renderBody(statusInfo);

  dlg.addEventListener("close", () => {
    ui.modal--;
    openDialog = null;
    dlg.remove();
  });

  document.body.append(dlg);
  ui.modal++;
  dlg.showModal();
}

export function closeSecuritySettings() {
  if (openDialog) {
    try { openDialog.close(); } catch { /* ignore */ }
  }
}
