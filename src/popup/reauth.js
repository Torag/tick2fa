/**
 * Reusable Master Password Re-Authentication Dialog & Accessible Modal Focus Module.
 *
 * Exports:
 * - createModalController({ onCloseCleanup })
 * - initReauthDialog(deps)
 * - requireMasterPassword({ reason, fresh }) -> Promise<boolean>
 * - runWithMasterPassword({ reason, fresh }, actionFn) -> Promise<any>
 */

const FOCUSABLE_SELECTOR =
  'a[href], button:not(:disabled), input:not(:disabled):not([type="hidden"]), select:not(:disabled), textarea:not(:disabled), summary, [tabindex]:not([tabindex="-1"])';

function isElementVisible(node) {
  if (!node || typeof node.getBoundingClientRect !== 'function') return false;
  if (node.closest('.hidden') || (node.closest('details:not([open])') && !node.closest('summary'))) {
    return false;
  }
  const r = node.getBoundingClientRect();
  return r.width > 0 && r.height > 0;
}

export function createModalController({ onCloseCleanup } = {}) {
  const openStack = [];

  function openModal(id) {
    const modal = el(id);
    if (!modal) return;
    const prevFocus =
      document.activeElement &&
      typeof document.activeElement.focus === 'function' &&
      !modal.contains(document.activeElement)
        ? document.activeElement
        : null;

    if (!openStack.some((entry) => entry.id === id)) {
      openStack.push({ id, prevFocus });
    }
    modal.classList.remove('hidden');

    const focusables = Array.from(modal.querySelectorAll(FOCUSABLE_SELECTOR)).filter(isElementVisible);
    const preferred =
      focusables.find((n) => /^(INPUT|TEXTAREA|SELECT)$/.test(n.tagName)) ||
      focusables.find((n) => !n.hasAttribute('data-close-modal')) ||
      focusables[0];
    if (preferred) {
      setTimeout(() => preferred.focus(), 20);
    }
  }

  function closeModal(id) {
    const modal = el(id);
    if (modal && !modal.classList.contains('hidden')) {
      modal.classList.add('hidden');
    }
    onCloseCleanup?.(id);

    const idx = openStack.findIndex((entry) => entry.id === id);
    if (idx !== -1) {
      const [entry] = openStack.splice(idx, 1);
      if (openStack.length === 0 && entry?.prevFocus?.isConnected) {
        setTimeout(() => {
          if (entry.prevFocus.isConnected && isElementVisible(entry.prevFocus)) {
            entry.prevFocus.focus();
          }
        }, 0);
      }
    }
  }

  function getTopModalId() {
    for (let i = openStack.length - 1; i >= 0; i -= 1) {
      const modal = el(openStack[i].id);
      if (modal && !modal.classList.contains('hidden')) {
        return openStack[i].id;
      }
    }
    return null;
  }

  function handleTabKey(e) {
    if (e.key !== 'Tab') return false;
    const topId = getTopModalId();
    if (!topId) return false;
    const modal = el(topId);
    if (!modal) return false;

    const focusables = Array.from(modal.querySelectorAll(FOCUSABLE_SELECTOR)).filter(isElementVisible);
    if (focusables.length === 0) return false;

    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    if (e.shiftKey && (document.activeElement === first || !modal.contains(document.activeElement))) {
      e.preventDefault();
      last.focus();
      return true;
    }
    if (!e.shiftKey && (document.activeElement === last || !modal.contains(document.activeElement))) {
      e.preventDefault();
      first.focus();
      return true;
    }
    return false;
  }

  return { openModal, closeModal, handleTabKey, getTopModalId };
}

let deps = null;
let pendingResolve = null;
let pendingCapture = null;
let reauthMode = 'password';
let reauthCanUsePin = false;
let reauthReason = '';
let reauthPinReason = '';

const el = (id) => document.getElementById(id);

function setReauthMode(mode, { focus = false } = {}) {
  reauthMode = mode === 'pin' && el('reauthPinField') ? 'pin' : 'password';
  const titleEl = el('reauthTitle');
  if (titleEl) {
    titleEl.textContent = reauthMode === 'pin' ? 'Verify PIN' : 'Verify Master Password';
  }
  const msgEl = el('reauthMessage');
  if (msgEl) {
    msgEl.textContent =
      reauthMode === 'pin'
        ? (reauthPinReason || reauthReason || 'Enter your PIN to continue.')
        : (reauthReason || 'Re-enter your master password to continue.');
  }
  const pinField = el('reauthPinField');
  const pwField = el('reauthPasswordField');
  const pinInput = el('reauthPin');
  const pwInput = el('reauthPassword');
  if (pinField) pinField.classList.toggle('hidden', reauthMode !== 'pin');
  if (pwField) pwField.classList.toggle('hidden', reauthMode === 'pin');
  if (pinInput) {
    pinInput.value = '';
    pinInput.required = reauthMode === 'pin';
  }
  if (pwInput) {
    pwInput.value = '';
    pwInput.required = reauthMode !== 'pin';
    resetPasswordToggle(pwInput, 'password');
  }
  el('reauthUsePasswordBtn')?.classList.toggle('hidden', reauthMode !== 'pin');
  el('reauthUsePinBtn')?.classList.toggle('hidden', reauthMode === 'pin' || !reauthCanUsePin);
  const errEl = el('reauthError');
  if (errEl) {
    errEl.textContent = '';
    errEl.classList.add('hidden');
  }
  if (focus) {
    const target = reauthMode === 'pin' ? pinInput : pwInput;
    if (target) setTimeout(() => target.focus(), 20);
  }
}

function ensureEyeSlash(btn) {
  const svg = btn?.querySelector('svg');
  if (!svg) return null;
  let slash = svg.querySelector('.eye-slash');
  if (!slash) {
    slash = document.createElementNS('http://www.w3.org/2000/svg', 'line');
    slash.setAttribute('class', 'eye-slash hidden');
    slash.setAttribute('x1', '3');
    slash.setAttribute('y1', '3');
    slash.setAttribute('x2', '21');
    slash.setAttribute('y2', '21');
    svg.appendChild(slash);
  }
  return slash;
}

export function setEyeButtonState(btn, visible, noun = 'password') {
  if (!btn) return;
  const slash = ensureEyeSlash(btn);
  if (slash) slash.classList.toggle('hidden', !visible);
  btn.classList.toggle('active', Boolean(visible));
  btn.setAttribute('aria-pressed', String(Boolean(visible)));
  const label = visible ? `Hide ${noun}` : `Show ${noun}`;
  btn.setAttribute('aria-label', label);
  btn.title = label;
}

export function resetPasswordToggle(input, noun = 'password') {
  if (!input) return;
  input.type = 'password';
  const id = input.id;
  if (!id) return;
  const btn =
    document.querySelector(`[data-toggle-pw="${id}"]`) ||
    (id === 'accSecret' ? document.getElementById('toggleSecretVisBtn') : null);
  setEyeButtonState(btn, false, noun);
}

export function bindPasswordToggles() {
  document.querySelectorAll('[data-toggle-pw]').forEach((btn) => {
    setEyeButtonState(btn, false, 'password');
    btn.addEventListener('click', (e) => {
      e.preventDefault();
      e.stopPropagation();
      const targetId = btn.getAttribute('data-toggle-pw');
      const inp = targetId ? el(targetId) : null;
      if (!inp) return;
      const show = inp.type === 'password';
      inp.type = show ? 'text' : 'password';
      setEyeButtonState(btn, show, 'password');
      inp.focus();
    });
  });
}

export function cancelPendingReauth() {
  const pwInput = el('reauthPassword');
  if (pwInput) {
    pwInput.value = '';
    resetPasswordToggle(pwInput, 'password');
  }
  const pinInput = el('reauthPin');
  if (pinInput) {
    pinInput.value = '';
  }
  const errEl = el('reauthError');
  if (errEl) {
    errEl.textContent = '';
    errEl.classList.add('hidden');
  }
  if (pendingResolve) {
    const resolve = pendingResolve;
    pendingResolve = null;
    pendingCapture = null;
    resolve(false);
  }
}

export function initReauthDialog(config) {
  deps = config;

  el('reauthCancelBtn').addEventListener('click', () => {
    deps.closeModal('reauthModal');
    cancelPendingReauth();
  });

  el('reauthUsePasswordBtn')?.addEventListener('click', () => setReauthMode('password', { focus: true }));
  el('reauthUsePinBtn')?.addEventListener('click', () => {
    if (reauthCanUsePin) setReauthMode('pin', { focus: true });
  });

  el('reauthForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!deps || !pendingResolve) return;
    const request = pendingResolve;

    const pwInput = el('reauthPassword');
    const pinInput = el('reauthPin');
    const errEl = el('reauthError');
    const btn = el('reauthSubmitBtn');
    const isPin = reauthMode === 'pin';
    let pw = isPin ? '' : pwInput.value;
    let pin = isPin && pinInput ? pinInput.value : '';

    // Clear inputs after every attempt immediately.
    if (pwInput) pwInput.value = '';
    if (pinInput) pinInput.value = '';
    if (errEl) {
      errEl.classList.add('hidden');
      errEl.textContent = '';
    }
    if (btn) btn.disabled = true;

    try {
      const res = await deps.sendMessage(
        isPin
          ? { type: 'VAULT_VERIFY_PIN', pin }
          : { type: 'VAULT_VERIFY_PASSWORD', password: pw }
      );
      // Another request replaced this one while the credential was checked. Its reason was never shown.
      if (pendingResolve !== request) return;

      if (res?.locked) {
        pw = '';
        pin = '';
        deps.closeModal('reauthModal');
        cancelPendingReauth();
        deps.onLocked();
        return;
      }

      if (!res?.ok) {
        pw = '';
        pin = '';
        if (/unknown message type/i.test(res?.error || '')) {
          if (errEl) {
            errEl.textContent = 'Extension worker updated — reloading extension...';
            errEl.classList.remove('hidden');
          }
          if (typeof chrome?.runtime?.reload === 'function') {
            setTimeout(() => chrome.runtime.reload(), 400);
          }
          return;
        }
        if (isPin && res?.pinUnavailable) {
          reauthCanUsePin = false;
          setReauthMode('password', { focus: true });
        }
        if (errEl) {
          errEl.textContent = res?.error || (isPin ? 'Wrong PIN.' : 'Incorrect master password.');
          errEl.classList.remove('hidden');
        }
        const panel = el('reauthModal')?.querySelector('.dialog-panel');
        if (panel) deps.triggerShake(panel);
        if (!isPin || res?.pinUnavailable) pwInput?.focus();
        else pinInput?.focus();
        return;
      }

      if (typeof pendingCapture === 'function') {
        pendingCapture(isPin ? { pin } : pw);
      }
      pw = '';
      pin = '';
      const resolve = pendingResolve;
      pendingResolve = null;
      pendingCapture = null;
      deps.closeModal('reauthModal');
      resolve(true);
    } catch (err) {
      pw = '';
      pin = '';
      if (errEl) {
        errEl.textContent = err?.message || 'Verification failed.';
        errEl.classList.remove('hidden');
      }
      (isPin ? pinInput : pwInput)?.focus();
    } finally {
      pw = '';
      pin = '';
      if (btn) btn.disabled = false;
    }
  });
}

/**
 * Prompt the user to re-enter their master password or PIN (when allowPin is true and a PIN is ready),
 * unless fresh is false and the service worker's in-memory 60s verification window is still active.
 * @param {{ reason?: string, pinReason?: string, fresh?: boolean, allowPin?: boolean }} [options]
 * @param {((credential: string | { pin: string }) => void) | null} [onPassword] Receives the credential typed for this request only.
 * @returns {Promise<boolean>}
 */
export async function requireMasterPassword(
  { reason = '', pinReason = '', fresh = true, allowPin = false } = {},
  onPassword = null
) {
  if (!deps) {
    throw new Error('Re-authentication dialog is not initialized.');
  }

  let canPin = false;
  if (!fresh || allowPin) {
    try {
      const check = await deps.sendMessage({ type: 'VAULT_CHECK_REAUTH' });
      if (check?.locked) {
        deps.onLocked();
        return false;
      }
      if (!fresh && check?.ok && check.recentlyVerified) {
        return true;
      }
      canPin = Boolean(allowPin && check?.ok && check.pin?.ready);
    } catch {
      // Fall through to interactive prompt on IPC failure.
    }
  }

  if (pendingResolve) {
    cancelPendingReauth();
  }

  reauthCanUsePin = canPin;
  reauthReason = reason;
  reauthPinReason = pinReason;
  setReauthMode(canPin ? 'pin' : 'password');
  deps.openModal('reauthModal');

  return new Promise((resolve) => {
    pendingResolve = resolve;
    pendingCapture = onPassword;
  });
}

/**
 * Require re-authentication and pass the ephemeral password (or auth object for PIN/password)
 * into a single action callback, wiping references immediately when done.
 * @template T
 * @param {{ reason?: string, pinReason?: string, fresh?: boolean, allowPin?: boolean }} options
 * @param {(verifiedPassword: string | null, authPayload: { password?: string, pin?: string } | null) => Promise<T>} actionFn
 * @returns {Promise<{ verified: boolean, result?: T }>}
 */
export async function runWithMasterPassword(
  { reason = '', pinReason = '', fresh = true, allowPin = false } = {},
  actionFn
) {
  let ephemeralCredential = null;
  try {
    const ok = await requireMasterPassword({ reason, pinReason, fresh, allowPin }, (cred) => {
      ephemeralCredential = cred;
    });
    if (!ok) {
      ephemeralCredential = null;
      return { verified: false };
    }
    const cred = ephemeralCredential;
    ephemeralCredential = null;
    const isPin = Boolean(cred && typeof cred === 'object' && 'pin' in cred);
    const pw = isPin ? null : cred;
    const authPayload = isPin ? { pin: cred.pin } : (cred ? { password: cred } : null);
    const result = await actionFn(pw, authPayload);
    return { verified: true, result };
  } finally {
    ephemeralCredential = null;
  }
}
