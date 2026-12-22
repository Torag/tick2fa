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

const el = (id) => document.getElementById(id);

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

  el('reauthForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!deps || !pendingResolve) return;
    const request = pendingResolve;

    const pwInput = el('reauthPassword');
    const errEl = el('reauthError');
    const btn = el('reauthSubmitBtn');
    let pw = pwInput.value;

    // Clear the password input after every attempt immediately.
    if (pwInput) pwInput.value = '';
    if (errEl) {
      errEl.classList.add('hidden');
      errEl.textContent = '';
    }
    if (btn) btn.disabled = true;

    try {
      const res = await deps.sendMessage({
        type: 'VAULT_VERIFY_PASSWORD',
        password: pw,
      });
      // Another request replaced this one while the password was checked. Its reason was never shown.
      if (pendingResolve !== request) return;

      if (res?.locked) {
        pw = '';
        deps.closeModal('reauthModal');
        cancelPendingReauth();
        deps.onLocked();
        return;
      }

      if (!res?.ok) {
        pw = '';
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
        if (errEl) {
          errEl.textContent = res?.error || 'Incorrect master password.';
          errEl.classList.remove('hidden');
        }
        const panel = el('reauthModal')?.querySelector('.dialog-panel');
        if (panel) deps.triggerShake(panel);
        pwInput?.focus();
        return;
      }

      if (typeof pendingCapture === 'function') {
        pendingCapture(pw);
      }
      pw = '';
      const resolve = pendingResolve;
      pendingResolve = null;
      pendingCapture = null;
      deps.closeModal('reauthModal');
      resolve(true);
    } catch (err) {
      pw = '';
      if (errEl) {
        errEl.textContent = err?.message || 'Verification failed.';
        errEl.classList.remove('hidden');
      }
      pwInput?.focus();
    } finally {
      pw = '';
      if (btn) btn.disabled = false;
    }
  });
}

/**
 * Prompt the user to re-enter their master password (unless fresh is false and
 * the service worker's in-memory 60s verification window is still active).
 * @param {{ reason?: string, fresh?: boolean }} [options]
 * @param {((password: string) => void) | null} [onPassword] Receives the password typed for this request only.
 * @returns {Promise<boolean>}
 */
export async function requireMasterPassword({ reason = '', fresh = true } = {}, onPassword = null) {
  if (!deps) {
    throw new Error('Re-authentication dialog is not initialized.');
  }

  if (!fresh) {
    try {
      const check = await deps.sendMessage({ type: 'VAULT_CHECK_REAUTH' });
      if (check?.locked) {
        deps.onLocked();
        return false;
      }
      if (check?.ok && check.recentlyVerified) {
        return true;
      }
    } catch {
      // Fall through to interactive prompt on IPC failure.
    }
  }

  if (pendingResolve) {
    cancelPendingReauth();
  }

  const msgEl = el('reauthMessage');
  if (msgEl) {
    msgEl.textContent = reason || 'Re-enter your master password to continue.';
  }
  const pwInput = el('reauthPassword');
  if (pwInput) {
    pwInput.value = '';
    resetPasswordToggle(pwInput, 'password');
  }
  const errEl = el('reauthError');
  if (errEl) {
    errEl.textContent = '';
    errEl.classList.add('hidden');
  }
  deps.openModal('reauthModal');

  return new Promise((resolve) => {
    pendingResolve = resolve;
    pendingCapture = onPassword;
  });
}

/**
 * Require master password verification and pass the ephemeral password (or null
 * when using an allowed recent-verification window) into a single action callback,
 * wiping the reference immediately when done.
 * @template T
 * @param {{ reason?: string, fresh?: boolean }} options
 * @param {(verifiedPassword: string | null) => Promise<T>} actionFn
 * @returns {Promise<{ verified: boolean, result?: T }>}
 */
export async function runWithMasterPassword(
  { reason = '', fresh = true } = {},
  actionFn
) {
  let ephemeralPassword = null;
  try {
    const ok = await requireMasterPassword({ reason, fresh }, (pw) => {
      ephemeralPassword = pw;
    });
    if (!ok) {
      ephemeralPassword = null;
      return { verified: false };
    }
    const pw = ephemeralPassword;
    ephemeralPassword = null;
    const result = await actionFn(pw);
    return { verified: true, result };
  } finally {
    ephemeralPassword = null;
  }
}
