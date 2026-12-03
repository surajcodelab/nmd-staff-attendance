/* Sign-in page: login form, first-run administrator setup, and "cannot start" states. */
(function () {
  'use strict';
  const EA = window.EA;
  const Auth = window.EAAuth;
  const { $, checkId, checkLoginPassword, setFieldError, clearFieldErrors } = EA;

  if (Auth.redirectIfSignedIn()) return;

  const panels = { login: $('#login-panel'), setup: $('#setup-panel'), problem: $('#problem-panel') };
  function show(name, problemText) {
    Object.entries(panels).forEach(([key, panel]) => { panel.hidden = key !== name; });
    if (problemText) $('#problem-text').textContent = problemText;
  }

  const notice = Auth.consumeNotice();
  if (notice) {
    const box = $('#notice');
    box.textContent = notice;
    box.hidden = false;
  }
  EA.bindPasswordToggles();

  const appState = Auth.state();
  if (!Auth.cryptoAvailable()) {
    show('problem', 'Secure sign-in needs HTTPS or localhost. Open this app with VS Code Live Server (or another local web server) instead of double-clicking the file.');
  } else if (appState === 'unavailable') {
    show('problem', 'This browser is blocking local storage (private mode or a privacy setting), so the app cannot run.');
  } else if (appState === 'corrupt') {
    show('problem', 'Saved app data could not be read. See the README section "Reset the app" to start again.');
  } else if (appState === 'setup') {
    show('setup');
    initSetup();
  } else {
    show('login');
    initLogin();
  }

  function initLogin() {
    const form = $('#login-form');
    const idInput = $('#login-id');
    const passwordInput = $('#login-password');
    const submit = $('#login-submit');
    const message = $('#login-message');
    EA.bindCapsLock(passwordInput, $('#caps-hint'));
    let busy = false;
    let lockTimer = null;
    let lockedUntil = 0;
    let lockedId = '';

    function releaseLock() {
      window.clearInterval(lockTimer);
      lockedUntil = 0;
      lockedId = '';
      message.textContent = '';
      submit.disabled = busy;
    }

    // The lock belongs to one Employee ID. Keep the form disabled only while that ID is in the field,
    // so one person's failed attempts never block a colleague on the same computer.
    function applyLock(ms, id) {
      window.clearInterval(lockTimer);
      lockedUntil = Date.now() + ms;
      lockedId = id;
      const tick = () => {
        const left = lockedUntil - Date.now();
        if (left <= 0) { releaseLock(); return; }
        message.textContent = Auth.lockMessage(left);
        submit.disabled = true;
      };
      tick();
      lockTimer = window.setInterval(tick, 1000);
    }

    idInput.addEventListener('input', () => {
      if (lockedUntil && EA.normalizeId(idInput.value) !== lockedId) releaseLock();
    });

    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (busy || (lockedUntil > Date.now() && EA.normalizeId(idInput.value) === lockedId)) return;
      clearFieldErrors(form);
      message.textContent = '';

      const idResult = checkId(idInput.value);
      const passwordResult = checkLoginPassword(passwordInput.value);
      if (idResult.ok) idInput.value = idResult.value; else setFieldError(idInput, idResult.error);
      if (!passwordResult.ok) setFieldError(passwordInput, passwordResult.error);
      if (!idResult.ok || !passwordResult.ok) {
        (idResult.ok ? passwordInput : idInput).focus();
        return;
      }

      busy = true;
      submit.disabled = true;
      submit.textContent = 'Checking…';
      submit.setAttribute('aria-busy', 'true');
      try {
        const result = await Auth.login(idResult.value, passwordResult.value);
        if (result.ok) {
          window.location.replace(result.mustChange ? 'password.html' : Auth.homeFor(result.user));
          return;
        }
        passwordInput.value = '';
        if (result.reason === 'invalid') {
          setFieldError(result.field === 'id' ? idInput : passwordInput, result.message);
        } else if (result.reason === 'locked') {
          applyLock(result.retryMs, idResult.value);
        } else {
          const left = result.attemptsLeft;
          message.textContent = result.message + (result.reason === 'bad' && left > 0 && left <= 3
            ? ' ' + left + ' attempt' + (left === 1 ? '' : 's') + ' left before a temporary lock.' : '');
        }
        passwordInput.focus();
      } catch (error) {
        message.textContent = error.message || 'Sign-in could not be completed. Try again.';
      } finally {
        busy = false;
        submit.textContent = 'Sign in';
        submit.removeAttribute('aria-busy');
        submit.disabled = lockedUntil > Date.now();
      }
    });
  }

  function initSetup() {
    const form = $('#setup-form');
    const idInput = $('#setup-id');
    const nameInput = $('#setup-name');
    const passwordInput = $('#setup-password');
    const confirmInput = $('#setup-confirm');
    const submit = $('#setup-submit');
    const message = $('#setup-message');
    const fields = { id: idInput, name: nameInput, password: passwordInput, confirm: confirmInput };
    const renderChecklist = EA.bindChecklist(passwordInput, $('#setup-checklist'), () => ({ id: EA.normalizeId(idInput.value), name: nameInput.value }));
    idInput.addEventListener('input', renderChecklist);
    nameInput.addEventListener('input', renderChecklist);
    let busy = false;

    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (busy) return;
      clearFieldErrors(form);
      message.textContent = '';
      busy = true;
      submit.disabled = true;
      submit.textContent = 'Creating…';
      try {
        const result = await Auth.setupAdmin({ id: idInput.value, name: nameInput.value, password: passwordInput.value, confirm: confirmInput.value });
        if (result.ok) {
          Auth.setNotice('Administrator account created. Sign in to continue.');
          window.location.reload();
          return;
        }
        if (result.field && fields[result.field]) {
          setFieldError(fields[result.field], result.message);
          fields[result.field].focus();
        } else {
          message.textContent = result.message;
        }
      } catch (error) {
        message.textContent = error.message || 'Setup could not be completed. Try again.';
      } finally {
        busy = false;
        submit.disabled = false;
        submit.textContent = 'Create account';
      }
    });
  }
}());
