/* Change password. Also the only page a user with a temporary password can reach. */
(function () {
  'use strict';
  const EA = window.EA;
  const Auth = window.EAAuth;
  const { $ } = EA;

  const user = Auth.guard({ allowMustChange: true });
  if (!user) return;
  const session = Auth.current();
  const forced = Boolean(session && session.mustChange);
  EA.renderTopbar(user, 'password', { minimal: forced });
  $('#must-change').hidden = !forced;
  $('#cancel-link').hidden = forced;
  $('#cancel-link').setAttribute('href', Auth.homeFor(user));

  const form = $('#password-form');
  const currentInput = $('#current-password');
  const newInput = $('#new-password');
  const confirmInput = $('#confirm-password');
  const submit = $('#password-submit');
  const message = $('#password-message');
  const fields = { current: currentInput, next: newInput, confirm: confirmInput };

  EA.bindPasswordToggles();
  EA.bindCapsLock(currentInput, $('#caps-hint'));
  EA.bindChecklist(newInput, $('#password-checklist'), () => ({ id: user.id, name: user.name }));

  let busy = false;
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (busy) return;
    EA.clearFieldErrors(form);
    message.textContent = '';
    busy = true;
    submit.disabled = true;
    submit.textContent = 'Saving…';
    try {
      const result = await Auth.changePassword({ current: currentInput.value, next: newInput.value, confirm: confirmInput.value });
      if (result.ok) {
        Auth.setNotice('Password updated. Other devices were signed out.');
        window.location.replace(Auth.homeFor(user));
        return;
      }
      if (result.field && fields[result.field]) {
        EA.setFieldError(fields[result.field], result.message);
        fields[result.field].focus();
        if (result.field === 'current') currentInput.value = '';
      } else {
        message.textContent = result.message;
      }
    } catch (error) {
      if (/not authorized/i.test(error.message)) {
        Auth.setNotice('Your session has ended. Please sign in again.');
        window.location.replace('index.html');
        return;
      }
      message.textContent = error.message || 'Password could not be changed. Try again.';
    } finally {
      busy = false;
      submit.disabled = false;
      submit.textContent = 'Save new password';
    }
  });
}());
