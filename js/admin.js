/* Admin dashboard: daily roster (mark / correct attendance) and staff accounts. */
(function () {
  'use strict';
  const EA = window.EA;
  const Auth = window.EAAuth;
  const Data = window.EAData;
  const { $, h } = EA;

  const me = Auth.guard({ roles: ['admin'] });
  if (!me) return;
  EA.renderTopbar(me, 'admin');
  const notice = Auth.consumeNotice();
  if (notice) EA.toast(notice);

  const today = EA.todayISO();
  const dateInput = $('#roster-date');
  const search = $('#roster-search');
  const rosterBody = $('#roster-body');
  const rosterEmpty = $('#roster-empty');
  const staffBody = $('#staff-body');
  const addForm = $('#add-form');
  const tempBox = $('#temp-box');
  dateInput.max = today;
  dateInput.value = today;

  /** Writes re-check the session; if it ended, go back to sign-in. */
  function handleError(error) {
    if (/not authorized/i.test(error.message)) {
      Auth.setNotice('Your session has ended. Please sign in again.');
      window.location.replace('index.html');
    } else {
      EA.toast(error.message, true);
    }
    return null;
  }

  function run(fn) {
    try { return fn(); } catch (error) { return handleError(error); }
  }

  /* ---------- roster ---------- */
  function rosterRow({ user, record }, date, names) {
    const select = h('select', { 'aria-label': 'Set status for ' + user.name },
      h('option', { value: '' }, record ? 'Change…' : 'Select…'),
      EA.APP.statuses.map((status) => h('option', { value: status }, status)));
    const save = h('button', { class: 'button button-small', type: 'button', disabled: true }, 'Save');
    select.addEventListener('change', () => {
      save.disabled = !select.value || Boolean(record && record.status === select.value);
    });
    save.addEventListener('click', () => {
      const result = run(() => Data.setStatus(user.id, date, select.value));
      if (!result) return;
      if (!result.ok) { EA.toast(result.message, true); return; }
      EA.toast(user.name + ' marked ' + select.value + '.');
      renderRoster();
    });
    return h('tr', null,
      h('td', null, h('div', { class: 'person' },
        h('span', { class: 'avatar', 'aria-hidden': 'true' }, EA.initials(user.name)),
        h('span', null, h('b', null, user.name), h('small', null, user.id + (user.department ? ' · ' + user.department : '') + (user.status === 'Inactive' ? ' · Inactive' : ''))))),
      h('td', null, EA.badge(record ? record.status : null)),
      h('td', null, record ? EA.formatTime(record.markedAt) : '—'),
      h('td', null, record ? EA.sourceLabel(record, (id) => names.get(id) || id) : '—'),
      h('td', { class: 'cell-note' }, record && record.note ? record.note : '—'),
      h('td', null, h('div', { class: 'row-action' }, select, save)));
  }

  function renderRoster() {
    EA.setFieldError(dateInput, '');
    const date = dateInput.value;
    if (!EA.isValidISODate(date) || date > today) {
      EA.setFieldError(dateInput, 'Choose a valid date that is not in the future.');
      return;
    }
    const rows = run(() => Data.roster(date));
    const users = run(() => Auth.listUsers());
    if (!rows || !users) return;
    const names = new Map(users.map((u) => [u.id, u.name]));

    const active = rows.filter((r) => r.user.status === 'Active');
    const counts = Data.summarize(rows.filter((r) => r.record).map((r) => r.record));
    $('#s-staff').textContent = active.length;
    $('#s-present').textContent = counts.Present;
    $('#s-half').textContent = counts['Half Day'];
    $('#s-absent').textContent = counts.Absent;
    $('#s-missing').textContent = active.filter((r) => !r.record).length;
    $('#roster-subtitle').textContent = EA.formatDate(date, { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' });

    const query = search.value.trim().toLowerCase();
    const visible = rows.filter(({ user }) => !query || (user.name + ' ' + user.id + ' ' + user.department).toLowerCase().includes(query));
    rosterBody.replaceChildren(...visible.map((row) => rosterRow(row, date, names)));
    $('#roster-table').hidden = visible.length === 0;
    rosterEmpty.hidden = visible.length > 0;
    rosterEmpty.textContent = rows.length ? 'No staff match your search.' : 'No staff yet. Add employees below.';
  }

  dateInput.addEventListener('change', renderRoster);
  search.addEventListener('input', renderRoster);

  /* ---------- staff ---------- */
  function hideTemp() {
    tempBox.replaceChildren();
    tempBox.hidden = true;
  }

  function showTemp(user, password, title) {
    const copy = h('button', { class: 'button button-small', type: 'button' }, 'Copy');
    copy.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(password);
        EA.toast('Copied.');
      } catch (error) {
        EA.toast('Copy failed. Select the password and copy it manually.', true);
      }
    });
    tempBox.replaceChildren(
      h('b', null, title + ' for ' + user.name + ' (' + user.id + ')'),
      h('p', null, 'Share this temporary password privately. It is shown only once, and ' + user.name.split(' ')[0] + ' must choose a new one at first sign-in.'),
      h('div', { class: 'temp-row' },
        h('code', { class: 'temp-password' }, password),
        copy,
        h('button', { class: 'button button-secondary button-small', type: 'button', onclick: hideTemp }, 'Dismiss')));
    tempBox.hidden = false;
    tempBox.scrollIntoView({ block: 'nearest' });
  }

  async function resetPassword(user) {
    if (!window.confirm('Reset the password for ' + user.name + ' (' + user.id + ')? Their current password stops working immediately.')) return;
    let result;
    try { result = await Auth.resetPassword(user.id); } catch (error) { handleError(error); return; }
    if (!result.ok) { EA.toast(result.message, true); return; }
    showTemp(user, result.tempPassword, 'Password reset');
    renderStaff();
  }

  function toggleStatus(user) {
    const next = user.status === 'Active' ? 'Inactive' : 'Active';
    if (next === 'Inactive' && !window.confirm('Deactivate ' + user.name + ' (' + user.id + ')? They will be signed out and unable to sign in.')) return;
    const result = run(() => Auth.setUserStatus(user.id, next));
    if (!result) return;
    if (!result.ok) { EA.toast(result.message, true); return; }
    EA.toast(user.name + ' is now ' + next.toLowerCase() + '.');
    renderStaff();
    renderRoster();
  }

  function staffRow(user) {
    const actions = user.id === me.id
      ? h('span', { class: 'muted small' }, 'You')
      : h('div', { class: 'row-action' },
        h('button', { class: 'button button-secondary button-small', type: 'button', onclick: () => resetPassword(user) }, 'Reset password'),
        h('button', { class: 'button button-secondary button-small', type: 'button', onclick: () => toggleStatus(user) }, user.status === 'Active' ? 'Deactivate' : 'Activate'));
    return h('tr', null,
      h('td', null, user.id),
      h('td', null, user.name),
      h('td', null, user.department || '—'),
      h('td', null, user.role === 'admin' ? 'Admin' : 'Employee'),
      h('td', null,
        h('span', { class: 'badge ' + (user.status === 'Active' ? 'badge-present' : 'badge-none') }, user.status),
        user.status === 'Active' && user.mustChange ? h('span', { class: 'badge badge-half spaced' }, 'Temporary password') : null),
      h('td', null, actions));
  }

  function renderStaff() {
    const users = run(() => Auth.listUsers());
    if (!users) return;
    staffBody.replaceChildren(...users.slice().sort((a, b) => a.name.localeCompare(b.name)).map(staffRow));
  }

  const addFields = { id: $('#new-id'), name: $('#new-name'), department: $('#new-department'), role: $('#new-role') };
  let adding = false;
  addForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (adding) return;
    EA.clearFieldErrors(addForm);
    const button = addForm.querySelector('button[type="submit"]');
    adding = true;
    button.disabled = true;
    try {
      let result;
      try {
        result = await Auth.createUser({ id: addFields.id.value, name: addFields.name.value, department: addFields.department.value, role: addFields.role.value });
      } catch (error) { handleError(error); return; }
      if (!result.ok) {
        const field = addFields[result.field];
        if (field) { EA.setFieldError(field, result.message); field.focus(); } else { EA.toast(result.message, true); }
        return;
      }
      addForm.reset();
      showTemp(result.user, result.tempPassword, 'Account created');
      renderStaff();
      renderRoster();
    } finally {
      adding = false;
      button.disabled = false;
    }
  });

  renderRoster();
  renderStaff();
}());
