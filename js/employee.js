/* "My attendance": mark today once, see this month's totals and your history. */
(function () {
  'use strict';
  const EA = window.EA;
  const Auth = window.EAAuth;
  const Data = window.EAData;
  const { $, h } = EA;

  const user = Auth.guard({ roles: ['employee', 'admin'] });
  if (!user) return;
  EA.renderTopbar(user, 'employee');
  const notice = Auth.consumeNotice();
  if (notice) EA.toast(notice);

  const today = EA.todayISO();
  $('#today-label').textContent = EA.formatDate(today, { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' });
  $('#greeting').textContent = 'Hello, ' + user.name.split(' ')[0];
  $('#office-hours').textContent = 'Office hours ' + EA.APP.officeHours + ' · Weekly off ' + EA.APP.weeklyOff;

  const form = $('#attendance-form');
  const noteInput = $('#note');
  const noteCount = $('#note-count');
  const statusError = $('#status-error');

  noteInput.addEventListener('input', () => { noteCount.textContent = noteInput.value.length + ' / 160'; });

  form.addEventListener('submit', (event) => {
    event.preventDefault();
    statusError.textContent = '';
    EA.setFieldError(noteInput, '');
    const chosen = form.querySelector('input[name="status"]:checked');
    if (!chosen) { statusError.textContent = 'Choose Present, Half Day or Absent.'; return; }
    const note = EA.checkNote(noteInput.value);
    if (!note.ok) { EA.setFieldError(noteInput, note.error); noteInput.focus(); return; }
    const result = Data.mark(chosen.value, note.value);
    if (!result.ok) {
      EA.toast(result.message, true);
      refresh();
      return;
    }
    EA.toast('Attendance submitted. Thank you!');
    form.reset();
    noteCount.textContent = '0 / 160';
    refresh();
  });

  function renderToday(records) {
    const record = records.find((r) => r.date === today);
    const done = $('#today-done');
    done.hidden = !record;
    form.hidden = Boolean(record);
    if (!record) return;
    done.replaceChildren(
      h('div', { class: 'today-status' }, EA.badge(record.status), h('span', null, 'Submitted at ' + EA.formatTime(record.markedAt))),
      record.note ? h('p', null, h('b', null, 'Note: '), record.note) : null,
      h('p', { class: 'muted small' }, 'Attendance is submitted once per day. Ask HR if it needs to be corrected.'));
  }

  function renderMonth(records) {
    const counts = Data.summarize(records.filter((r) => r.date.slice(0, 7) === today.slice(0, 7)));
    $('#m-present').textContent = counts.Present;
    $('#m-half').textContent = counts['Half Day'];
    $('#m-absent').textContent = counts.Absent;
  }

  function renderHistory(records) {
    $('#history-body').replaceChildren(...records.map((r) => h('tr', null,
      h('td', null, EA.formatDate(r.date)),
      h('td', null, EA.formatDate(r.date, { weekday: 'long' })),
      h('td', null, EA.badge(r.status)),
      h('td', null, EA.formatTime(r.markedAt)),
      h('td', null, EA.sourceLabel(r)),
      h('td', { class: 'cell-note' }, r.note || '—'))));
    $('#history-table').hidden = records.length === 0;
    $('#history-empty').hidden = records.length > 0;
  }

  function refresh() {
    const records = Data.mine();
    renderToday(records);
    renderMonth(records);
    renderHistory(records);
  }

  refresh();
}());
