/* Attendance records. Every write re-checks the signed-in user and the business rules,
 * and re-reads storage first so a second open tab cannot be overwritten with stale data. */
(function () {
  'use strict';
  const EA = window.EA;
  const Auth = window.EAAuth;
  const KEY = 'ea_attendance';
  const fail = (message) => ({ ok: false, message });

  function isValidRecord(r) {
    return Boolean(r) && typeof r === 'object' &&
      typeof r.employeeId === 'string' && EA.ID_RE.test(r.employeeId) &&
      EA.isValidISODate(r.date) &&
      EA.APP.statuses.includes(r.status) &&
      typeof r.note === 'string' && r.note.length <= 160 &&
      typeof r.markedAt === 'string' && !Number.isNaN(Date.parse(r.markedAt)) &&
      typeof r.markedBy === 'string' && EA.ID_RE.test(r.markedBy);
  }

  /** { ok:false } only when stored data exists but is unreadable; writes are blocked in that case. */
  function load() {
    let raw;
    try { raw = localStorage.getItem(KEY); } catch (error) { return { ok: false, records: [] }; }
    if (raw === null) return { ok: true, records: [] };
    let parsed;
    try { parsed = JSON.parse(raw); } catch (error) { return { ok: false, records: [] }; }
    if (!Array.isArray(parsed)) return { ok: false, records: [] };
    const seen = new Set();
    const records = parsed.filter((r) => {
      if (!isValidRecord(r)) return false;
      const key = r.employeeId + '|' + r.date;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
    return { ok: true, records };
  }

  function save(records) {
    try { localStorage.setItem(KEY, JSON.stringify(records)); return true; } catch (error) { return false; }
  }

  const byDateDesc = (a, b) => b.date.localeCompare(a.date);

  function summarize(records) {
    const counts = { Present: 0, 'Half Day': 0, Absent: 0 };
    records.forEach((r) => { counts[r.status] += 1; });
    return counts;
  }

  /** The signed-in person marks their own attendance for today — once. */
  function mark(status, note) {
    const session = Auth.current();
    if (!session || session.mustChange) return fail('Please sign in again.');
    if (!EA.APP.statuses.includes(status)) return fail('Choose Present, Half Day or Absent.');
    const cleanNote = EA.checkNote(note);
    if (!cleanNote.ok) return fail(cleanNote.error);
    const stored = load();
    if (!stored.ok) return fail('Saved attendance data could not be read. See the README for how to reset it.');
    const date = EA.todayISO();
    if (stored.records.some((r) => r.employeeId === session.user.id && r.date === date)) {
      return fail('Your attendance for today has already been submitted.');
    }
    const record = { employeeId: session.user.id, date, status, note: cleanNote.value, markedAt: new Date().toISOString(), markedBy: session.user.id };
    stored.records.push(record);
    return save(stored.records) ? { ok: true, record } : fail('Could not save in this browser.');
  }

  /** The signed-in person's own records, newest first. */
  function mine() {
    const session = Auth.current();
    if (!session) return [];
    return load().records.filter((r) => r.employeeId === session.user.id).sort(byDateDesc);
  }

  /** Admin: every active employee (plus inactive ones with a record that day) with their record. */
  function roster(date) {
    const users = Auth.listUsers();
    if (!EA.isValidISODate(date)) return [];
    const onDate = new Map(load().records.filter((r) => r.date === date).map((r) => [r.employeeId, r]));
    return users
      .filter((u) => u.status === 'Active' || onDate.has(u.id))
      .map((user) => ({ user, record: onDate.get(user.id) || null }))
      .sort((a, b) => a.user.name.localeCompare(b.user.name));
  }

  /** Admin: mark or correct anyone's status for a past or current date. */
  function setStatus(employeeId, date, status, note) {
    const session = Auth.current();
    if (!session || session.mustChange || session.user.role !== 'admin') return fail('You are not authorized to do that.');
    if (!EA.isValidISODate(date) || date > EA.todayISO()) return fail('Choose a valid date that is not in the future.');
    if (!EA.APP.statuses.includes(status)) return fail('Choose Present, Half Day or Absent.');
    if (!Auth.listUsers().some((u) => u.id === employeeId)) return fail('Employee not found.');
    const stored = load();
    if (!stored.ok) return fail('Saved attendance data could not be read. See the README for how to reset it.');
    const now = new Date().toISOString();
    const existing = stored.records.find((r) => r.employeeId === employeeId && r.date === date);
    let record;
    if (existing) {
      existing.status = status;
      if (typeof note === 'string') {
        const clean = EA.checkNote(note);
        if (!clean.ok) return fail(clean.error);
        existing.note = clean.value;
      }
      existing.editedBy = session.user.id;
      existing.editedAt = now;
      record = existing;
    } else {
      record = { employeeId, date, status, note: '', markedAt: now, markedBy: session.user.id };
      stored.records.push(record);
    }
    return save(stored.records) ? { ok: true, record } : fail('Could not save in this browser.');
  }

  window.EAData = { mark, mine, roster, setStatus, summarize, load };
}());
