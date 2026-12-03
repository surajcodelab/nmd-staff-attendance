/* Sign-in, sessions, lockout and account management.
 *
 * IMPORTANT: this app has no server. Everything lives in this browser's
 * localStorage, so these checks stop casual misuse on a shared PC but cannot
 * stop someone who opens developer tools. See SECURITY_REVIEW.md. */
(function () {
  'use strict';
  const EA = window.EA;

  const KEYS = Object.freeze({ users: 'ea_users', sessions: 'ea_sessions', locks: 'ea_locks', token: 'ea_token', notice: 'ea_notice' });
  const ITERATIONS = 600000;            // PBKDF2-HMAC-SHA256 (OWASP 2023 guidance)
  const IDLE_MS = 15 * 60 * 1000;       // sign out after 15 minutes without activity
  const ABSOLUTE_MS = 8 * 60 * 60 * 1000; // and never keep a session longer than 8 hours
  const FREE_ATTEMPTS = 5;              // failed attempts per ID before a temporary lock
  const MAX_LOCK_MINUTES = 30;
  const DEVICE_LIMIT = 15;              // failed attempts across all IDs ...
  const DEVICE_WINDOW_MS = 10 * 60 * 1000; // ... within this window lock the whole form
  const MAX_LOCK_ENTRIES = 200;
  const ROLES = ['admin', 'employee'];
  const GENERIC_FAILURE = 'Employee ID or password is incorrect, or the account is inactive.';
  const DUMMY_SALT = new Uint8Array(16);
  const DUMMY_HASH = '0'.repeat(64);
  const HEX32 = /^[0-9a-f]{32}$/;
  const HEX64 = /^[0-9a-f]{64}$/;

  /* ---------- storage ---------- */
  function readJSON(key) {
    let raw;
    try { raw = localStorage.getItem(key); } catch (error) { return { status: 'unavailable' }; }
    if (raw === null) return { status: 'missing' };
    try { return { status: 'ok', value: JSON.parse(raw) }; } catch (error) { return { status: 'corrupt' }; }
  }

  function writeJSON(key, value) {
    try { localStorage.setItem(key, JSON.stringify(value)); return true; } catch (error) { return false; }
  }

  function tabGet(key) { try { return sessionStorage.getItem(key); } catch (error) { return null; } }
  function tabSet(key, value) { try { sessionStorage.setItem(key, value); } catch (error) { /* ignore */ } }
  function tabRemove(key) { try { sessionStorage.removeItem(key); } catch (error) { /* ignore */ } }

  function setNotice(message) { tabSet(KEYS.notice, message); }
  function consumeNotice() { const notice = tabGet(KEYS.notice); tabRemove(KEYS.notice); return notice; }

  /* ---------- crypto ---------- */
  const toHex = (buffer) => Array.from(new Uint8Array(buffer), (b) => b.toString(16).padStart(2, '0')).join('');
  const fromHex = (hex) => Uint8Array.from(hex.match(/../g), (pair) => parseInt(pair, 16));
  const randomBytes = (n) => window.crypto.getRandomValues(new Uint8Array(n));
  const randomHex = (n) => toHex(randomBytes(n));

  function cryptoAvailable() {
    return Boolean(window.crypto && window.crypto.subtle && window.crypto.getRandomValues);
  }

  async function pbkdf2(password, salt, iterations) {
    if (!cryptoAvailable()) throw new Error('Secure sign-in needs HTTPS or localhost. Open the app with Live Server or a local web server.');
    const key = await window.crypto.subtle.importKey('raw', new TextEncoder().encode(String(password).normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
    const bits = await window.crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, key, 256);
    return toHex(bits);
  }

  function timingSafeEqual(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i += 1) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    return diff === 0;
  }

  /** 12 random characters without look-alikes (no 0/O, 1/l/I). */
  function generateTempPassword() {
    const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
    const limit = 256 - (256 % alphabet.length);
    for (;;) {
      let out = '';
      while (out.length < 12) {
        const [byte] = randomBytes(1);
        if (byte < limit) out += alphabet[byte % alphabet.length];
      }
      if (/[A-Za-z]/.test(out) && /\d/.test(out)) return out;
    }
  }

  /* ---------- users ---------- */
  function isValidUser(u) {
    return Boolean(u) && typeof u === 'object' &&
      typeof u.id === 'string' && EA.ID_RE.test(u.id) &&
      typeof u.name === 'string' && u.name.length > 0 && u.name.length <= 60 &&
      typeof u.department === 'string' && u.department.length <= 40 &&
      ROLES.includes(u.role) && ['Active', 'Inactive'].includes(u.status) &&
      typeof u.salt === 'string' && HEX32.test(u.salt) &&
      typeof u.hash === 'string' && HEX64.test(u.hash) &&
      Number.isInteger(u.iterations) && u.iterations >= 100000 && u.iterations <= 5000000 &&
      typeof u.mustChange === 'boolean';
  }

  /** state: unavailable | setup | corrupt | ready */
  function loadUsers() {
    const result = readJSON(KEYS.users);
    if (result.status === 'unavailable') return { state: 'unavailable', users: [] };
    if (result.status === 'missing') return { state: 'setup', users: [] };
    if (result.status === 'corrupt' || !Array.isArray(result.value)) return { state: 'corrupt', users: [] };
    if (result.value.length === 0) return { state: 'setup', users: [] };
    const seen = new Set();
    const users = result.value.filter((u) => isValidUser(u) && !seen.has(u.id) && seen.add(u.id));
    return users.length ? { state: 'ready', users } : { state: 'corrupt', users: [] };
  }

  const state = () => loadUsers().state;

  function publicUser(u) {
    return { id: u.id, name: u.name, department: u.department, role: u.role, status: u.status, mustChange: u.mustChange };
  }

  const homeFor = (user) => (user.role === 'admin' ? 'admin.html' : 'employee.html');

  /* ---------- lockout (persisted, so a page reload does not reset it) ---------- */
  function loadLocks() {
    const result = readJSON(KEYS.locks);
    const value = result.status === 'ok' && result.value && typeof result.value === 'object' && !Array.isArray(result.value) ? result.value : {};
    return { ids: value.ids && typeof value.ids === 'object' ? value.ids : {}, device: Array.isArray(value.device) ? value.device.filter(Number.isFinite) : [] };
  }

  function saveLocks(locks) {
    const keys = Object.keys(locks.ids);
    if (keys.length > MAX_LOCK_ENTRIES) {
      keys.sort((a, b) => (locks.ids[a].last || 0) - (locks.ids[b].last || 0))
        .slice(0, keys.length - MAX_LOCK_ENTRIES)
        .forEach((key) => { delete locks.ids[key]; });
    }
    writeJSON(KEYS.locks, locks);
  }

  /** Same rules for any ID string, real or not, so locks reveal nothing about which IDs exist. */
  function lockStatus(id) {
    const now = Date.now();
    const locks = loadLocks();
    let until = 0;
    const entry = locks.ids[id];
    if (entry && Number.isFinite(entry.until) && entry.until > now) until = entry.until;
    const recent = locks.device.filter((t) => now - t < DEVICE_WINDOW_MS);
    if (recent.length >= DEVICE_LIMIT) until = Math.max(until, recent[recent.length - DEVICE_LIMIT] + DEVICE_WINDOW_MS);
    return until > now ? { locked: true, remaining: until - now } : { locked: false, remaining: 0 };
  }

  function recordFailure(id) {
    const now = Date.now();
    const locks = loadLocks();
    let entry = locks.ids[id];
    if (!entry || now - (entry.last || 0) > 24 * 60 * 60 * 1000) entry = { count: 0, last: 0, until: 0 };
    entry.count += 1;
    entry.last = now;
    if (entry.count >= FREE_ATTEMPTS) {
      entry.until = now + Math.min(MAX_LOCK_MINUTES, 2 ** (entry.count - FREE_ATTEMPTS)) * 60000;
    }
    locks.ids[id] = entry;
    locks.device = locks.device.filter((t) => now - t < DEVICE_WINDOW_MS).concat(now);
    saveLocks(locks);
    return { attemptsLeft: Math.max(0, FREE_ATTEMPTS - entry.count), ...lockStatus(id) };
  }

  function clearFailures(id) {
    const locks = loadLocks();
    delete locks.ids[id];
    saveLocks(locks);
  }

  const lockMessage = (remaining) => 'Too many failed attempts. Try again in ' + EA.formatCountdown(remaining) + '.';

  /* ---------- sessions ---------- */
  function loadSessions() {
    const result = readJSON(KEYS.sessions);
    return result.status === 'ok' && result.value && typeof result.value === 'object' && !Array.isArray(result.value) ? result.value : {};
  }

  const sessionExpired = (s, now) => !s || typeof s.userId !== 'string' || !Number.isFinite(s.lastActive) || !Number.isFinite(s.issuedAt) ||
    now - s.lastActive > IDLE_MS || now - s.issuedAt > ABSOLUTE_MS;

  function saveSessions(sessions) {
    const now = Date.now();
    Object.keys(sessions).forEach((token) => { if (sessionExpired(sessions[token], now)) delete sessions[token]; });
    writeJSON(KEYS.sessions, sessions);
  }

  function startSession(user) {
    const token = randomHex(32);
    const now = Date.now();
    const sessions = loadSessions();
    sessions[token] = { userId: user.id, issuedAt: now, lastActive: now };
    saveSessions(sessions);
    tabSet(KEYS.token, token);
  }

  function endSession(token) {
    if (token) {
      const sessions = loadSessions();
      delete sessions[token];
      saveSessions(sessions);
    }
    tabRemove(KEYS.token);
  }

  function invalidateUserSessions(userId, exceptToken) {
    const sessions = loadSessions();
    Object.keys(sessions).forEach((token) => { if (sessions[token] && sessions[token].userId === userId && token !== exceptToken) delete sessions[token]; });
    saveSessions(sessions);
  }

  /** Returns { token, user, mustChange } for a valid, unexpired session of an active account, else null. */
  function current() {
    const token = tabGet(KEYS.token);
    if (!token || !HEX64.test(token)) return null;
    const session = loadSessions()[token];
    if (sessionExpired(session, Date.now())) { endSession(token); return null; }
    const record = loadUsers().users.find((u) => u.id === session.userId);
    if (!record || record.status !== 'Active') { endSession(token); return null; }
    return { token, user: publicUser(record), mustChange: record.mustChange };
  }

  function touch(token) {
    const sessions = loadSessions();
    if (sessions[token] && !sessionExpired(sessions[token], Date.now())) {
      sessions[token].lastActive = Date.now();
      saveSessions(sessions);
    }
  }

  function watchSession(token) {
    let lastBump = Date.now();
    const bump = () => { const now = Date.now(); if (now - lastBump > 30000) { lastBump = now; touch(token); } };
    ['click', 'keydown', 'pointerdown', 'touchstart'].forEach((name) => document.addEventListener(name, bump, { passive: true }));
    window.setInterval(() => {
      if (!current()) { setNotice('Your session has ended. Please sign in again.'); window.location.replace('index.html'); }
    }, 15000);
    window.addEventListener('pageshow', (event) => { if (event.persisted) window.location.reload(); });
  }

  /** Call first on every protected page. Returns the user, or null after redirecting. */
  function guard(options = {}) {
    const session = current();
    if (!session) {
      setNotice('Please sign in to continue.');
      window.location.replace('index.html');
      return null;
    }
    if (session.mustChange && !options.allowMustChange) { window.location.replace('password.html'); return null; }
    if (options.roles && !options.roles.includes(session.user.role)) {
      setNotice('You do not have access to that page.');
      window.location.replace(homeFor(session.user));
      return null;
    }
    document.documentElement.classList.remove('auth-pending');
    touch(session.token);
    watchSession(session.token);
    return session.user;
  }

  /** Index page: skip the form when already signed in. */
  function redirectIfSignedIn() {
    const session = current();
    if (!session) return false;
    window.location.replace(session.mustChange ? 'password.html' : homeFor(session.user));
    return true;
  }

  function logout() {
    endSession(tabGet(KEYS.token));
    setNotice('You have signed out.');
    window.location.replace('index.html');
  }

  /** Throws unless the caller holds a valid session (and the role, if given). Used by every write. */
  function requireActor(role, allowMustChange) {
    const session = current();
    if (!session || (session.mustChange && !allowMustChange) || (role && session.user.role !== role)) {
      throw new Error('You are not authorized to do that.');
    }
    return session;
  }

  /* ---------- sign in ---------- */
  async function login(rawId, password) {
    const idCheck = EA.checkId(rawId);
    if (!idCheck.ok) return { ok: false, reason: 'invalid', field: 'id', message: idCheck.error };
    const passwordCheck = EA.checkLoginPassword(password);
    if (!passwordCheck.ok) return { ok: false, reason: 'invalid', field: 'password', message: passwordCheck.error };

    const id = idCheck.value;
    const lock = lockStatus(id);
    if (lock.locked) return { ok: false, reason: 'locked', retryMs: lock.remaining, message: lockMessage(lock.remaining) };

    const { state: dataState, users } = loadUsers();
    if (dataState === 'unavailable') return { ok: false, reason: 'unavailable', message: 'This browser is blocking local storage, so the app cannot run.' };
    if (dataState === 'corrupt') return { ok: false, reason: 'corrupt', message: 'Saved app data could not be read. See the README for how to reset it.' };
    if (dataState === 'setup') return { ok: false, reason: 'setup', message: 'No accounts exist yet. Reload the page to create the administrator account.' };

    // Always run the full key derivation, even for unknown IDs, so timing does not reveal which IDs exist.
    const user = users.find((u) => u.id === id);
    const derived = await pbkdf2(password, user ? fromHex(user.salt) : DUMMY_SALT, user ? user.iterations : ITERATIONS);
    const matches = timingSafeEqual(derived, user ? user.hash : DUMMY_HASH);

    if (!user || !matches || user.status !== 'Active') {
      const after = recordFailure(id);
      if (after.locked) return { ok: false, reason: 'locked', retryMs: after.remaining, message: lockMessage(after.remaining) };
      return { ok: false, reason: 'bad', attemptsLeft: after.attemptsLeft, message: GENERIC_FAILURE };
    }
    clearFailures(id);
    startSession(user);
    return { ok: true, user: publicUser(user), mustChange: user.mustChange };
  }

  /* ---------- account management ---------- */
  const newRecord = async (fields, password, mustChange) => {
    const salt = randomBytes(16);
    return {
      ...fields,
      status: 'Active',
      salt: toHex(salt),
      hash: await pbkdf2(password, salt, ITERATIONS),
      iterations: ITERATIONS,
      mustChange,
      createdAt: new Date().toISOString()
    };
  };

  /** First run only: creates the first administrator. */
  async function setupAdmin(input) {
    if (state() !== 'setup') return { ok: false, message: 'Setup has already been completed.' };
    const id = EA.checkId(input.id);
    if (!id.ok) return { ok: false, field: 'id', message: id.error };
    const name = EA.checkName(input.name);
    if (!name.ok) return { ok: false, field: 'name', message: name.error };
    const problems = EA.passwordProblems(input.password, { id: id.value, name: name.value });
    if (problems.length) return { ok: false, field: 'password', message: 'Password must meet all the requirements listed below.' };
    if (input.password !== input.confirm) return { ok: false, field: 'confirm', message: 'Passwords do not match.' };

    const record = await newRecord({ id: id.value, name: name.value, department: '', role: 'admin' }, input.password, false);
    if (state() !== 'setup') return { ok: false, message: 'Setup has already been completed.' }; // re-check after the slow hash
    if (!writeJSON(KEYS.users, [record])) return { ok: false, message: 'Could not save the account in this browser.' };
    return { ok: true };
  }

  function listUsers() {
    requireActor('admin');
    return loadUsers().users.map(publicUser);
  }

  async function createUser(input) {
    requireActor('admin');
    const id = EA.checkId(input.id);
    if (!id.ok) return { ok: false, field: 'id', message: id.error };
    const name = EA.checkName(input.name);
    if (!name.ok) return { ok: false, field: 'name', message: name.error };
    const dept = EA.checkDepartment(input.department);
    if (!dept.ok) return { ok: false, field: 'department', message: dept.error };
    if (!ROLES.includes(input.role)) return { ok: false, field: 'role', message: 'Choose Employee or Admin.' };
    const early = loadUsers();
    if (early.state !== 'ready') return { ok: false, message: 'Saved app data could not be read.' };
    if (early.users.some((u) => u.id === id.value)) return { ok: false, field: 'id', message: 'That Employee ID already exists.' };

    const tempPassword = generateTempPassword();
    const record = await newRecord({ id: id.value, name: name.value, department: dept.value, role: input.role }, tempPassword, true);

    requireActor('admin'); // the session may have ended during the slow hash
    const { state: dataState, users } = loadUsers();
    if (dataState !== 'ready') return { ok: false, message: 'Saved app data could not be read.' };
    if (users.some((u) => u.id === id.value)) return { ok: false, field: 'id', message: 'That Employee ID already exists.' };
    users.push(record);
    if (!writeJSON(KEYS.users, users)) return { ok: false, message: 'Could not save in this browser.' };
    return { ok: true, user: publicUser(record), tempPassword };
  }

  function setUserStatus(targetId, status) {
    const actor = requireActor('admin');
    if (!['Active', 'Inactive'].includes(status)) return { ok: false, message: 'Invalid status.' };
    if (targetId === actor.user.id) return { ok: false, message: 'You cannot change your own status.' };
    const { users } = loadUsers();
    const target = users.find((u) => u.id === targetId);
    if (!target) return { ok: false, message: 'Employee not found.' };
    target.status = status;
    if (!writeJSON(KEYS.users, users)) return { ok: false, message: 'Could not save in this browser.' };
    if (status === 'Inactive') invalidateUserSessions(targetId);
    return { ok: true };
  }

  async function resetPassword(targetId) {
    const actor = requireActor('admin');
    if (targetId === actor.user.id) return { ok: false, message: 'Use Change password for your own account.' };
    const tempPassword = generateTempPassword();
    const salt = randomBytes(16);
    const hash = await pbkdf2(tempPassword, salt, ITERATIONS);
    requireActor('admin');
    const { users } = loadUsers();
    const target = users.find((u) => u.id === targetId);
    if (!target) return { ok: false, message: 'Employee not found.' };
    Object.assign(target, { salt: toHex(salt), hash, iterations: ITERATIONS, mustChange: true });
    if (!writeJSON(KEYS.users, users)) return { ok: false, message: 'Could not save in this browser.' };
    invalidateUserSessions(targetId);
    return { ok: true, tempPassword };
  }

  async function changePassword(input) {
    const session = requireActor(null, true);
    const current_ = typeof input.current === 'string' ? input.current : '';
    if (!current_) return { ok: false, field: 'current', message: 'Enter your current password.' };
    const problems = EA.passwordProblems(input.next, { id: session.user.id, name: session.user.name });
    if (problems.length) return { ok: false, field: 'next', message: 'New password must meet all the requirements listed below.' };
    if (input.next !== input.confirm) return { ok: false, field: 'confirm', message: 'Passwords do not match.' };

    const lock = lockStatus(session.user.id);
    if (lock.locked) return { ok: false, field: 'current', message: lockMessage(lock.remaining) };
    const me = loadUsers().users.find((u) => u.id === session.user.id);
    if (!me) return { ok: false, message: 'Account not found.' };
    const derived = await pbkdf2(current_, fromHex(me.salt), me.iterations);
    if (!timingSafeEqual(derived, me.hash)) {
      const after = recordFailure(me.id);
      return { ok: false, field: 'current', message: after.locked ? lockMessage(after.remaining) : 'Current password is incorrect.' };
    }
    clearFailures(me.id);
    if (input.next === current_) return { ok: false, field: 'next', message: 'Choose a password different from your current one.' };

    const salt = randomBytes(16);
    const hash = await pbkdf2(input.next, salt, ITERATIONS);
    requireActor(null, true);
    const { users } = loadUsers();
    const record = users.find((u) => u.id === session.user.id);
    if (!record) return { ok: false, message: 'Account not found.' };
    Object.assign(record, { salt: toHex(salt), hash, iterations: ITERATIONS, mustChange: false, passwordChangedAt: new Date().toISOString() });
    if (!writeJSON(KEYS.users, users)) return { ok: false, message: 'Could not save in this browser.' };
    invalidateUserSessions(record.id, session.token); // sign out every other session
    return { ok: true };
  }

  window.EAAuth = {
    state, cryptoAvailable, login, logout, guard, redirectIfSignedIn, current, homeFor,
    setupAdmin, listUsers, createUser, setUserStatus, resetPassword, changePassword,
    setNotice, consumeNotice, lockMessage
  };
}());
