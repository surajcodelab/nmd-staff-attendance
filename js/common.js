/* Shared helpers: DOM builder, dates, input validation, password rules, page chrome.
 * Nothing here uses innerHTML — all user text is inserted as text nodes. */
(function () {
  'use strict';

  const APP = Object.freeze({
    company: 'NMD PVT LTD',
    officeHours: '10:00 AM – 7:00 PM',
    weeklyOff: 'Sunday',
    statuses: Object.freeze(['Present', 'Half Day', 'Absent'])
  });

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

  /** Tiny DOM builder. Strings become text nodes, never HTML. */
  function h(tag, attrs, ...children) {
    const el = document.createElement(tag);
    if (attrs) {
      for (const [key, value] of Object.entries(attrs)) {
        if (value == null || value === false) continue;
        if (key === 'class') el.className = value;
        else if (key === 'text') el.textContent = value;
        else if (key.startsWith('on') && typeof value === 'function') el.addEventListener(key.slice(2), value);
        else el.setAttribute(key, value === true ? '' : String(value));
      }
    }
    for (const child of children.flat(Infinity)) {
      if (child == null || child === false) continue;
      el.append(typeof child === 'object' ? child : String(child));
    }
    return el;
  }

  /* ---------- dates ---------- */
  const pad = (n) => String(n).padStart(2, '0');

  function todayISO(date = new Date()) {
    return date.getFullYear() + '-' + pad(date.getMonth() + 1) + '-' + pad(date.getDate());
  }

  function isValidISODate(value) {
    if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
    const [y, m, d] = value.split('-').map(Number);
    if (y < 2000 || y > 2100) return false;
    const date = new Date(y, m - 1, d);
    return date.getFullYear() === y && date.getMonth() === m - 1 && date.getDate() === d;
  }

  function formatDate(iso, options) {
    if (!isValidISODate(iso)) return '—';
    const [y, m, d] = iso.split('-').map(Number);
    return new Intl.DateTimeFormat('en-IN', options || { day: '2-digit', month: 'short', year: 'numeric' }).format(new Date(y, m - 1, d));
  }

  function formatTime(timestamp) {
    const date = new Date(timestamp);
    if (Number.isNaN(date.getTime())) return '—';
    return new Intl.DateTimeFormat('en-IN', { hour: '2-digit', minute: '2-digit', hour12: true }).format(date).toUpperCase();
  }

  function formatCountdown(ms) {
    const total = Math.max(1, Math.ceil(ms / 1000));
    const minutes = Math.floor(total / 60);
    const seconds = total % 60;
    return minutes ? minutes + ' min ' + seconds + ' s' : seconds + ' s';
  }

  /* ---------- validation ---------- */
  const ID_RE = /^[A-Z0-9][A-Z0-9-]{2,31}$/;
  const NAME_RE = /^\p{L}[\p{L}\p{M}.'’ -]{1,59}$/u;
  const DEPT_RE = /^[\p{L}\p{N}&.,'’()/ -]{0,40}$/u;
  const CONTROL_CHARS = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g;
  const ok = (value) => ({ ok: true, value });
  const fail = (error) => ({ ok: false, error });

  const normalizeId = (value) => String(value ?? '').trim().toUpperCase();

  function checkId(value) {
    const id = normalizeId(value);
    if (!id) return fail('Enter your Employee ID.');
    if (!ID_RE.test(id)) return fail('Employee ID must be 3–32 characters: letters, numbers or hyphens.');
    return ok(id);
  }

  /** Sign-in only checks shape (policy is enforced when a password is created). */
  function checkLoginPassword(value) {
    if (typeof value !== 'string' || !value) return fail('Enter your password.');
    if (value.length < 10) return fail('Passwords are at least 10 characters.');
    if (value.length > 128) return fail('Passwords are at most 128 characters.');
    return ok(value);
  }

  function checkName(value) {
    const name = String(value ?? '').normalize('NFC').replace(CONTROL_CHARS, ' ').trim().replace(/\s+/g, ' ');
    if (!name) return fail('Enter the full name.');
    if (!NAME_RE.test(name)) return fail('Name must be 2–60 characters: letters, spaces, dots, apostrophes or hyphens.');
    return ok(name);
  }

  function checkDepartment(value) {
    const dept = String(value ?? '').normalize('NFC').replace(CONTROL_CHARS, ' ').trim().replace(/\s+/g, ' ');
    if (!DEPT_RE.test(dept)) return fail('Department can use up to 40 letters, numbers, spaces or & . , ( ) / -');
    return ok(dept);
  }

  function checkNote(value) {
    const note = String(value ?? '').replace(CONTROL_CHARS, ' ').trim();
    if (note.length > 160) return fail('Note must be 160 characters or fewer.');
    return ok(note);
  }

  const COMMON_PASSWORDS = new Set([
    'password', 'password1', 'password123', 'passw0rd', 'p@ssw0rd', 'p@ssword1', 'qwertyuiop', 'qwerty123',
    'letmein123', 'welcome123', 'admin12345', 'administrator', 'iloveyou123', 'abc123456', 'abcd123456',
    '1234567890', '123456789', '0123456789', '1q2w3e4r5t', 'changeme123', 'attendance', 'attendance1',
    'attendance123', 'nmdpvtltd', 'nmd@12345', 'india@123', 'india12345', 'staff12345'
  ]);

  const PASSWORD_RULES = Object.freeze([
    { id: 'length', label: '10 to 128 characters', test: (pw) => pw.length >= 10 && pw.length <= 128 },
    { id: 'mix', label: 'At least one letter and one number', test: (pw) => /\p{L}/u.test(pw) && /\d/.test(pw) },
    {
      id: 'personal',
      label: 'Does not contain your Employee ID or name',
      test: (pw, ctx = {}) => {
        const lower = pw.toLowerCase();
        const id = String(ctx.id || '').toLowerCase();
        const parts = [id, id.replace(/-/g, ''), ...String(ctx.name || '').toLowerCase().split(/\s+/)].filter((p) => p.length >= 4);
        return !parts.some((part) => lower.includes(part));
      }
    },
    { id: 'common', label: 'Not a common or repeated-character password', test: (pw) => !COMMON_PASSWORDS.has(pw.toLowerCase()) && !/^(.)\1+$/u.test(pw) }
  ]);

  function passwordProblems(password, context) {
    const pw = String(password ?? '');
    return PASSWORD_RULES.filter((rule) => !rule.test(pw, context || {})).map((rule) => rule.label);
  }

  /* ---------- form helpers ---------- */
  function setFieldError(input, message) {
    const error = document.getElementById(input.id + '-error');
    if (message) {
      input.setAttribute('aria-invalid', 'true');
      if (error) error.textContent = message;
    } else {
      input.removeAttribute('aria-invalid');
      if (error) error.textContent = '';
    }
  }

  function clearFieldErrors(form) {
    $$('input, select, textarea', form).forEach((input) => setFieldError(input, ''));
  }

  function bindPasswordToggles(root = document) {
    $$('[data-toggle-password]', root).forEach((button) => {
      button.addEventListener('click', () => {
        const input = document.getElementById(button.getAttribute('aria-controls'));
        if (!input) return;
        const show = input.type === 'password';
        input.type = show ? 'text' : 'password';
        button.textContent = show ? 'Hide' : 'Show';
        button.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
      });
    });
  }

  function bindCapsLock(input, hint) {
    const update = (event) => {
      const on = Boolean(event.getModifierState && event.getModifierState('CapsLock'));
      hint.hidden = !on;
    };
    input.addEventListener('keydown', update);
    input.addEventListener('keyup', update);
    input.addEventListener('blur', () => { hint.hidden = true; });
  }

  function bindChecklist(input, list, getContext) {
    const render = () => {
      const pw = input.value;
      const ctx = getContext ? getContext() : {};
      list.replaceChildren(...PASSWORD_RULES.map((rule) => h('li', { class: pw && rule.test(pw, ctx) ? 'ok' : '' }, rule.label)));
    };
    input.addEventListener('input', render);
    render();
    return render;
  }

  /* ---------- UI bits ---------- */
  function toast(message, isError) {
    const region = $('.toast-region');
    if (!region) return;
    const item = h('div', { class: 'toast' + (isError ? ' toast-error' : ''), role: isError ? 'alert' : 'status' }, message);
    region.append(item);
    window.setTimeout(() => item.remove(), isError ? 6500 : 3500);
  }

  function badge(status) {
    const cls = { Present: 'present', 'Half Day': 'half', Absent: 'absent' }[status] || 'none';
    return h('span', { class: 'badge badge-' + cls }, status || 'Not marked');
  }

  function initials(name) {
    return String(name || '?').split(/\s+/).filter(Boolean).slice(0, 2).map((p) => p.charAt(0).toUpperCase()).join('') || '?';
  }

  function brandLink(href) {
    return h('a', { class: 'brand', href },
      h('img', { class: 'brand-logo', 'data-logo-src': 'assets/logo.png', alt: APP.company + ' logo' }),
      h('span', { class: 'brand-fallback' }, 'NMD ', h('b', null, 'PVT LTD')));
  }

  /** Shows assets/logo.png when it exists; otherwise the text brand stays. */
  function initBrand(root = document) {
    $$('[data-logo-src]', root).forEach((img) => {
      img.addEventListener('load', () => { const brand = img.closest('.brand'); if (brand) brand.classList.add('logo-loaded'); });
      img.addEventListener('error', () => img.remove());
      img.src = img.dataset.logoSrc;
    });
  }

  function renderTopbar(user, active, options = {}) {
    const host = $('#topbar');
    if (!host) return;
    const links = [];
    if (!options.minimal) {
      if (user.role === 'admin') links.push(['admin.html', 'Dashboard', 'admin']);
      links.push(['employee.html', 'My attendance', 'employee'], ['password.html', 'Change password', 'password']);
    }
    host.replaceChildren(h('div', { class: 'topbar-inner' },
      brandLink(user.role === 'admin' ? 'admin.html' : 'employee.html'),
      h('nav', { class: 'topnav', 'aria-label': 'Main' }, links.map(([href, label, key]) =>
        h('a', { href, class: 'nav-link' + (key === active ? ' active' : ''), 'aria-current': key === active ? 'page' : null }, label))),
      h('div', { class: 'topbar-user' },
        h('span', { class: 'avatar', 'aria-hidden': 'true' }, initials(user.name)),
        h('span', { class: 'who' }, h('b', null, user.name), h('small', null, user.id + (user.role === 'admin' ? ' · Admin' : ''))),
        h('button', { class: 'button button-secondary button-small', type: 'button', onclick: () => window.EAAuth.logout() }, 'Sign out'))));
    initBrand(host);
  }

  function renderFooter() {
    $$('[data-footer]').forEach((node) => {
      node.textContent = '© ' + new Date().getFullYear() + ' ' + APP.company + ' · Office hours ' + APP.officeHours + ' · Weekly off ' + APP.weeklyOff;
    });
  }

  function sourceLabel(record, nameOf) {
    const who = (id) => (nameOf ? nameOf(id) : 'HR');
    if (record.markedBy !== record.employeeId) return 'Entered by ' + who(record.markedBy);
    if (record.editedBy) return 'Corrected by ' + who(record.editedBy);
    return 'Self-marked';
  }

  document.addEventListener('DOMContentLoaded', () => { initBrand(); renderFooter(); });

  window.EA = {
    APP, $, $$, h, todayISO, isValidISODate, formatDate, formatTime, formatCountdown,
    ID_RE, normalizeId, checkId, checkLoginPassword, checkName, checkDepartment, checkNote,
    PASSWORD_RULES, passwordProblems,
    setFieldError, clearFieldErrors, bindPasswordToggles, bindCapsLock, bindChecklist,
    toast, badge, initials, renderTopbar, renderFooter, initBrand, sourceLabel
  };
}());
