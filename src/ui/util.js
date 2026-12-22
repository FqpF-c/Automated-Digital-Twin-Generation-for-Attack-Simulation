export const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

const svg = (d, extra = '') => `<svg width="14" height="14" viewBox="0 0 14 14" fill="currentColor" aria-hidden="true"${extra}>${d}</svg>`;
export const ICONS = {
  play: svg('<path d="M3 1.5v11l9-5.5z"/>'),
  pause: svg('<path d="M3 2h3v10H3zM8 2h3v10H8z"/>'),
  step: svg('<path d="M2 1.5v11L9 7zM10 2h2v10h-2z"/>'),
  restart: svg('<path d="M12 1.5v11L5 7zM2 2h2v10H2z"/>'),
  chevron: svg('<path d="m5 2.5 4.5 4.5L5 11.5" fill="none" stroke="currentColor" stroke-width="1.5"/>'),
  close: svg('<path d="m3 3 8 8M11 3l-8 8" fill="none" stroke="currentColor" stroke-width="1.5"/>'),
};

/** Replace a panel's content without losing keyboard focus. */
export function renderInto(root, html) {
  const a = document.activeElement;
  let key = null;
  if (a && a !== root && root.contains(a)) {
    if (a.id) key = `#${CSS.escape(a.id)}`;
    else if (a.dataset && Object.keys(a.dataset).length) {
      key = Object.keys(a.dataset).map((k) => `[data-${k.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`)}="${CSS.escape(a.dataset[k])}"]`).join('');
    }
  }
  root.innerHTML = html;
  if (key) root.querySelector(key)?.focus({ preventScroll: true });
}

export function markTab(panelId, tab) {
  document.querySelectorAll(`#${panelId} .tabs button`).forEach((b) => {
    b.classList.toggle('active', b.dataset.tab === tab);
    b.setAttribute('aria-selected', b.dataset.tab === tab);
  });
}

export function fmtTime(min) {
  if (min === null || min === undefined) return '—';
  const m = Math.round(min);
  if (m < 60) return `${m} min`;
  const h = Math.floor(m / 60);
  return `${h} h ${String(m % 60).padStart(2, '0')} min`;
}

export function clock(min) {
  const m = Math.max(0, Math.round(min || 0));
  return `T+${Math.floor(m / 60)}:${String(m % 60).padStart(2, '0')}`;
}

export function download(name, text, type = 'application/json') {
  const blob = new Blob([text], { type });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = name;
  document.body.appendChild(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500);
}

export function toast(msg, kind = '') {
  const box = document.getElementById('toasts');
  const el = document.createElement('div');
  el.className = `toast ${kind}`;
  el.textContent = msg;
  box.appendChild(el);
  setTimeout(() => el.remove(), kind === 'error' ? 6000 : 3200);
}

export function pickFile(accept) {
  return new Promise((resolve) => {
    const input = document.createElement('input');
    input.type = 'file';
    if (accept) input.accept = accept;
    input.onchange = () => resolve(input.files[0] || null);
    input.click();
  });
}

/** Opens the modal. onClose runs however it is dismissed (button, backdrop or Escape). */
export function modal(html, onMount, onClose) {
  const m = document.getElementById('modal');
  const body = document.getElementById('modal-body');
  const opener = document.activeElement;
  body.innerHTML = html;
  m.classList.remove('hidden');
  const close = () => {
    if (m.classList.contains('hidden')) return;
    m.classList.add('hidden');
    m.onclick = null;
    m.onkeydown = null;
    if (opener?.isConnected) opener.focus({ preventScroll: true });
    onClose?.();
  };
  m.onclick = (e) => { if (e.target === m || e.target.closest('[data-close]')) close(); };
  m.onkeydown = (e) => { if (e.key === 'Escape') { e.stopPropagation(); close(); } };
  onMount?.(body, close);
  return close;
}

/** JSON editor modal: resolves with the parsed value, or null if dismissed. */
export function editJson(title, value, help = '') {
  return new Promise((resolve) => {
    let result = null;
    modal(`
      <h3>${esc(title)}</h3>
      ${help ? `<p class="muted">${esc(help)}</p>` : ''}
      <textarea id="json-edit" spellcheck="false" aria-label="${esc(title)}">${esc(JSON.stringify(value, null, 2))}</textarea>
      <p class="error hidden" id="json-err"></p>
      <div class="btn-row"><button data-close>Cancel</button><button class="primary" id="json-save">Apply changes</button></div>
    `, (root, close) => {
      root.querySelector('#json-edit').focus();
      root.querySelector('#json-save').onclick = () => {
        try {
          result = JSON.parse(root.querySelector('#json-edit').value);
          close();
        } catch (e) {
          const err = root.querySelector('#json-err');
          err.textContent = `This is not valid JSON: ${e.message}`;
          err.classList.remove('hidden');
        }
      };
    }, () => resolve(result));
  });
}

export const store = {
  get(key, fallback) {
    try {
      const v = localStorage.getItem(`dtas:${key}`);
      return v ? JSON.parse(v) : fallback;
    } catch {
      return fallback;
    }
  },
  set(key, v) {
    try { localStorage.setItem(`dtas:${key}`, JSON.stringify(v)); } catch { /* storage full or blocked */ }
  },
  del(key) {
    try { localStorage.removeItem(`dtas:${key}`); } catch { /* ignore */ }
  },
};
