export const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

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

export function modal(html, onMount) {
  const m = document.getElementById('modal');
  document.getElementById('modal-body').innerHTML = html;
  m.classList.remove('hidden');
  const close = () => m.classList.add('hidden');
  m.onclick = (e) => { if (e.target === m || e.target.closest('[data-close]')) close(); };
  onMount?.(document.getElementById('modal-body'), close);
  return close;
}

/** JSON editor modal: resolves with parsed value or null. */
export function editJson(title, value, help = '') {
  return new Promise((resolve) => {
    modal(`
      <div class="row between"><h3>${esc(title)}</h3><button class="small" data-close>Close</button></div>
      ${help ? `<p class="muted">${help}</p>` : ''}
      <textarea id="json-edit" spellcheck="false">${esc(JSON.stringify(value, null, 2))}</textarea>
      <p class="muted hidden" id="json-err" style="color:#fca5a5"></p>
      <div class="row" style="justify-content:flex-end;margin-top:8px"><button data-close>Cancel</button><button class="primary" id="json-save">Apply</button></div>
    `, (root, close) => {
      root.querySelector('[data-close]').addEventListener('click', () => resolve(null), { once: true });
      root.querySelector('#json-save').onclick = () => {
        try {
          const v = JSON.parse(root.querySelector('#json-edit').value);
          close();
          resolve(v);
        } catch (e) {
          const err = root.querySelector('#json-err');
          err.textContent = `JSON error: ${e.message}`;
          err.classList.remove('hidden');
        }
      };
    });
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
