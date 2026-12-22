// Right panel: choose or upload an attack profile, run it, read the results and the event log.
import { esc, download, pickFile, editJson, toast, clock, renderInto, markTab } from './util.js';
import { OUTCOME_COLORS } from './theme.js';
import { renderReport, reportMarkdown } from './reportView.js';
import { parseProfileText, analyseBinary, profileFromBinary } from '../sim/profiles.js';
import { validateProfile } from '../sim/engine.js';
import { DEFENCE_BY_ID } from '../sim/defences.js';

export function createRightPanel(app) {
  const body = document.getElementById('right-body');
  let tab = 'attack';

  document.querySelectorAll('#right-panel .tabs button').forEach((b) => {
    b.onclick = () => show(b.dataset.tab);
  });

  function show(t) {
    if (t !== tab) body.scrollTop = 0;
    tab = t;
    markTab('right-panel', t);
    render();
  }

  function render() {
    renderInto(body, tab === 'attack' ? attackHtml()
      : tab === 'results' ? renderReport(app.sim, { twin: app.twin, mc: app.mc, compare: app.compare, stale: app.stale })
        : logHtml());
    if (tab === 'log') body.querySelector('.log-item.current')?.scrollIntoView({ block: 'nearest' });
  }

  // ------------------------------------------------------------------ attack
  function attackHtml() {
    const sel = app.profile();
    const endpoints = app.twin.devices.filter((d) => ['workstation', 'laptop', 'server', 'nas', 'camera', 'printer', 'iot'].includes(d.type));
    return `
      <div class="list" role="radiogroup" aria-label="Attack">${app.profiles.map((p) => {
        const on = p.id === sel?.id;
        return `<button class="item profile" role="radio" aria-checked="${on}" data-profile="${esc(p.id)}"><span class="radio"></span>
          <span class="grow"><span class="title">${esc(p.name)}</span>${on ? `<span class="desc muted">${esc(p.description || '')}</span>` : ''}</span>
          ${p.user ? '<span class="muted">Yours</span>' : ''}</button>`;
      }).join('')}</div>
      <button class="dropzone" id="dropzone">Add an attack: drop a .json or .yaml profile, or any file to model it as an unknown sample</button>
      ${sel ? `
        <h2>Options</h2>
        <label class="field"><span>First device hit</span>
          <select id="patient-zero"><option value="">Chosen by the attack</option>${endpoints.map((d) => `<option value="${esc(d.id)}" ${app.patientZero === d.id ? 'selected' : ''}>${esc(d.id)} ${esc(d.name)}</option>`).join('')}</select></label>
        <label class="field"><span>Random seed</span><span class="inline"><input type="number" id="seed" value="${app.seed}" min="1"><button id="seed-new">New</button></span></label>
        <h2>Test the setup</h2>
        <p class="muted">One run is one possible outcome. Repeat it to see how reliable the defences are.</p>
        <div class="btn-row"><button id="run-mc">Repeat 300 times</button><button id="run-compare">Compare presets</button></div>
        <h2>Attack stages</h2>
        <ol class="chain">${sel.stages.map((s) => `<li><span>${esc(s.name || s.action)}</span><span class="mono muted">${esc(s.technique || '')}</span></li>`).join('')}</ol>
        <div class="btn-row" style="margin-top:12px"><button id="prof-edit">Edit attack</button><button id="prof-export">Export</button>${sel.user ? '<button class="danger" id="prof-del">Remove</button>' : ''}</div>` : ''}
      <p class="muted" style="margin:18px 0 0">Simulation only. Attacks are descriptions of behaviour and nothing is executed. For a dropped file, only its name, size, type, entropy and hash are read.</p>`;
  }

  // ------------------------------------------------------------------ log
  function logHtml() {
    const ev = app.player.events;
    if (!ev.length) return '<p class="empty">Every step of the attack is listed here once you run a simulation.</p>';
    const cur = app.player.index;
    return ev.map((e, i) => {
      const cls = `${i === cur - 1 ? 'current' : ''} ${i >= cur ? 'future' : ''}`;
      if (e.outcome === 'stage') return `<button class="log-stage ${i >= cur ? 'future' : ''}" data-seek="${i + 1}">${e.stage + 1}. ${esc(e.message)}</button>`;
      return `<button class="log-item ${cls}" data-seek="${i + 1}"><span class="t">${clock(e.t)}</span><span class="dot" style="background:${OUTCOME_COLORS[e.outcome] || OUTCOME_COLORS.failed}"></span>
        <span>${esc(e.message)}${e.byName ? `<span class="by"> (${esc(e.byName)})</span>` : ''}</span></button>`;
    }).join('');
  }

  // ------------------------------------------------------------------ uploads
  async function ingestFile(file) {
    if (!file) return;
    const isText = /\.(json|ya?ml)$/i.test(file.name) || /json|yaml/.test(file.type);
    if (isText && file.size < 2_000_000) {
      try {
        const p = parseProfileText(await file.text(), file.name);
        const problems = validateProfile(p);
        if (problems.length) throw new Error(problems.join('; '));
        app.addProfile(p);
        toast(`Loaded profile: ${p.name}`);
      } catch (err) {
        toast(`${file.name} is not a valid profile: ${err.message}`, 'error');
      }
      return;
    }
    // any other file is treated as an unknown sample: read metadata only, never execute
    const meta = await analyseBinary(file.name, await file.arrayBuffer());
    const p = profileFromBinary(meta);
    app.addProfile(p);
    toast(`${file.name}: ${meta.format}, ${meta.size} bytes, SHA-256 ${meta.sha256.slice(0, 12)}… Treated as an unknown trojan profile.`);
  }

  // ------------------------------------------------------------------ events
  body.addEventListener('click', async (e) => {
    const el = e.target.closest('[data-profile],[data-show],[data-seek],[data-apply-rec],button[id],#dropzone');
    if (!el) return;
    if (el.dataset.profile) { app.selectProfile(el.dataset.profile); return; }
    if (el.dataset.show) { show(el.dataset.show); return; }
    if (el.dataset.seek) { app.player.seek(Number(el.dataset.seek)); return; }
    if (el.dataset.applyRec) {
      const rec = app.sim?.report.recommendations.find((r) => r.id === el.dataset.applyRec);
      if (rec?.apply) {
        const cur = app.defences[rec.apply.defence];
        app.updateDefence(rec.apply.defence, { enabled: true, targets: 'all', params: { ...cur.params, ...(rec.apply.params || {}) } });
        toast(`${DEFENCE_BY_ID[rec.apply.defence].name} switched on.`);
      }
      return;
    }
    switch (el.id) {
      case 'dropzone': ingestFile(await pickFile()); break;
      case 'prof-edit': {
        const p = app.profile();
        const v = await editJson('Attack profile', p, 'Stages run in order. Actions: phishing, exploit_public, brute_force, removable_media, valid_account, execute, persistence, privilege_escalation, defense_evasion, discovery, credential_access, lateral_movement, c2, collection, exfiltration, inhibit_recovery, impact.');
        if (!v) break;
        const problems = validateProfile(v);
        if (problems.length) { toast(problems.join('; '), 'error'); break; }
        if (!p.user) { v.id = `${v.id || 'profile'}-edited`; v.name = v.name.endsWith('(edited)') ? v.name : `${v.name} (edited)`; }
        app.addProfile(v);
        break;
      }
      case 'prof-export': download(`${app.profile().id}.json`, JSON.stringify(app.profile(), (k, v) => (k === 'user' ? undefined : v), 2)); break;
      case 'prof-del': app.removeProfile(app.profile().id); break;
      case 'seed-new': app.seed = 1 + Math.floor(Math.random() * 99999); app.markStale(); render(); break;
      case 'run-again': app.run(); break;
      case 'run-mc': app.validate(); break;
      case 'run-compare': app.comparePresets(); break;
      case 'dl-report-md': download(`report-${app.sim.profile.id}.md`, reportMarkdown(app.sim, { twin: app.twin, defences: app.defences, mc: app.mc, compare: app.compare, defenceNames: Object.fromEntries(Object.entries(DEFENCE_BY_ID).map(([k, v]) => [k, v.name])) }), 'text/markdown'); break;
      case 'dl-report-json': download(`results-${app.sim.profile.id}.json`, JSON.stringify({ twin: app.twin.name, profile: app.sim.profile, seed: app.sim.seed, report: app.sim.report, events: app.sim.events, monteCarlo: app.mc, compare: app.compare }, null, 2)); break;
      default:
    }
  });

  body.addEventListener('change', (e) => {
    if (e.target.id === 'patient-zero') { app.patientZero = e.target.value || null; app.markStale(); }
    if (e.target.id === 'seed') { app.seed = Math.max(1, Math.floor(Number(e.target.value)) || 1); e.target.value = app.seed; app.markStale(); }
  });

  body.addEventListener('dragover', (e) => {
    const dz = e.target.closest('#dropzone');
    if (!dz) return;
    e.preventDefault();
    dz.classList.add('drag');
  });
  body.addEventListener('dragleave', (e) => e.target.closest('#dropzone')?.classList.remove('drag'));
  body.addEventListener('drop', (e) => {
    const dz = e.target.closest('#dropzone');
    if (!dz) return;
    e.preventDefault();
    dz.classList.remove('drag');
    ingestFile(e.dataTransfer.files[0]);
  });

  return { render, show, get tab() { return tab; } };
}
