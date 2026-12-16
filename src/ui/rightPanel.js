// Right panel: choose or upload an attack profile, run it, read the results and the event log.
import { esc, download, pickFile, editJson, toast, clock } from './util.js';
import { renderReport, reportMarkdown } from './reportView.js';
import { parseProfileText, analyseBinary, profileFromBinary } from '../sim/profiles.js';
import { validateProfile } from '../sim/engine.js';
import { DEFENCE_BY_ID } from '../sim/defences.js';

const FAMILY_BADGE = { ransomware: 'red', worm: 'amber', trojan: 'blue', bruteforce: 'amber', insider: 'teal', botnet: 'red', unknown: '' };
const OUTCOME_COLOR = { success: '#ef4444', blocked: '#22c55e', detected: '#f59e0b', failed: '#94a3b8', contained: '#38bdf8', 'not-reached': '#64748b', stage: '#5eead4' };

export function createRightPanel(app) {
  const body = document.getElementById('right-body');
  let tab = 'attack';

  document.querySelectorAll('#right-panel .tabs button').forEach((b) => {
    b.onclick = () => show(b.dataset.tab);
  });

  function show(t) {
    if (t !== tab) body.scrollTop = 0;
    tab = t;
    document.querySelectorAll('#right-panel .tabs button').forEach((x) => x.classList.toggle('active', x.dataset.tab === t));
    render();
  }

  function render() {
    if (tab === 'attack') body.innerHTML = attackHtml();
    else if (tab === 'results') body.innerHTML = renderReport(app.sim, { twin: app.twin, mc: app.mc, compare: app.compare });
    else body.innerHTML = logHtml();
    if (tab === 'log') body.querySelector('.log-item.current')?.scrollIntoView({ block: 'nearest' });
  }

  // ------------------------------------------------------------------ attack
  function attackHtml() {
    const sel = app.profile();
    const endpoints = app.twin.devices.filter((d) => ['workstation', 'laptop', 'server', 'nas', 'camera', 'printer', 'iot'].includes(d.type));
    return `
      <div class="safety">Simulation only. A malware profile is a description of behaviour (stages, techniques, signatures). Nothing is executed. If you drop in a real file, only its name, size, type and SHA-256 hash are read.</div>
      <h2 style="margin-top:6px">Attack profile</h2>
      ${app.profiles.map((p) => `
        <div class="card selectable profile ${p.id === sel?.id ? 'selected' : ''}" data-profile="${esc(p.id)}">
          <div class="row between"><b>${esc(p.name)}</b>${p.user ? '<span class="badge teal">yours</span>' : ''}</div>
          <div class="muted" style="font-size:12px;margin-top:3px">${esc(p.description || '')}</div>
          <div class="meta"><span class="badge ${FAMILY_BADGE[p.family] ?? ''}">${esc(p.family || 'custom')}</span><span class="badge">goal: ${esc(p.objective || 'access')}</span><span class="badge">${p.stages.length} stages</span>${p.known === false ? '<span class="badge amber">unknown / zero-day</span>' : ''}</div>
        </div>`).join('')}
      <div class="dropzone" id="dropzone" style="margin-top:8px">Drop a profile (.json / .yaml) or any file here, or click to browse</div>
      ${sel ? `
        <h2>Kill chain: ${esc(sel.name)}</h2>
        <ol class="chain">${sel.stages.map((s) => `<li><div>${esc(s.name || s.action)}</div><div class="tech">${esc(s.technique || '')} · ${esc(s.action)}</div></li>`).join('')}</ol>
        <div class="row wrap" style="margin-top:8px"><button class="small" id="prof-edit">Edit profile</button><button class="small" id="prof-export">Download</button>${sel.user ? '<button class="small danger" id="prof-del">Remove</button>' : ''}</div>` : ''}
      <h2>Run</h2>
      <label class="row" style="margin-bottom:6px"><span class="muted" style="min-width:96px">Patient zero</span>
        <select id="patient-zero" class="grow"><option value="">Chosen by the attack</option>${endpoints.map((d) => `<option value="${esc(d.id)}" ${app.patientZero === d.id ? 'selected' : ''}>${esc(d.id)} · ${esc(d.name)}</option>`).join('')}</select></label>
      <label class="row"><span class="muted" style="min-width:96px">Random seed</span><input type="number" id="seed" value="${app.seed}" min="1" style="width:90px"><button class="small ghost" id="seed-new" title="New seed">🎲</button></label>
      <div class="stack" style="margin-top:10px">
        <button class="primary" id="run-sim" style="width:100%">▶ Run simulation in the office</button>
        <div class="row"><button class="grow" id="run-mc" title="Run the scenario 300 times with different seeds">Validate (300 runs)</button><button class="grow" id="run-compare" title="Compare this attack against every preset and your current setup">Compare presets</button></div>
      </div>
      <p class="muted" style="font-size:12px">Colours: <span style="color:#ef4444">red</span> compromised, <span style="color:#f59e0b">amber</span> detected, <span style="color:#22c55e">green</span> blocked, <span style="color:#38bdf8">blue</span> isolated.</p>`;
  }

  // ------------------------------------------------------------------ log
  function logHtml() {
    const ev = app.player.events;
    if (!ev.length) return '<p class="muted">The step-by-step event log appears here once a simulation runs.</p>';
    const cur = app.player.index;
    return ev.map((e, i) => {
      const cls = `${i === cur - 1 ? 'current' : ''} ${i >= cur ? 'future' : ''}`;
      if (e.outcome === 'stage') return `<div class="log-stage" data-seek="${i + 1}">Stage ${e.stage + 1}: ${esc(e.message)}${e.technique ? ` · ${esc(e.technique)}` : ''}</div>`;
      return `<div class="log-item ${cls}" data-seek="${i + 1}"><span class="t">${clock(e.t)}</span><span class="dot" style="background:${OUTCOME_COLOR[e.outcome] || '#fff'}"></span>
        <span>${esc(e.message)}${e.byName ? `<div class="by">${esc(e.outcome)} by ${esc(e.byName)}</div>` : ''}</span></div>`;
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
    const el = e.target.closest('[data-profile],[data-seek],[data-apply-rec],button[id],#dropzone');
    if (!el) return;
    if (el.dataset.profile) { app.selectProfile(el.dataset.profile); return; }
    if (el.dataset.seek) { app.player.seek(Number(el.dataset.seek)); return; }
    if (el.dataset.applyRec) {
      const rec = app.sim?.report.recommendations.find((r) => r.id === el.dataset.applyRec);
      if (rec?.apply) {
        const cur = app.defences[rec.apply.defence];
        app.updateDefence(rec.apply.defence, { enabled: true, targets: 'all', params: { ...cur.params, ...(rec.apply.params || {}) } });
        toast(`${DEFENCE_BY_ID[rec.apply.defence].name} switched on. Run again to see the difference.`);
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
      case 'seed-new': app.seed = 1 + Math.floor(Math.random() * 99999); render(); break;
      case 'run-sim': app.run(); break;
      case 'run-mc': app.validate(); break;
      case 'run-compare': app.comparePresets(); break;
      case 'dl-report-md': download(`report-${app.sim.profile.id}.md`, reportMarkdown(app.sim, { twin: app.twin, defences: app.defences, mc: app.mc, compare: app.compare, defenceNames: Object.fromEntries(Object.entries(DEFENCE_BY_ID).map(([k, v]) => [k, v.name])) }), 'text/markdown'); break;
      case 'dl-report-json': download(`results-${app.sim.profile.id}.json`, JSON.stringify({ twin: app.twin.name, profile: app.sim.profile, seed: app.sim.seed, report: app.sim.report, events: app.sim.events, monteCarlo: app.mc, compare: app.compare }, null, 2)); break;
      default:
    }
  });

  body.addEventListener('change', (e) => {
    if (e.target.id === 'patient-zero') app.patientZero = e.target.value || null;
    if (e.target.id === 'seed') app.seed = Math.max(1, Number(e.target.value) || 1);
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
