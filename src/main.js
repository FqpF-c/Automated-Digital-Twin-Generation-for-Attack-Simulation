// Entry point: generates the digital twin from the config, loads the 3D office,
// and wires the defence / attack panels, the playback bar and the device inspector.
import './styles.css';
import defaultConfig from '../config/network.json';
import { generateTwin, TYPE_LABEL } from './twin/generator.js';
import { OfficeScene, STATUS_COLORS, STATUS_LABEL } from './scene/office.js';
import { DEFENCES, DEFENCE_BY_ID, PRESETS, emptyDefenceState, exampleCustomDefences, appliesTo } from './sim/defences.js';
import { simulate, monteCarlo } from './sim/engine.js';
import { createLeftPanel } from './ui/leftPanel.js';
import { createRightPanel } from './ui/rightPanel.js';
import { esc, toast, store, clock } from './ui/util.js';

const builtinProfiles = Object.values(import.meta.glob('../profiles/*.json', { eager: true, import: 'default' }))
  .sort((a, b) => a.name.localeCompare(b.name));

const $ = (id) => document.getElementById(id);

const app = {
  defaultConfig,
  config: store.get('config', structuredClone(defaultConfig)),
  twin: null,
  twinWarnings: [],
  defences: null,
  custom: store.get('custom', exampleCustomDefences()),
  userProfiles: store.get('profiles', []),
  profileId: store.get('profileId', 'ransomware-operator'),
  patientZero: null,
  seed: 42,
  sim: null,
  mc: null,
  compare: null,
  selected: null,

  get profiles() {
    return [...builtinProfiles, ...this.userProfiles.map((p) => ({ ...p, user: true }))];
  },
  profile() {
    return this.profiles.find((p) => p.id === this.profileId) || this.profiles[0];
  },
  input(defences = this.defences, extra = {}) {
    return {
      twin: this.twin,
      defences,
      customDefences: this.custom,
      profile: this.profile(),
      options: { seed: this.seed, patientZero: this.patientZero, ...extra },
    };
  },

  // ---------------------------------------------------------------- twin
  loadConfig(cfg, { silent = false } = {}) {
    const res = generateTwin(cfg);
    if (!res.ok) {
      toast(`Config has errors: ${res.errors.join('; ')}`, 'error');
      return false;
    }
    this.config = cfg;
    this.twin = res.twin;
    this.twinWarnings = res.warnings;
    store.set('config', cfg);
    // forget per-device targets that no longer exist
    if (this.defences) {
      for (const s of Object.values(this.defences)) if (Array.isArray(s.targets)) s.targets = s.targets.filter((id) => res.twin.devices.some((d) => d.id === id));
    }
    if (this.scene?.root) {
      const map = this.scene.setTwin(this.twin);
      const unmapped = this.twin.devices.filter((d) => !map[d.id]).map((d) => d.id);
      if (unmapped.length) this.twinWarnings = [...this.twinWarnings, `Not shown in the 3D office (no free desk or slot): ${unmapped.join(', ')}. They are still simulated.`];
    }
    this.clearResults();
    $('twin-name').textContent = `${this.twin.name} · ${this.twin.devices.length} devices`;
    if (!silent) toast(`Twin generated: ${this.twin.devices.length} devices, ${this.twin.summary.vulnerabilities} known weaknesses`);
    this.renderAll();
    return true;
  },

  // ---------------------------------------------------------------- defences
  setDefences(state, merge = false) {
    const base = emptyDefenceState();
    for (const [id, s] of Object.entries(state || {})) {
      if (!base[id]) continue;
      base[id] = { ...base[id], ...s, params: { ...base[id].params, ...(s.params || {}) } };
    }
    this.defences = merge ? { ...this.defences, ...base } : base;
    this.defencesChanged();
  },
  updateDefence(id, patch) {
    this.defences[id] = { ...this.defences[id], ...patch };
    this.defencesChanged();
  },
  toggleHostDefence(id, devId) {
    const s = this.defences[id];
    const def = DEFENCE_BY_ID[id];
    const eligible = this.twin.devices.filter((d) => !def.appliesTo || def.appliesTo.includes(d.type)).map((d) => d.id);
    let list = s.targets === 'all' ? (s.enabled ? [...eligible] : []) : [...(s.targets || [])];
    list = list.includes(devId) ? list.filter((x) => x !== devId) : [...list, devId];
    if (!list.length) this.updateDefence(id, { enabled: false, targets: 'all' });
    else this.updateDefence(id, { enabled: true, targets: list.length === eligible.length ? 'all' : list });
  },
  defencesChanged() {
    store.set('defences', this.defences);
    this.markStale();
    this.left.render();
    if (this.selected) this.showDeviceCard(this.selected);
  },
  customChanged() {
    store.set('custom', this.custom);
    this.markStale();
    this.left.render();
  },
  markStale() {
    if (this.sim) $('now').textContent = 'Defences changed. Press Run to test the new setup.';
    this.mc = null;
    this.compare = null;
  },

  // ---------------------------------------------------------------- profiles
  selectProfile(id) {
    this.profileId = id;
    store.set('profileId', id);
    this.right.render();
  },
  addProfile(p) {
    const clean = { ...p };
    delete clean.user;
    if (!clean.id) clean.id = `profile-${Date.now().toString(36)}`;
    if (builtinProfiles.some((b) => b.id === clean.id)) clean.id = `${clean.id}-custom`;
    this.userProfiles = [...this.userProfiles.filter((x) => x.id !== clean.id), clean];
    store.set('profiles', this.userProfiles);
    this.selectProfile(clean.id);
  },
  removeProfile(id) {
    this.userProfiles = this.userProfiles.filter((x) => x.id !== id);
    store.set('profiles', this.userProfiles);
    this.selectProfile(builtinProfiles[0].id);
  },

  // ---------------------------------------------------------------- running
  run() {
    try {
      this.sim = simulate(this.input());
    } catch (err) {
      toast(err.message, 'error');
      return;
    }
    this.mc = null;
    this.compare = null;
    this.player.load(this.sim.events);
    this.right.show('log');
    this.player.play();
  },
  validate() {
    const t0 = performance.now();
    try {
      this.mc = monteCarlo(this.input(), 300);
    } catch (err) {
      toast(err.message, 'error');
      return;
    }
    toast(`300 runs in ${Math.round(performance.now() - t0)} ms`);
    if (!this.sim) {
      this.sim = simulate(this.input());
      this.player.load(this.sim.events);
      this.player.seek(this.sim.events.length);
    }
    this.right.show('results');
  },
  comparePresets() {
    const rows = Object.entries(PRESETS).map(([id, p]) => {
      const mc = monteCarlo(this.input(p.build()), 150);
      return { id, name: p.name, meanScore: mc.meanScore, objectiveRate: mc.objectiveRate };
    });
    const cur = monteCarlo(this.input(), 150);
    rows.push({ id: 'current', name: 'Your current setup', meanScore: cur.meanScore, objectiveRate: cur.objectiveRate, current: true });
    this.compare = rows;
    if (!this.sim) {
      this.sim = simulate(this.input());
      this.player.load(this.sim.events);
      this.player.seek(this.sim.events.length);
    }
    this.right.show('results');
  },
  clearResults() {
    this.sim = null;
    this.mc = null;
    this.compare = null;
    this.player?.load([]);
  },

  // ---------------------------------------------------------------- devices
  selectDevice(id, focus = false) {
    this.selected = id;
    this.scene.select(id);
    if (id && focus) this.scene.focusDevice(id);
    this.showDeviceCard(id);
    this.left.render();
  },
  showDeviceCard(id) {
    const card = $('device-card');
    const d = id && this.twin.devices.find((x) => x.id === id);
    if (!d) {
      card.classList.add('hidden');
      return;
    }
    const st = this.scene.visualStatus(id);
    const hostDefs = DEFENCES.filter((x) => x.scope === 'host' && (!x.appliesTo || x.appliesTo.includes(d.type)));
    const subnet = this.twin.subnets.find((s) => s.id === d.subnet);
    const fwd = this.twin.perimeter.portForwards.filter((f) => f.to === d.id);
    const simHost = this.sim?.devices[id];
    card.innerHTML = `
      <button class="small ghost close" data-close-card title="Close">✕</button>
      <div class="row"><span class="dot" style="background:${STATUS_COLORS[st]}"></span><b>${esc(d.id)}</b><span class="badge">${esc(TYPE_LABEL[d.type] || d.type)}</span></div>
      <div style="margin-top:2px">${esc(d.name)}</div>
      <div class="kv">
        <span>Status</span><span style="color:${STATUS_COLORS[st]}">${esc(STATUS_LABEL[st] || st)}</span>
        <span>OS</span><span>${esc(d.os)}</span>
        <span>IP / MAC</span><span class="mono">${esc(d.ip)}${d.ipSource === 'dhcp' ? ' (DHCP)' : ''}<br>${esc(d.mac)}</span>
        <span>Network</span><span>${esc(subnet?.name || d.subnet)} · VLAN ${esc(d.vlan ?? '-')}</span>
        ${d.user ? `<span>User</span><span>${esc(d.user)}${d.admin ? ' <span class="badge amber">admin</span>' : ''}</span>` : ''}
        <span>Criticality</span><span>${'●'.repeat(d.criticality)}${'○'.repeat(5 - d.criticality)}</span>
        <span>Services</span><span class="mono">${d.services.length ? d.services.map((s) => `${s.port}/${s.proto} ${esc(s.name)}`).join('<br>') : 'none listening'}</span>
        ${d.data.length ? `<span>Data</span><span>${d.data.map(esc).join(', ')}</span>` : ''}
        ${fwd.length ? `<span>Exposed</span><span style="color:#fca5a5">${fwd.map((f) => `${f.port}/${f.proto} from internet`).join(', ')}</span>` : ''}
      </div>
      ${d.vulns.length ? `<div class="muted" style="font-size:12px">Known weaknesses</div>${d.vulns.map((v) => `<div style="font-size:12px;margin-top:3px"><span class="badge ${v.severity === 'critical' ? 'red' : 'amber'}">${esc(v.severity)}</span> ${esc(v.id)}: ${esc(v.name)}</div>`).join('')}` : '<div class="muted" style="font-size:12px">No known weaknesses in the catalogue.</div>'}
      ${simHost ? `<div class="muted" style="font-size:12px;margin-top:8px">Last simulation</div><div style="font-size:12px">${simHost.compromisedAt !== null ? `Compromised at ${clock(simHost.compromisedAt)}` : 'Not compromised'}${simHost.detectedAt !== null && simHost.detectedAt !== undefined ? `, detected at ${clock(simHost.detectedAt)}` : ''}${simHost.blocked ? `, ${simHost.blocked} attempts blocked` : ''}.</div>` : ''}
      ${hostDefs.length ? `<div class="muted" style="font-size:12px;margin-top:8px">Host controls on this device</div><div class="chips">${hostDefs.map((x) => `<span class="chip ${appliesTo(this.defences, x.id, d) ? 'on' : ''}" data-host-def="${x.id}" title="${esc(x.description)}">${esc(x.name.split(' (')[0])}</span>`).join('')}</div>` : ''}`;
    card.classList.remove('hidden');
  },

  renderAll() {
    this.left?.render();
    this.right?.render();
    if (this.selected) this.showDeviceCard(this.selected);
  },
};

// ------------------------------------------------------------------ playback
function createPlayer() {
  const p = {
    events: [],
    index: 0,
    playing: false,
    timer: null,
    load(events) {
      this.pause();
      this.events = [...events].sort((a, b) => a.t - b.t || a.seq - b.seq);
      this.index = 0;
      app.scene.resetStates();
      const scrub = $('scrub');
      scrub.max = this.events.length;
      scrub.value = 0;
      this.ui();
    },
    speed() {
      return Number($('speed').value) || 1;
    },
    applyNext(animate = true) {
      const e = this.events[this.index++];
      if (!e) return;
      for (const eff of e.effects) app.scene.applyEffect(eff);
      if (animate) {
        if (e.src && e.dst && e.outcome !== 'stage') app.scene.sendPacket(e.src, e.dst, e.outcome === 'detected' ? 'detected' : e.outcome, this.speed());
        else if (e.dst && ['blocked', 'detected', 'contained'].includes(e.outcome)) app.scene.pulseDevice(e.dst, { blocked: '#22c55e', detected: '#f59e0b', contained: '#38bdf8' }[e.outcome]);
        $('now').innerHTML = e.outcome === 'stage'
          ? `<b>Stage ${e.stage + 1}:</b> ${esc(e.message)}${e.technique ? ` <span class="dim">(${esc(e.technique)} ${esc(e.techniqueName || '')})</span>` : ''}`
          : `${esc(e.message)}${e.byName ? ` <span class="dim">· ${esc(e.byName)}</span>` : ''}`;
      }
    },
    step() {
      if (this.index >= this.events.length) return this.finish();
      this.applyNext(true);
      this.ui();
      if (this.index >= this.events.length) this.finish();
    },
    tick() {
      if (!this.playing) return;
      this.step();
      if (!this.playing) return;
      const next = this.events[this.index];
      const base = next?.outcome === 'stage' ? 900 : 620;
      this.timer = setTimeout(() => this.tick(), base / this.speed());
    },
    play() {
      if (!this.events.length) return app.run();
      if (this.index >= this.events.length) this.seek(0);
      this.playing = true;
      this.ui();
      this.tick();
    },
    pause() {
      this.playing = false;
      clearTimeout(this.timer);
      this.ui();
    },
    seek(n) {
      this.pause();
      app.scene.resetStates();
      this.index = 0;
      const target = Math.max(0, Math.min(n, this.events.length));
      while (this.index < target) this.applyNext(false);
      const e = this.events[this.index - 1];
      $('now').textContent = e ? e.message : 'Ready.';
      this.ui();
      if (this.index >= this.events.length && this.events.length) this.finish(false);
    },
    finish(switchTab = true) {
      this.pause();
      if (!app.sim) return;
      const r = app.sim.report;
      $('now').innerHTML = `<b>Finished.</b> Score ${r.score}/100 (grade ${r.grade}). ${esc(r.verdict)}`;
      if (switchTab) app.right.show('results');
    },
    ui() {
      $('btn-play').textContent = this.playing ? '❚❚ Pause' : this.events.length && this.index < this.events.length ? '▶ Play' : '▶ Run';
      $('scrub').value = this.index;
      const e = this.events[this.index - 1];
      $('clock').textContent = clock(e?.t || 0);
      if (app.right?.tab === 'log') app.right.render();
      if (app.selected) app.showDeviceCard(app.selected);
    },
  };
  $('btn-play').onclick = () => (p.playing ? p.pause() : p.play());
  $('btn-step').onclick = () => { p.pause(); if (!p.events.length) { app.run(); p.pause(); } else p.step(); };
  $('btn-reset').onclick = () => { p.seek(0); $('now').textContent = 'Office reset. Press Play to replay the attack, or Run after changing defences.'; };
  $('scrub').oninput = (e) => p.seek(Number(e.target.value));
  return p;
}

// ------------------------------------------------------------------ chrome
function wireChrome() {
  const toggle = (btnId, panelId) => {
    $(btnId).onclick = () => $(panelId).classList.toggle('collapsed');
  };
  toggle('btn-toggle-left', 'left-panel');
  toggle('btn-toggle-right', 'right-panel');
  $('btn-links').onclick = (e) => {
    const on = e.currentTarget.getAttribute('aria-pressed') !== 'true';
    e.currentTarget.setAttribute('aria-pressed', on);
    app.scene.setLinksVisible(on);
  };
  $('btn-bloom').onclick = (e) => {
    const on = e.currentTarget.getAttribute('aria-pressed') !== 'true';
    e.currentTarget.setAttribute('aria-pressed', on);
    app.scene.setBloom(on);
  };
  $('btn-reset-view').onclick = () => app.scene.resetView();
  $('legend').innerHTML = ['clean', 'delivered', 'compromised', 'detected', 'blocked', 'contained', 'encrypted']
    .map((s) => `<span><i class="dot" style="background:${STATUS_COLORS[s]}"></i>${STATUS_LABEL[s]}</span>`).join('');

  $('device-card').addEventListener('click', (e) => {
    if (e.target.closest('[data-close-card]')) return app.selectDevice(null);
    const chip = e.target.closest('[data-host-def]');
    if (chip) app.toggleHostDefence(chip.dataset.hostDef, app.selected);
  });

  window.addEventListener('keydown', (e) => {
    if (e.target.matches('input, textarea, select')) return;
    if (e.code === 'Space') { e.preventDefault(); $('btn-play').click(); }
    if (e.key === 'ArrowRight') $('btn-step').click();
    if (e.key === 'Escape') { app.selectDevice(null); $('modal').classList.add('hidden'); }
    if (e.key === 'r' || e.key === 'R') app.scene.resetView();
  });
}

function showTooltip(id, x, y) {
  const tip = $('tooltip');
  if (!id) return tip.classList.add('hidden');
  const d = app.twin.devices.find((v) => v.id === id);
  const st = app.scene.visualStatus(id);
  tip.innerHTML = `<b>${esc(id)}</b> ${esc(d?.name || '')}<br><span style="color:${STATUS_COLORS[st]}">${esc(STATUS_LABEL[st] || st)}</span> <span class="dim">${esc(d?.ip || '')}</span>`;
  tip.style.left = `${x + 14}px`;
  tip.style.top = `${y + 14}px`;
  tip.classList.remove('hidden');
}

// ------------------------------------------------------------------ boot
async function boot() {
  app.scene = new OfficeScene($('scene'), {
    onSelect: (id) => app.selectDevice(id),
    onHover: showTooltip,
  });
  const savedDefences = store.get('defences', null);
  app.defences = emptyDefenceState();
  app.left = createLeftPanel(app);
  app.right = createRightPanel(app);
  app.player = createPlayer();
  wireChrome();

  if (!app.loadConfig(app.config, { silent: true })) app.loadConfig(structuredClone(defaultConfig), { silent: true });
  app.setDefences(savedDefences || PRESETS.typical.build());
  if (!app.profiles.some((p) => p.id === app.profileId)) app.profileId = builtinProfiles[0].id;

  try {
    await app.scene.load(`${import.meta.env.BASE_URL}models/office.glb`);
    app.loadConfig(app.config, { silent: true });
  } catch (err) {
    console.error(err);
    toast(`Could not load the 3D office: ${err.message}`, 'error');
  }
  $('loading').classList.add('hidden');
  app.renderAll();
}

boot();
