// Entry point: generates the digital twin from the config, loads the 3D office,
// and wires the defence / attack panels, the playback bar and the device inspector.
import './styles.css';
import defaultConfig from '../config/network.json';
import { generateTwin, TYPE_LABEL } from './twin/generator.js';
import { OfficeScene } from './scene/office.js';
import { DEFENCES, DEFENCE_BY_ID, PRESETS, emptyDefenceState, exampleCustomDefences, appliesTo, matchPreset } from './sim/defences.js';
import { simulate, monteCarlo } from './sim/engine.js';
import { createLeftPanel } from './ui/leftPanel.js';
import { createRightPanel } from './ui/rightPanel.js';
import { esc, toast, store, clock, renderInto, ICONS } from './ui/util.js';
import { STATUS_COLORS, STATUS_LABEL, applyTheme } from './ui/theme.js';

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
  stale: false, // the setup changed after the results on screen were produced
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
    this.mc = null;
    this.compare = null;
    if (this.sim) {
      this.stale = true;
      this.player.pause();
      $('now').textContent = 'The setup changed. Run the simulation again to test it.';
    }
    this.renderContext();
    if (this.right?.tab === 'results') this.right.render();
  },

  // ---------------------------------------------------------------- profiles
  selectProfile(id) {
    this.profileId = id;
    store.set('profileId', id);
    this.markStale();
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
    this.stale = false;
    this.mc = null;
    this.compare = null;
    this.player.load(this.sim.events);
    this.right.show('log');
    this.player.play();
  },
  /** Repeats and comparisons sit beside a single run, so make sure that run matches the setup. */
  ensureRun() {
    if (this.sim && !this.stale) return;
    this.sim = simulate(this.input());
    this.stale = false;
    this.player.load(this.sim.events);
    this.player.seek(this.sim.events.length);
  },
  validate() {
    try {
      this.mc = monteCarlo(this.input(), 300);
    } catch (err) {
      toast(err.message, 'error');
      return;
    }
    this.ensureRun();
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
    this.ensureRun();
    this.right.show('results');
  },
  clearResults() {
    this.sim = null;
    this.stale = false;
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
    renderInto(card, `
      <div class="head"><div class="grow"><b>${esc(d.id)}</b><span class="muted">${esc(d.name)}</span></div><button class="icon" data-close-card title="Close" aria-label="Close">${ICONS.close}</button></div>
      <dl class="facts">
        <div><dt>Status</dt><dd><span class="dot" style="background:${STATUS_COLORS[st]}"></span> ${esc(STATUS_LABEL[st] || st)}</dd></div>
        <div><dt>Type</dt><dd>${esc(TYPE_LABEL[d.type] || d.type)}, ${esc(d.os)}</dd></div>
        ${d.user ? `<div><dt>User</dt><dd>${esc(d.user)}</dd></div>` : ''}
        <div><dt>Network</dt><dd>${esc(subnet?.name || d.subnet)}, VLAN ${esc(d.vlan ?? 'none')}</dd></div>
        <div><dt>Address</dt><dd class="mono">${esc(d.ip)}<br>${esc(d.mac)}</dd></div>
        <div><dt>Services</dt><dd class="mono">${d.services.length ? d.services.map((s) => `${esc(s.name)} ${s.port}`).join('<br>') : 'none'}</dd></div>
        ${d.data.length ? `<div><dt>Data held</dt><dd>${d.data.map(esc).join(', ')}</dd></div>` : ''}
        <div><dt>Importance</dt><dd>${d.criticality} of 5</dd></div>
        ${fwd.length ? `<div><dt>Open to internet</dt><dd class="o-bad">${fwd.map((f) => `port ${f.port}`).join(', ')}</dd></div>` : ''}
      </dl>
      ${simHost ? `<h2>${this.stale ? 'Previous run' : 'This run'}</h2><div>${simHost.compromisedAt !== null ? `Compromised at ${clock(simHost.compromisedAt)}` : 'Not compromised'}${simHost.detectedAt !== null && simHost.detectedAt !== undefined ? `, detected at ${clock(simHost.detectedAt)}` : ''}${simHost.blocked ? `, ${simHost.blocked} ${simHost.blocked === 1 ? 'attempt' : 'attempts'} blocked` : ''}.</div>` : ''}
      <h2>Known weaknesses</h2>
      ${d.vulns.length ? d.vulns.map((v) => `<div class="vuln"><span class="outcome ${v.severity === 'critical' ? 'o-bad' : 'o-warn'}">${esc(v.severity[0].toUpperCase() + v.severity.slice(1))}</span> ${esc(v.name)} <span class="mono muted">${esc(v.id)}</span></div>`).join('') : '<div class="muted">None in the catalogue.</div>'}
      ${hostDefs.length ? `<h2>Protection on this device</h2><div class="chips">${hostDefs.map((x) => { const on = appliesTo(this.defences, x.id, d); return `<button class="chip ${on ? 'on' : ''}" aria-pressed="${on}" data-host-def="${x.id}" title="${esc(x.description)}">${esc(x.name.split(' (')[0])}</button>`; }).join('')}</div>` : ''}`);
    card.classList.remove('hidden');
  },

  /** Top bar summary: what will be attacked, by what, with which defences. */
  renderContext() {
    if (!this.twin || !this.defences) return;
    const preset = matchPreset(this.defences);
    const extra = this.custom.filter((c) => c.enabled !== false).length;
    const def = `${preset ? PRESETS[preset].name.split(' (')[0] : 'Custom mix'}${extra ? ` + ${extra} custom` : ''}`;
    $('context').innerHTML = [['twin', 'Network', this.twin.name], ['attack', 'Attack', this.profile()?.name || ''], ['defences', 'Defences', def]]
      .map(([go, k, v]) => `<button data-go="${go}" title="${esc(k)}: ${esc(v)}"><span>${k}</span>${esc(v)}</button>`).join('');
  },

  renderAll() {
    this.renderContext();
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
      scrub.disabled = !this.events.length;
      $('stage-marks').innerHTML = this.events.map((e, i) => (e.outcome === 'stage' ? `<i style="left:${(i / this.events.length) * 100}%" title="${esc(e.message)}"></i>` : '')).join('');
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
        else if (e.dst && ['blocked', 'detected', 'contained'].includes(e.outcome)) app.scene.pulseDevice(e.dst, STATUS_COLORS[e.outcome]);
        $('now').innerHTML = e.outcome === 'stage'
          ? `<b>${e.stage + 1}. ${esc(e.message)}</b>${e.technique ? ` <span class="muted">${esc(e.technique)} ${esc(e.techniqueName || '')}</span>` : ''}`
          : `${esc(e.message)}${e.byName ? ` <span class="muted">(${esc(e.byName)})</span>` : ''}`;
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
      $('now').innerHTML = `<b>Finished with a score of ${r.score}.</b> ${esc(r.verdict)}`;
      if (switchTab) app.right.show('results');
    },
    ui() {
      $('btn-play').innerHTML = this.playing ? ICONS.pause : ICONS.play;
      $('btn-play').setAttribute('aria-label', this.playing ? 'Pause' : 'Play');
      for (const id of ['btn-play', 'btn-step', 'btn-reset']) $(id).disabled = !this.events.length;
      $('scrub').value = this.index;
      const e = this.events[this.index - 1];
      $('clock').textContent = clock(e?.t || 0);
      if (app.right?.tab === 'log') app.right.render();
      if (app.selected) app.showDeviceCard(app.selected);
    },
  };
  $('btn-play').onclick = () => (p.playing ? p.pause() : p.play());
  $('btn-step').innerHTML = ICONS.step;
  $('btn-reset').innerHTML = ICONS.restart;
  $('btn-step').onclick = () => { p.pause(); p.step(); };
  $('btn-reset').onclick = () => { p.seek(0); $('now').textContent = 'Back at the start. Press play to watch the attack again.'; };
  $('scrub').oninput = (e) => p.seek(Number(e.target.value));
  return p;
}

// ------------------------------------------------------------------ chrome
function wireChrome() {
  const toggle = (btnId, cls) => {
    $(btnId).onclick = () => $(btnId).setAttribute('aria-pressed', !$('shell').classList.toggle(cls));
  };
  toggle('btn-toggle-left', 'no-left');
  toggle('btn-toggle-right', 'no-right');
  const viewToggle = (btnId, fn) => {
    $(btnId).onclick = () => {
      const on = $(btnId).getAttribute('aria-pressed') !== 'true';
      $(btnId).setAttribute('aria-pressed', on);
      fn(on);
    };
  };
  viewToggle('btn-links', (on) => app.scene.setLinksVisible(on));
  viewToggle('btn-labels', (on) => app.scene.setLabelsVisible(on));
  $('btn-reset-view').onclick = () => app.scene.resetView();
  $('run-sim').onclick = () => app.run();
  $('context').onclick = (e) => {
    const go = e.target.closest('[data-go]')?.dataset.go;
    if (!go) return;
    const side = go === 'attack' ? 'right' : 'left';
    $('shell').classList.remove(`no-${side}`);
    $(`btn-toggle-${side}`).setAttribute('aria-pressed', true);
    app[side].show(go);
  };
  $('legend').innerHTML = [['clean', 'Online'], ['delivered', 'Delivered'], ['compromised', 'Compromised'], ['detected', 'Detected'], ['blocked', 'Blocked'], ['contained', 'Isolated'], ['encrypted', 'Encrypted'], ['impacted', 'Data accessed']]
    .map(([s, l]) => `<span><i class="dot" style="background:${STATUS_COLORS[s]}"></i>${l}</span>`).join('');

  $('device-card').addEventListener('click', (e) => {
    if (e.target.closest('[data-close-card]')) return app.selectDevice(null);
    const chip = e.target.closest('[data-host-def]');
    if (chip) app.toggleHostDefence(chip.dataset.hostDef, app.selected);
  });

  window.addEventListener('keydown', (e) => {
    if (e.target.matches('input, textarea, select') || !$('modal').classList.contains('hidden') || e.ctrlKey || e.metaKey || e.altKey) return;
    if (e.code === 'Space' && !e.target.matches('button, summary, a')) { e.preventDefault(); app.player.events.length ? $('btn-play').click() : app.run(); }
    if (e.key === 'ArrowRight') $('btn-step').click();
    if (e.key === 'Escape') app.selectDevice(null);
    if (e.key === 'r' || e.key === 'R') app.scene.resetView();
  });
}

function showTooltip(id, x, y) {
  const tip = $('tooltip');
  if (!id) return tip.classList.add('hidden');
  const d = app.twin.devices.find((v) => v.id === id);
  const st = app.scene.visualStatus(id);
  tip.innerHTML = `${esc(d?.name || id)}<br>${esc(STATUS_LABEL[st] || st)}`;
  tip.style.left = `${x + 14}px`;
  tip.style.top = `${y + 14}px`;
  tip.classList.remove('hidden');
}

// ------------------------------------------------------------------ boot
async function boot() {
  applyTheme();
  app.scene = new OfficeScene($('scene'), {
    labels: $('labels'),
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
