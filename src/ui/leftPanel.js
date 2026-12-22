// Left panel: the generated twin, built-in defences and user-defined firewalls / IDS / IPS.
import { esc, download, pickFile, editJson, toast, renderInto, markTab, ICONS } from './util.js';
import { STATUS_COLORS, STATUS_LABEL } from './theme.js';
import { nmapXmlToConfig } from '../twin/nmap.js';
import { DEFENCES, DEFENCE_BY_ID, PRESETS, matchPreset, CUSTOM_KINDS, validateCustomDefence } from '../sim/defences.js';

const BEHAVIOURS_NET = ['any', 'scan', 'exploit', 'lateral', 'bruteforce', 'c2', 'exfiltration', 'ddos'];
const BEHAVIOURS_HOST = ['any', 'execute', 'credential_access', 'persistence', 'privilege_escalation', 'encryption', 'collection'];

export function createLeftPanel(app) {
  const body = document.getElementById('left-body');
  let tab = 'twin';
  const openDefs = new Set();

  document.querySelectorAll('#left-panel .tabs button').forEach((b) => {
    b.onclick = () => {
      if (tab !== b.dataset.tab) body.scrollTop = 0;
      tab = b.dataset.tab;
      markTab('left-panel', tab);
      render();
    };
  });

  function render() {
    renderInto(body, tab === 'twin' ? twinHtml() : tab === 'defences' ? defencesHtml() : customHtml());
  }

  // ------------------------------------------------------------------ network
  function twinHtml() {
    const t = app.twin;
    const s = t.summary;
    const plural = (n, one, many) => (n === 1 ? one : many);
    return `
      <div class="summary">
        <div><b>${s.devices}</b>${plural(s.devices, 'device', 'devices')}</div>
        <div><b>${s.subnets}</b>${plural(s.subnets, 'subnet', 'subnets')}</div>
        <div><b>${s.vulnerabilities}</b>known ${plural(s.vulnerabilities, 'weakness', 'weaknesses')}</div>
      </div>
      ${s.exposedServices.length ? `<div class="note bad">Reachable from the internet: <b class="mono">${s.exposedServices.map(esc).join(', ')}</b></div>` : ''}
      ${app.twinWarnings.length ? `<div class="note">Check this network<ul>${app.twinWarnings.map((w) => `<li>${esc(w)}</li>`).join('')}</ul></div>` : ''}
      ${t.subnets.map((sn) => `
        <div class="group"><span>${esc(sn.name || sn.id)}</span><span class="mono">${esc(sn.cidr)}</span></div>
        <div class="list">${sn.hosts.map((id) => {
          const d = t.devices.find((x) => x.id === id);
          const mapped = app.scene.deviceToSlot[id];
          const st = mapped ? app.scene.visualStatus(id) : 'unmapped';
          return `<button class="item dev ${app.selected === id ? 'sel' : ''}" data-dev="${esc(id)}" title="${mapped ? `${esc(d.ip || 'No address')}, ${esc(STATUS_LABEL[st].toLowerCase())}` : 'Simulated, but there is no free place for it in the 3D office'}">
            <span class="dot" style="background:${STATUS_COLORS[st]}"></span><span class="id">${esc(id)}</span>
            <span class="name grow">${esc(d.name)}</span></button>`;
        }).join('')}</div>`).join('')}
      <h2>Use a different network</h2>
      <p class="muted">The twin is rebuilt from a config file or an nmap scan of a network you are allowed to test.</p>
      <div class="btn-row">
        <button id="twin-nmap">Import nmap scan</button>
        <button id="twin-load">Load config</button>
        <button id="twin-edit">Edit config</button>
        <button id="twin-export">Export config</button>
        <button id="twin-reset">Restore sample office</button>
      </div>`;
  }

  // ------------------------------------------------------------------ defences
  function defencesHtml() {
    const cats = [...new Set(DEFENCES.map((d) => d.category))];
    const on = Object.values(app.defences).filter((x) => x.enabled).length;
    const active = matchPreset(app.defences);
    const short = { none: 'None', typical: 'Typical', recommended: 'Recommended', hardened: 'Hardened' };
    return `
      <div class="seg" role="group" aria-label="Defence preset">${Object.entries(PRESETS).map(([id, p]) => `<button data-preset="${id}" aria-pressed="${id === active}" title="${esc(p.name)}">${esc(short[id] || p.name)}</button>`).join('')}</div>
      <p class="muted" style="margin-top:9px">${active ? esc(PRESETS[active].name) : 'Your own mix'}: ${on} of ${DEFENCES.length} controls on.</p>
      ${cats.map((cat) => `<div class="group">${esc(cat)}</div><div class="list">${DEFENCES.filter((d) => d.category === cat).map(defHtml).join('')}</div>`).join('')}
      <div class="btn-row" style="margin-top:18px"><button id="def-import">Import defences</button><button id="def-export">Export defences</button></div>`;
  }

  function defHtml(d) {
    const s = app.defences[d.id];
    const open = openDefs.has(d.id);
    const params = Object.entries(d.params || {}).map(([k, p]) => {
      const v = s.params[k];
      const key = `${d.id}.${k}`;
      if (p.type === 'bool') return `<label class="field"><span>${esc(p.label)}</span><span><input type="checkbox" class="switch" data-param="${key}" ${v ? 'checked' : ''}></span></label>`;
      if (p.type === 'select') return `<label class="field"><span>${esc(p.label)}</span><select data-param="${key}">${p.options.map((o) => `<option ${o === v ? 'selected' : ''}>${esc(o)}</option>`).join('')}</select></label>`;
      if (p.type === 'range') return `<label class="field"><span>${esc(p.label)}</span><span class="inline"><input type="range" data-param="${key}" min="${p.min}" max="${p.max}" step="${p.step}" value="${v}" style="width:72px"><output class="mono">${v}</output></span></label>`;
      return '';
    }).join('');
    let targets = '';
    let scope = '';
    if (d.scope === 'host') {
      const eligible = app.twin.devices.filter((x) => !d.appliesTo || d.appliesTo.includes(x.type));
      const all = s.enabled && s.targets === 'all';
      if (s.enabled && Array.isArray(s.targets)) scope = `${s.targets.length} of ${eligible.length} devices`;
      targets = `<div style="margin-top:10px">Runs on</div><div class="chips"><button class="chip ${all ? 'on' : ''}" aria-pressed="${all}" data-target-all="${d.id}">All ${eligible.length}</button>${eligible.map((x) => {
        const isOn = all || (s.enabled && Array.isArray(s.targets) && s.targets.includes(x.id));
        return `<button class="chip ${isOn ? 'on' : ''}" aria-pressed="${isOn}" data-target="${d.id}" data-dev-id="${esc(x.id)}">${esc(x.id)}</button>`;
      }).join('')}</div>`;
    }
    return `<div class="def">
      <div class="def-head"><input type="checkbox" class="switch" data-enable="${d.id}" ${s.enabled ? 'checked' : ''} aria-label="${esc(d.name)}">
        <button class="item" data-open="${d.id}" aria-expanded="${open}"><span class="grow">${esc(d.name)}</span><span class="muted">${scope}</span><span class="chev">${ICONS.chevron}</span></button></div>
      ${open ? `<div class="def-body">${esc(d.description)}${params}${targets}</div>` : ''}
    </div>`;
  }

  // ------------------------------------------------------------------ custom controls
  function customHtml() {
    const list = app.custom;
    const add = { firewall: 'Firewall', ids: 'IDS', ips: 'IPS', endpoint: 'Endpoint agent' };
    return `
      <p class="muted">Write your own rules. They are checked before the built-in controls.</p>
      <div class="btn-row">${Object.entries(add).map(([k, n]) => `<button data-add="${k}">Add ${esc(n)}</button>`).join('')}</div>
      ${list.length ? list.map(customCard).join('') : '<p class="empty" style="margin-top:14px">No custom controls yet. Add a firewall to try blocking traffic between two devices.</p>'}
      <details class="first"><summary>Rule syntax</summary><div class="muted">
        <p>Source and destination: <span class="mono">any</span>, <span class="mono">INTERNET</span>, a device such as <span class="mono">SRV-01</span>, <span class="mono">type:workstation</span> or <span class="mono">subnet:USERS</span>.</p>
        <p>Ports: <span class="mono">any</span>, <span class="mono">445</span> or <span class="mono">135-139,445</span>.</p>
        <p>A firewall applies its first matching rule, then the default action. An IDS only raises alerts; an IPS also blocks. Signatures match text in the attack profile.</p></div></details>
      <div class="btn-row" style="margin-top:14px"><button id="cust-import">Import rules</button><button id="cust-export">Export rules</button></div>`;
  }

  function customCard(c, i) {
    const problems = validateCustomDefence(c);
    const fw = c.kind === 'firewall';
    const host = c.kind === 'endpoint';
    const behaviours = host ? BEHAVIOURS_HOST : BEHAVIOURS_NET;
    const opts = (list, val) => list.map((o) => `<option value="${o}" ${o === val ? 'selected' : ''}>${o.replace(/_/g, ' ')}</option>`).join('');
    const rows = (c.rules || []).map((r, j) => {
      const k = `${i}.${j}`;
      const sel = (label, key, list, val, cls = '') => `<label class="${cls}">${label}<select data-rule="${k}.${key}">${opts(list, val)}</select></label>`;
      const text = (label, key, val, cls = '', extra = '') => `<label class="${cls}">${label}<input data-rule="${k}.${key}" value="${esc(val)}" ${extra}></label>`;
      const top = `<div class="rule-top"><span>Rule ${j + 1}</span><button data-del-rule="${k}" aria-label="Delete rule ${j + 1}" title="Delete rule">${ICONS.close}</button></div>`;
      if (fw) {
        return `<div class="rule">${top}${sel('Action', 'action', ['allow', 'deny'], r.action)}${sel('Protocol', 'proto', ['any', 'tcp', 'udp'], r.proto || 'any')}${text('Ports', 'ports', r.ports ?? 'any')}
          ${text('From', 'src', r.src ?? 'any', 'half')}${text('To', 'dst', r.dst ?? 'any', 'half')}</div>`;
      }
      return `<div class="rule">${top}${text('Name', 'name', r.name ?? '', 'wide')}${sel('Behaviour', 'behaviour', behaviours, r.behaviour || 'any', 'half')}
        ${host ? sel('Response', 'response', ['alert', 'block', 'isolate'], r.response || 'block', 'half') : text('Ports', 'ports', r.ports ?? 'any', 'half')}
        ${text('Signature (optional)', 'signature', r.signature ?? '', 'half')}${text('Confidence, 0 to 1', 'confidence', r.confidence ?? 0.8, 'half', 'type="number" min="0" max="1" step="0.05"')}</div>`;
    }).join('');
    return `<section class="control">
      <header><input type="checkbox" class="switch" data-cust-enable="${i}" ${c.enabled !== false ? 'checked' : ''} aria-label="Enable ${esc(c.name)}">
        <input type="text" data-cust="${i}.name" value="${esc(c.name)}" aria-label="Name"><span class="muted end">${esc(CUSTOM_KINDS[c.kind]?.split(' (')[0] || c.kind)}</span></header>
      <div class="inner">
        ${host ? '' : `<label class="field"><span>Placement</span><select data-cust="${i}.placement">${opts(['perimeter', 'internal', 'host'], c.placement)}</select></label>`}
        ${fw ? `<label class="field"><span>If no rule matches</span><select data-cust="${i}.defaultAction">${opts(['allow', 'deny'], c.defaultAction || 'allow')}</select></label>` : ''}
        ${host || c.placement === 'host' ? `<label class="field"><span>Runs on</span><input type="text" data-cust="${i}.targets" value="${esc((c.targets || []).join(', '))}" placeholder="all endpoints"></label>` : ''}
        ${rows || '<p class="muted" style="margin:10px 0 0">No rules yet.</p>'}
        ${problems.length ? `<p class="error">${problems.map(esc).join('; ')}</p>` : ''}
        <footer><button data-add-rule="${i}">Add rule</button><button data-edit-cust="${i}">Edit JSON</button><button data-dup-cust="${i}">Duplicate</button><button class="danger" data-del-cust="${i}">Delete</button></footer>
      </div>
    </section>`;
  }

  function newCustom(kind) {
    const n = app.custom.filter((c) => c.kind === kind).length + 1;
    const id = `custom-${kind}-${Date.now().toString(36)}`;
    if (kind === 'firewall') return { id, name: `My firewall ${n}`, kind, enabled: true, placement: 'internal', defaultAction: 'allow', rules: [{ action: 'deny', direction: 'any', proto: 'tcp', ports: '445', src: 'subnet:USERS', dst: 'subnet:USERS' }] };
    if (kind === 'endpoint') return { id, name: `My endpoint agent ${n}`, kind, enabled: true, placement: 'host', targets: [], rules: [{ name: 'Block credential dumping', behaviour: 'credential_access', response: 'block', confidence: 0.85 }] };
    return { id, name: `My ${kind.toUpperCase()} ${n}`, kind, enabled: true, placement: 'internal', rules: [{ name: 'SMB exploit', behaviour: 'exploit', ports: '445', confidence: 0.85 }] };
  }

  // ------------------------------------------------------------------ events
  body.addEventListener('click', async (e) => {
    const el = e.target.closest('[data-dev],[data-preset],[data-open],[data-target],[data-target-all],[data-add],[data-add-rule],[data-del-rule],[data-del-cust],[data-dup-cust],[data-edit-cust],button[id]');
    if (!el) return;
    const ds = el.dataset;
    if (ds.dev) return app.selectDevice(ds.dev, true);
    if (ds.preset) {
      app.setDefences(PRESETS[ds.preset].build());
      return
    }
    if (ds.open) {
      openDefs.has(ds.open) ? openDefs.delete(ds.open) : openDefs.add(ds.open);
      return render();
    }
    if (ds.targetAll) {
      const s = app.defences[ds.targetAll];
      const allOn = s.enabled && s.targets === 'all';
      app.updateDefence(ds.targetAll, allOn ? { enabled: false, targets: 'all' } : { enabled: true, targets: 'all' });
      return;
    }
    if (ds.target) return app.toggleHostDefence(ds.target, ds.devId);
    if (ds.add) {
      app.custom.push(newCustom(ds.add));
      app.customChanged();
      return;
    }
    if (ds.addRule) {
      const c = app.custom[+ds.addRule];
      c.rules = c.rules || [];
      c.rules.push(c.kind === 'firewall' ? { action: 'deny', direction: 'any', proto: 'tcp', ports: 'any', src: 'any', dst: 'any' } : { name: 'New rule', behaviour: 'any', ports: 'any', confidence: 0.8, ...(c.kind === 'endpoint' ? { response: 'alert' } : {}) });
      return app.customChanged();
    }
    if (ds.delRule) {
      const [i, j] = ds.delRule.split('.').map(Number);
      app.custom[i].rules.splice(j, 1);
      return app.customChanged();
    }
    if (ds.delCust) {
      app.custom.splice(+ds.delCust, 1);
      return app.customChanged();
    }
    if (ds.dupCust) {
      const c = structuredClone(app.custom[+ds.dupCust]);
      c.id = `${c.id}-copy-${Date.now().toString(36)}`;
      c.name = `${c.name} (copy)`;
      app.custom.splice(+ds.dupCust + 1, 0, c);
      return app.customChanged();
    }
    if (ds.editCust) {
      const v = await editJson('Edit custom control', app.custom[+ds.editCust]);
      if (v) {
        const p = validateCustomDefence(v);
        if (p.length) toast(`Saved with problems: ${p.join('; ')}`, 'error');
        app.custom[+ds.editCust] = v;
        app.customChanged();
      }
      return;
    }
    switch (el.id) {
      case 'twin-edit': {
        const v = await editJson('Network config', app.config, 'Edit subnets, devices, services and port forwards. The twin and the office are regenerated when you apply.');
        if (v) app.loadConfig(v);
        break;
      }
      case 'twin-load': {
        const f = await pickFile('.json,application/json');
        if (!f) break;
        try { app.loadConfig(JSON.parse(await f.text())); } catch (err) { toast(`Could not read ${f.name}: ${err.message}`, 'error'); }
        break;
      }
      case 'twin-nmap': {
        const f = await pickFile('.xml,text/xml');
        if (!f) break;
        try {
          const cfg = nmapXmlToConfig(await f.text(), { name: `Imported from ${f.name}` });
          if (!cfg.devices.length) throw new Error('no live hosts found in the scan');
          app.loadConfig(cfg);
        } catch (err) { toast(`Could not import ${f.name}: ${err.message}`, 'error'); }
        break;
      }
      case 'twin-export': download('network-config.json', JSON.stringify(app.config, null, 2)); break;
      case 'twin-reset': app.loadConfig(structuredClone(app.defaultConfig)); break;
      case 'def-export': download('defences.json', JSON.stringify({ defences: app.defences, custom: app.custom }, null, 2)); break;
      case 'def-import':
      case 'cust-import': {
        const f = await pickFile('.json,application/json');
        if (!f) break;
        try {
          const v = JSON.parse(await f.text());
          if (Array.isArray(v)) app.custom.push(...v);
          else if (v.kind) app.custom.push(v);
          else {
            if (v.defences) app.setDefences(v.defences, true);
            if (Array.isArray(v.custom)) app.custom = v.custom;
          }
          app.customChanged();
          toast(`Imported ${f.name}`);
        } catch (err) { toast(`Could not read ${f.name}: ${err.message}`, 'error'); }
        break;
      }
      case 'cust-export': download('custom-controls.json', JSON.stringify(app.custom, null, 2)); break;
      default:
    }
  });

  body.addEventListener('change', (e) => {
    const el = e.target;
    const ds = el.dataset;
    if (ds.enable) return app.updateDefence(ds.enable, { enabled: el.checked });
    if (ds.param) {
      const [id, k] = ds.param.split('.');
      const p = DEFENCE_BY_ID[id].params[k];
      const v = p.type === 'bool' ? el.checked : p.type === 'range' ? Number(el.value) : el.value;
      return app.updateDefence(id, { params: { ...app.defences[id].params, [k]: v } });
    }
    if (ds.custEnable) {
      app.custom[+ds.custEnable].enabled = el.checked;
      return app.customChanged();
    }
    if (ds.cust) {
      const [i, k] = ds.cust.split('.');
      const c = app.custom[+i];
      if (k === 'targets') c.targets = el.value.split(/[,\s]+/).map((x) => x.trim()).filter(Boolean);
      else c[k] = el.value;
      return app.customChanged();
    }
    if (ds.rule) {
      const [i, j, k] = ds.rule.split('.');
      const r = app.custom[+i].rules[+j];
      r[k] = k === 'confidence' ? Number(el.value) : el.value;
      if (k === 'signature' && !el.value) delete r.signature;
      return app.customChanged();
    }
  });

  // live readout for range sliders without re-rendering mid-drag
  body.addEventListener('input', (e) => {
    if (e.target.matches('input[type=range][data-param]')) e.target.nextElementSibling.textContent = e.target.value;
  });

  return { render, show(t) { document.querySelector(`#left-panel .tabs button[data-tab="${t}"]`)?.click(); } };
}
