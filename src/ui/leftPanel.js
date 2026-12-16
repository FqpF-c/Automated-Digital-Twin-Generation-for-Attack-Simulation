// Left panel: the generated twin, built-in defences and user-defined firewalls / IDS / IPS.
import { esc, download, pickFile, editJson, toast } from './util.js';
import { TYPE_LABEL } from '../twin/generator.js';
import { nmapXmlToConfig } from '../twin/nmap.js';
import { DEFENCES, DEFENCE_BY_ID, PRESETS, CUSTOM_KINDS, validateCustomDefence } from '../sim/defences.js';
import { STATUS_COLORS } from '../scene/office.js';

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
      document.querySelectorAll('#left-panel .tabs button').forEach((x) => x.classList.toggle('active', x === b));
      render();
    };
  });

  function render() {
    if (tab === 'twin') body.innerHTML = twinHtml();
    else if (tab === 'defences') body.innerHTML = defencesHtml();
    else body.innerHTML = customHtml();
  }

  // ------------------------------------------------------------------ twin
  function twinHtml() {
    const t = app.twin;
    const s = t.summary;
    const warn = app.twinWarnings.length ? `<div class="card" style="border-color:rgba(245,158,11,.45)"><b>Warnings</b><ul style="margin:4px 0 0 16px;padding:0" class="muted">${app.twinWarnings.map((w) => `<li>${esc(w)}</li>`).join('')}</ul></div>` : '';
    return `
      <p class="muted">${esc(t.description || 'Digital twin generated from the network configuration.')}</p>
      <div class="stat-grid">
        <div class="stat"><b>${s.devices}</b><span>devices</span></div>
        <div class="stat"><b>${s.subnets}</b><span>subnets / VLANs</span></div>
        <div class="stat"><b style="color:${s.vulnerabilities ? '#fcd34d' : '#86efac'}">${s.vulnerabilities}</b><span>known weaknesses</span></div>
      </div>
      ${s.exposedServices.length ? `<p class="muted" style="margin-top:8px">Exposed to the internet: ${s.exposedServices.map((x) => `<span class="badge red">${esc(x)}</span>`).join(' ')}</p>` : ''}
      ${warn}
      <div class="device-list">
      ${t.subnets.map((sn) => `
        <div class="subnet-title"><span>${esc(sn.name || sn.id)}</span><span class="mono">${esc(sn.cidr)} · VLAN ${esc(sn.vlan ?? '-')}</span></div>
        ${sn.hosts.map((id) => {
          const d = t.devices.find((x) => x.id === id);
          const st = app.scene.visualStatus(id);
          const mapped = app.scene.deviceToSlot[id];
          return `<div class="dev ${app.selected === id ? 'sel' : ''}" data-dev="${esc(id)}" title="${mapped ? 'Click to inspect' : 'Not shown in the 3D office (no free slot of this type)'}">
            <span class="dot" style="background:${STATUS_COLORS[mapped ? st : 'unmapped']}"></span>
            <span><b>${esc(id)}</b> <span class="dim">${esc(d.name)}</span></span>
            <span class="ip">${esc(d.ip || '')}</span></div>`;
        }).join('')}`).join('')}
      </div>
      <h2>Generate a twin</h2>
      <p class="muted">The office is rebuilt automatically from a config file. Devices are matched to the desks, rack and peripherals in the 3D model by id, then by type.</p>
      <div class="row wrap">
        <button class="small" id="twin-edit">Edit config</button>
        <button class="small" id="twin-load">Load config (.json)</button>
        <button class="small" id="twin-nmap">Import nmap scan (.xml)</button>
        <button class="small" id="twin-export">Export config</button>
        <button class="small" id="twin-reset">Restore sample office</button>
      </div>`;
  }

  // ------------------------------------------------------------------ defences
  function defencesHtml() {
    const st = app.defences;
    const cats = [...new Set(DEFENCES.map((d) => d.category))];
    const on = Object.values(st).filter((x) => x.enabled).length;
    return `
      <p class="muted">${on} of ${DEFENCES.length} built-in controls active. Start from a preset, then switch individual controls on or off. Host controls can be limited to chosen devices.</p>
      <div class="row wrap">${Object.entries(PRESETS).map(([id, p]) => `<button class="small" data-preset="${id}" title="${esc(p.name)}">${esc(p.name.split(' (')[0])}</button>`).join('')}</div>
      ${cats.map((cat) => `<div class="cat">${esc(cat)}</div>${DEFENCES.filter((d) => d.category === cat).map(defHtml).join('')}`).join('')}
      <div class="row wrap" style="margin-top:10px"><button class="small" id="def-export">Export defences</button><button class="small" id="def-import">Import defences</button></div>`;
  }

  function defHtml(d) {
    const s = app.defences[d.id];
    const open = openDefs.has(d.id);
    const params = Object.entries(d.params || {}).map(([k, p]) => {
      const v = s.params[k];
      if (p.type === 'bool') return `<label><span>${esc(p.label)}</span><input type="checkbox" data-param="${d.id}.${k}" ${v ? 'checked' : ''}></label>`;
      if (p.type === 'select') return `<label><span>${esc(p.label)}</span><select data-param="${d.id}.${k}">${p.options.map((o) => `<option ${o === v ? 'selected' : ''}>${esc(o)}</option>`).join('')}</select></label>`;
      if (p.type === 'range') return `<label><span>${esc(p.label)}</span><input type="range" data-param="${d.id}.${k}" min="${p.min}" max="${p.max}" step="${p.step}" value="${v}"><b class="mono">${v}</b></label>`;
      return '';
    }).join('');
    let targets = '';
    if (d.scope === 'host') {
      const eligible = app.twin.devices.filter((x) => !d.appliesTo || d.appliesTo.includes(x.type));
      const all = s.enabled && s.targets === 'all';
      targets = `<div style="margin-top:6px">Applies to: <span class="chip ${all ? 'on' : ''}" data-target-all="${d.id}">all eligible (${eligible.length})</span></div>
        <div class="chips">${eligible.map((x) => `<span class="chip ${all || (s.enabled && Array.isArray(s.targets) && s.targets.includes(x.id)) ? 'on' : ''}" data-target="${d.id}" data-dev-id="${esc(x.id)}">${esc(x.id)}</span>`).join('')}</div>`;
    }
    return `<div class="def ${s.enabled ? 'on' : ''}">
      <div class="def-head" data-open="${d.id}"><input type="checkbox" data-enable="${d.id}" ${s.enabled ? 'checked' : ''} aria-label="Enable ${esc(d.name)}">
        <span class="name">${esc(d.name)}</span><span class="badge">${d.scope === 'host' ? 'host' : 'network'}</span><span class="dim">${open ? '▾' : '▸'}</span></div>
      ${open ? `<div class="def-body">${esc(d.description)}${params}${targets}</div>` : ''}
    </div>`;
  }

  // ------------------------------------------------------------------ custom controls
  function customHtml() {
    const list = app.custom;
    return `
      <p class="muted">Add your own firewalls, IDS/IPS sensors and endpoint agents with real rules. They are evaluated before the built-in controls on every simulated connection and host action.</p>
      <div class="row wrap">${Object.entries(CUSTOM_KINDS).map(([k, n]) => `<button class="small" data-add="${k}">+ ${esc(n)}</button>`).join('')}</div>
      ${list.length ? list.map(customCard).join('') : '<p class="muted" style="margin-top:10px">No custom controls yet.</p>'}
      <div class="row wrap" style="margin-top:10px"><button class="small" id="cust-import">Import (.json)</button><button class="small" id="cust-export">Export</button></div>
      <details style="margin-top:10px"><summary class="muted">Selector and rule syntax</summary><div class="muted" style="font-size:12px;line-height:1.5">
      Source and destination selectors: <span class="mono">any</span>, <span class="mono">INTERNET</span>, a device id such as <span class="mono">SRV-01</span>, <span class="mono">type:workstation</span> or <span class="mono">subnet:USERS</span>.<br>
      Ports: <span class="mono">any</span>, <span class="mono">445</span> or <span class="mono">135-139,445</span>.<br>
      Firewalls apply the first matching rule, then the default action. IDS raises alerts; IPS also blocks. Endpoint agents can alert, block or isolate the host.<br>
      Signature fields match text in the attack profile's <span class="mono">signatures</span> and <span class="mono">iocs</span>.</div></details>`;
  }

  function customCard(c, i) {
    const problems = validateCustomDefence(c);
    const fw = c.kind === 'firewall';
    const host = c.kind === 'endpoint';
    const behaviours = host ? BEHAVIOURS_HOST : BEHAVIOURS_NET;
    const sel = (key, opts, val) => `<select data-rule="${key}">${opts.map((o) => `<option ${o === val ? 'selected' : ''}>${o}</option>`).join('')}</select>`;
    const rows = (c.rules || []).map((r, j) => {
      const k = `${i}.${j}`;
      const del = `<button class="small ghost" data-del-rule="${k}" title="Delete rule">✕</button>`;
      if (fw) {
        return `<div class="rule"><div class="rule-line">${sel(`${k}.action`, ['allow', 'deny'], r.action)}${sel(`${k}.proto`, ['any', 'tcp', 'udp'], r.proto || 'any')}
          <input data-rule="${k}.ports" value="${esc(r.ports ?? 'any')}" title="Ports" placeholder="ports">${del}</div>
          <div class="rule-line"><span class="dim">from</span><input data-rule="${k}.src" value="${esc(r.src ?? 'any')}"><span class="dim">to</span><input data-rule="${k}.dst" value="${esc(r.dst ?? 'any')}"></div></div>`;
      }
      return `<div class="rule"><div class="rule-line"><input data-rule="${k}.name" value="${esc(r.name ?? '')}" placeholder="rule name">${del}</div>
        <div class="rule-line">${sel(`${k}.behaviour`, behaviours, r.behaviour || 'any')}
        ${host ? sel(`${k}.response`, ['alert', 'block', 'isolate'], r.response || 'block') : `<input data-rule="${k}.ports" value="${esc(r.ports ?? 'any')}" title="Ports" placeholder="ports">`}
        <input data-rule="${k}.signature" value="${esc(r.signature ?? '')}" placeholder="signature" title="Optional text matched against the profile's signatures and IOCs">
        <input data-rule="${k}.confidence" type="number" min="0" max="1" step="0.05" value="${r.confidence ?? 0.8}" title="Detection confidence 0 to 1"></div></div>`;
    }).join('');
    return `<div class="card" style="margin-top:8px">
      <div class="row"><input type="checkbox" data-cust-enable="${i}" ${c.enabled !== false ? 'checked' : ''} aria-label="Enable">
        <input type="text" data-cust="${i}.name" value="${esc(c.name)}" class="grow"><span class="badge ${c.kind === 'ips' ? 'red' : c.kind === 'ids' ? 'amber' : c.kind === 'endpoint' ? 'blue' : 'teal'}">${esc(CUSTOM_KINDS[c.kind] || c.kind)}</span></div>
      <div class="row wrap" style="margin-top:6px">
        ${host ? '' : `<label class="muted inline">Placement <select data-cust="${i}.placement">${['perimeter', 'internal', 'host'].map((p) => `<option ${p === c.placement ? 'selected' : ''}>${p}</option>`).join('')}</select></label>`}
        ${fw ? `<label class="muted inline">Default <select data-cust="${i}.defaultAction">${['allow', 'deny'].map((p) => `<option ${p === (c.defaultAction || 'allow') ? 'selected' : ''}>${p}</option>`).join('')}</select></label>` : ''}
        ${host || c.placement === 'host' ? `<label class="muted inline">On <input type="text" data-cust="${i}.targets" value="${esc((c.targets || []).join(', '))}" placeholder="all endpoints" size="14"></label>` : ''}
      </div>
      <div class="rules"><div class="dim" style="font-size:11px;margin-top:8px">${fw ? 'Rules, first match wins: action · protocol · ports, then source and destination' : `Rules: name, then behaviour · ${host ? 'response' : 'ports'} · signature · confidence`}</div>${rows || '<div class="muted">No rules yet.</div>'}</div>
      ${problems.length ? `<p style="color:#fca5a5;font-size:12px;margin:6px 0 0">${problems.map(esc).join('; ')}</p>` : ''}
      <div class="row wrap" style="margin-top:6px"><button class="small" data-add-rule="${i}">+ Rule</button><button class="small" data-edit-cust="${i}">Edit JSON</button><button class="small" data-dup-cust="${i}">Duplicate</button><button class="small danger" data-del-cust="${i}">Delete</button></div>
    </div>`;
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
      return toast(`Preset applied: ${PRESETS[ds.preset].name}`);
    }
    if (ds.open) {
      if (e.target.matches('input')) return;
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
