// Attack simulation engine.
//
// The engine replays a *behaviour description* of malware (a profile, see profiles/)
// against the digital twin and the currently selected defences. Nothing is executed:
// every step is a probabilistic model of what the technique would try, which controls
// are on its path and how likely each control is to block or detect it.
//
//   simulate({ twin, defences, customDefences, profile, options }) -> result
//
// The result holds an ordered event timeline (for animation), the final state of
// every device and a scored report (see report.js).
import { createRng } from './rng.js';
import { techniqueInfo } from './mitre.js';
import { DEFENCE_BY_ID, appliesTo, portMatches } from './defences.js';
import { selectDevices } from '../twin/generator.js';
import { PATCH_RANK } from '../twin/vulnCatalog.js';
import { buildReport } from './report.js';

export const LATERAL_PORTS = new Set([22, 23, 135, 139, 445, 3389, 5985, 5986]);
const REMOTE_LOGIN_PORTS = new Set([22, 3389, 5985, 5986, 443]);

const DEFAULT_DURATION = {
  phishing: 30, exploit_public: 20, brute_force: 240, removable_media: 10, valid_account: 5,
  execute: 5, persistence: 10, privilege_escalation: 15, defense_evasion: 10, discovery: 20,
  credential_access: 15, lateral_movement: 45, c2: 10, collection: 60, exfiltration: 90,
  inhibit_recovery: 20, impact: 30,
};

const INITIAL_ACCESS = new Set(['phishing', 'exploit_public', 'brute_force', 'removable_media', 'valid_account']);

// probability that a network sensor flags a flow of a given behaviour (before evasion)
const NET_DETECT = { scan: 0.9, exploit: 0.8, bruteforce: 0.85, lateral: 0.45, c2: 0.4, exfiltration: 0.55, ddos: 0.9, phishing: 0.0 };
// probability that EDR flags a host behaviour (before stealth)
const EDR_DETECT = {
  execute: 0.55, credential_access: 0.85, privilege_escalation: 0.6, persistence: 0.6, encryption: 0.9, lateral: 0.55,
  collection: 0.25, defense_evasion: 0.75, discovery: 0.35, inhibit_recovery: 0.85,
};

// ---------------------------------------------------------------------------- helpers

export function subnetRole(twin, subnetId) {
  const s = twin.subnets.find((x) => x.id === subnetId);
  if (!s) return 'users';
  if (s.role) return s.role;
  const key = `${s.id} ${s.name || ''}`.toLowerCase();
  if (/server|dmz|data/.test(key)) return 'servers';
  if (/iot|print|camera|cctv/.test(key)) return 'iot';
  if (/mgmt|manage|admin|infra/.test(key)) return 'mgmt';
  if (/guest/.test(key)) return 'guest';
  return 'users';
}

const SEGMENT_POLICY = {
  // role -> role -> allowed ports (null = all, [] = none)
  users: { servers: [445, 88, 389, 636, 53, 135], iot: [9100, 554], mgmt: [], guest: [] },
  servers: { users: [], iot: [], mgmt: [], guest: [] },
  iot: { users: [], servers: [], mgmt: [], guest: [] },
  guest: { users: [], servers: [], iot: [], mgmt: [] },
  mgmt: { users: null, servers: null, iot: null, guest: null },
};

function isClient(d) {
  return d.type === 'workstation' || d.type === 'laptop';
}

function matchSelector(twin, sel, endpointId) {
  if (!sel || sel === 'any' || sel === '*') return true;
  return String(sel).split(',').map((s) => s.trim()).some((s) => {
    if (s.toUpperCase() === 'INTERNET') return endpointId === twin.internet.id;
    if (endpointId === twin.internet.id) return false;
    const d = twin.devices.find((x) => x.id === endpointId);
    if (!d) return false;
    if (s.startsWith('type:')) return d.type === s.slice(5);
    if (s.startsWith('subnet:')) return d.subnet === s.slice(7);
    return d.id === s.replace(/^id:/, '');
  });
}

function signatureMatches(profile, text) {
  if (!text) return true;
  const needle = String(text).toLowerCase();
  const hay = [...(profile.signatures || []), ...(profile.iocs?.domains || []), ...(profile.iocs?.hashes || []), profile.name, profile.family]
    .filter(Boolean).map((s) => String(s).toLowerCase());
  return hay.some((h) => h.includes(needle));
}

// ---------------------------------------------------------------------------- context

class Sim {
  constructor({ twin, defences, customDefences = [], profile, options = {} }) {
    this.twin = twin;
    this.def = defences || {};
    this.custom = (customDefences || []).filter((c) => c.enabled !== false);
    this.profile = profile;
    this.opt = { seed: 1, patientZero: null, ...options };
    this.rng = createRng(this.opt.seed);
    this.t = 0;
    this.events = [];
    this.pendingContain = [];
    this.creds = 'none'; // none | user | domain
    this.collected = new Set();
    this.exfiltrated = [];
    this.backupsDestroyed = false;
    this.findings = new Set();
    this.firstDetection = null;
    this.firstCompromise = null;
    this.hosts = {};
    for (const d of twin.devices) {
      this.hosts[d.id] = {
        id: d.id, status: 'clean', detected: false, detectedAt: null, detectedBy: null, compromisedAt: null,
        containedAt: null, privilege: null, encrypted: false, exfiltrated: false, dormant: false, c2: false,
        avDisabled: false, shareAccess: false, targeted: 0, blocked: 0, via: null,
      };
    }
    this.evasion = clamp01(profile.evasion ?? 0.3);
    this.stealth = clamp01(profile.stealth ?? 0.3);
  }

  dev(id) {
    return this.twin.devices.find((d) => d.id === id);
  }

  on(id, device) {
    return appliesTo(this.def, id, device);
  }

  enabled(id) {
    return !!this.def[id]?.enabled;
  }

  param(id, key) {
    return this.def[id]?.params?.[key];
  }

  patchLevel(d) {
    return this.on('patching', d) ? this.param('patching', 'level') || 'full' : 'none';
  }

  isVulnerable(d, { exploit, port, kind = 'remote' } = {}) {
    const lvl = PATCH_RANK[this.patchLevel(d)];
    const candidates = d.vulns.filter((v) => (exploit ? v.id === exploit : (kind === 'local' ? v.kind === 'local' : v.kind !== 'local' && (!port || v.port === port))));
    const open = candidates.filter((v) => PATCH_RANK[v.fixedAt] > lvl);
    return { vulnerable: open.length > 0, vuln: open[0] || null, patched: candidates.length > 0 && open.length === 0, known: candidates.length > 0 };
  }

  active() {
    return Object.values(this.hosts).filter((h) => h.status === 'compromised' && !h.dormant);
  }

  emit(e) {
    const info = techniqueInfo(e.technique);
    const ev = {
      seq: this.events.length, t: Math.round(e.t ?? this.t), stage: this.stageIndex, action: this.stageAction,
      technique: e.technique || null, techniqueName: info.name, tactic: info.tacticName,
      src: e.src || null, dst: e.dst || null, port: e.port ?? null, proto: e.proto || null,
      outcome: e.outcome, by: e.by || null, byName: e.by ? nameOf(e.by, this.custom) : null,
      message: e.message, effects: e.effects || [],
    };
    this.events.push(ev);
    return ev;
  }

  setStatus(id, status, t) {
    const h = this.hosts[id];
    if (!h) return;
    if (status === 'compromised') {
      h.status = 'compromised';
      h.compromisedAt = t;
      if (this.firstCompromise === null) this.firstCompromise = t;
    } else if (status === 'blocked') {
      if (h.status === 'clean' || h.status === 'delivered') h.status = 'blocked';
      h.blocked++;
    } else h.status = status;
  }

  detect(id, by, t, technique) {
    const h = this.hosts[id];
    const when = Math.round(t);
    if (this.firstDetection === null || when < this.firstDetection) this.firstDetection = when;
    if (!h) return;
    const first = !h.detected;
    h.detected = true;
    if (h.detectedAt === null) { h.detectedAt = when; h.detectedBy = by; }
    if (first) {
      this.emit({ t: when, technique, src: null, dst: id, outcome: 'detected', by, message: `${nameOf(by, this.custom)} raised an alert on ${id}`, effects: [{ device: id, flag: 'detected' }] });
    }
    if (this.enabled('siem') && (h.status === 'compromised' || h.status === 'delivered') && !this.pendingContain.some((p) => p.id === id)) {
      const at = when + Number(this.param('siem', 'responseMin') ?? 60);
      this.pendingContain.push({ id, at, by: 'siem' });
    } else if (!this.enabled('siem') && first && h.status === 'compromised') {
      this.findings.add('alert-unanswered');
    }
  }

  contain(id, by, t) {
    const h = this.hosts[id];
    if (!h || h.status === 'contained') return;
    if (h.status !== 'compromised' && h.status !== 'delivered') return;
    h.status = 'contained';
    h.containedAt = Math.round(t);
    this.emit({ t, src: null, dst: id, outcome: 'contained', by, message: `${id} isolated from the network by ${nameOf(by, this.custom)}`, effects: [{ device: id, status: 'contained' }] });
  }

  tick(t) {
    this.pendingContain.sort((a, b) => a.at - b.at);
    while (this.pendingContain.length && this.pendingContain[0].at <= t) {
      const p = this.pendingContain.shift();
      this.contain(p.id, p.by, p.at);
    }
  }

  // ------------------------------------------------------------------ network path model

  /** Evaluate whether a flow can pass, and which sensors see it. */
  flow({ src, dst, port, proto = 'tcp', behaviour, technique }) {
    const inet = this.twin.internet.id;
    const crossesPerimeter = src === inet || dst === inet;
    const sDev = src === inet ? null : this.dev(src);
    const dDev = dst === inet ? null : this.dev(dst);
    const detections = [];
    const result = (allowed, by, reason) => ({ allowed, by: by || null, reason: reason || '', detections });

    // 1. custom firewalls (user supplied), first matching rule wins per firewall
    for (const c of this.custom.filter((x) => x.kind === 'firewall')) {
      if (!this.customApplies(c, src, dst, crossesPerimeter)) continue;
      let action = c.defaultAction || 'allow';
      let note = 'default policy';
      for (const r of c.rules || []) {
        if (!this.ruleMatches(c, r, { src, dst, port, proto, crossesPerimeter })) continue;
        action = r.action;
        note = r.note || `${r.action} ${r.proto || 'any'}/${r.ports || 'any'}`;
        break;
      }
      if (action === 'deny') return result(false, c.id, `${c.name}: ${note}`);
    }

    // 2. perimeter
    if (src === inet && dDev) {
      const fw = this.enabled('perimeter_firewall');
      const forwards = this.twin.perimeter.portForwards;
      const forwarded = forwards.some((f) => f.to === dDev.id && f.port === port && (!fw || this.param('perimeter_firewall', 'keepForwards') !== false));
      const upnp = !fw && ['camera', 'printer', 'iot'].includes(dDev.type) && dDev.services.some((s) => s.port === port);
      if (!forwarded && !upnp) {
        return result(false, fw ? 'perimeter_firewall' : 'nat', fw ? 'Perimeter firewall dropped unsolicited inbound traffic' : 'No port forward: NAT router drops the connection');
      }
      if (upnp) this.findings.add('upnp-exposure');
    }
    if (dst === inet && sDev) {
      if (this.enabled('perimeter_firewall') && this.param('perimeter_firewall', 'egress') === 'restricted') {
        const role = subnetRole(this.twin, sDev.subnet);
        const webOk = [80, 443, 53].includes(port) && role !== 'iot';
        if (!webOk) return result(false, 'perimeter_firewall', `Egress filtering blocked ${role} traffic to the internet on ${proto}/${port}`);
      }
    }

    // 3. segmentation between VLANs
    if (!crossesPerimeter && sDev && dDev) {
      if (this.enabled('segmentation')) {
        const rs = subnetRole(this.twin, sDev.subnet);
        const rd = subnetRole(this.twin, dDev.subnet);
        if (sDev.subnet === dDev.subnet) {
          if (this.param('segmentation', 'isolateClients') && isClient(sDev) && isClient(dDev)) {
            return result(false, 'segmentation', 'Client isolation: workstations cannot talk to each other');
          }
        } else {
          const allowed = SEGMENT_POLICY[rs]?.[rd];
          if (allowed !== null && allowed !== undefined && !allowed.includes(port)) {
            return result(false, 'segmentation', `VLAN ACL: ${rs} → ${rd} on port ${port} is not permitted`);
          }
        }
      }
      // 4. host firewall on the destination
      if (this.on('host_firewall', dDev)) {
        const fromMgmt = subnetRole(this.twin, sDev.subnet) === 'mgmt';
        if (isClient(dDev) && !fromMgmt && (LATERAL_PORTS.has(port) || !dDev.services.some((s) => s.port === port))) {
          return result(false, 'host_firewall', `${dDev.id} host firewall refused inbound ${proto}/${port}`);
        }
        if (!isClient(dDev) && !dDev.services.some((s) => s.port === port)) {
          return result(false, 'host_firewall', `${dDev.id} host firewall: port ${port} is not a published service`);
        }
      }
    }
    if (src === inet && dDev && this.on('host_firewall', dDev) && !dDev.services.some((s) => s.port === port)) {
      return result(false, 'host_firewall', `${dDev.id} host firewall: port ${port} is not a published service`);
    }

    // 5. destination must actually listen on that port
    if (dDev && port && !dDev.services.some((s) => s.port === port)) {
      return result(false, null, `${dDev.id} has nothing listening on ${proto}/${port}`);
    }

    // 6. sensors: IPS (inline, blocks) then IDS (passive) and custom signatures
    const base = NET_DETECT[behaviour] ?? 0.3;
    for (const c of this.custom.filter((x) => x.kind === 'ids' || x.kind === 'ips')) {
      if (!this.customApplies(c, src, dst, crossesPerimeter)) continue;
      for (const r of c.rules || []) {
        if (r.behaviour && r.behaviour !== 'any' && r.behaviour !== behaviour) continue;
        if (r.technique && !(technique || '').startsWith(r.technique)) continue;
        if (r.ports && !portMatches(r.ports, port)) continue;
        if (r.proto && r.proto !== 'any' && r.proto !== proto) continue;
        if (!signatureMatches(this.profile, r.signature)) continue;
        if (this.rng.chance((r.confidence ?? 0.8) * (1 - this.evasion * 0.4))) {
          detections.push({ by: c.id, rule: r.name });
          if (c.kind === 'ips') return result(false, c.id, `${c.name} rule "${r.name || 'custom'}" dropped the flow`);
          break;
        }
      }
    }
    if (this.enabled('ips') && base > 0) {
      const p = base * 0.9 * (Number(this.param('ips', 'sensitivity') ?? 0.65) / 0.7) * (1 - this.evasion);
      if (this.rng.chance(Math.min(0.97, p))) {
        detections.push({ by: 'ips' });
        return result(false, 'ips', `IPS signature matched ${behaviour} traffic and dropped it`);
      }
    }
    if (this.enabled('ids') && base > 0) {
      const p = base * (Number(this.param('ids', 'sensitivity') ?? 0.7) / 0.7) * (1 - this.evasion);
      if (this.rng.chance(Math.min(0.97, p))) detections.push({ by: 'ids' });
    }
    return result(true, null, 'allowed');
  }

  customApplies(c, src, dst, crossesPerimeter) {
    if (c.placement === 'perimeter') return crossesPerimeter;
    if (c.placement === 'internal') return !crossesPerimeter;
    if (c.placement === 'host') return this.hostTargets(c).has(dst) || this.hostTargets(c).has(src);
    return true;
  }

  /** Devices a host-placed custom control runs on (empty list = every endpoint). */
  hostTargets(c) {
    if (Array.isArray(c.targets) && c.targets.length && c.targets !== 'all') return new Set(c.targets);
    return new Set(this.twin.devices.filter((d) => d.endpoint).map((d) => d.id));
  }

  ruleMatches(c, r, { src, dst, port, proto, crossesPerimeter }) {
    if (r.enabled === false) return false;
    const inet = this.twin.internet.id;
    let dir = 'inbound';
    if (c.placement === 'perimeter') dir = src === inet ? 'inbound' : 'outbound';
    else if (c.placement === 'host') dir = this.hostTargets(c).has(dst) ? 'inbound' : 'outbound';
    if (r.direction && r.direction !== 'any' && r.direction !== dir) return false;
    if (r.proto && r.proto !== 'any' && r.proto !== proto) return false;
    if (!portMatches(r.ports, port)) return false;
    if (!matchSelector(this.twin, r.src, src)) return false;
    if (!matchSelector(this.twin, r.dst, dst)) return false;
    void crossesPerimeter;
    return true;
  }

  /** Apply a flow's sensor detections to the hosts involved. */
  applyDetections(res, { src, dst, t, technique }) {
    for (const d of res.detections) {
      const target = src && this.hosts[src] && this.hosts[src].status === 'compromised' ? src : dst;
      if (target && this.hosts[target]) this.detect(target, d.by, t, technique);
      else if (this.firstDetection === null) this.firstDetection = Math.round(t);
    }
  }

  // ------------------------------------------------------------------ host model

  /** Run endpoint controls on a host behaviour. Returns {ok, by, contained}. */
  host(d, behaviour, t, technique) {
    const h = this.hosts[d.id];
    const lotl = !!this.profile.livingOffTheLand;
    if (behaviour === 'execute' && this.on('app_allowlist', d)) {
      if (this.rng.chance(lotl ? 0.35 : 0.95)) return { ok: false, by: 'app_allowlist', msg: 'Application allow-listing refused to run the payload' };
    }
    if (['execute', 'encryption', 'persistence'].includes(behaviour) && this.on('antivirus', d) && !h.avDisabled) {
      const base = this.profile.known ? 0.92 : 0.3;
      const p = base * (1 - this.evasion * 0.7) * (behaviour === 'execute' ? 1 : 0.5);
      if (this.rng.chance(p)) {
        this.detect(d.id, 'antivirus', t, technique);
        return { ok: false, by: 'antivirus', msg: 'Antivirus matched a signature and quarantined the file' };
      }
    }
    for (const c of this.custom.filter((x) => x.kind === 'endpoint')) {
      if (!this.hostTargets(c).has(d.id)) continue;
      for (const r of c.rules || []) {
        if (r.behaviour && r.behaviour !== 'any' && r.behaviour !== behaviour) continue;
        if (r.technique && !(technique || '').startsWith(r.technique)) continue;
        if (!signatureMatches(this.profile, r.signature)) continue;
        if (!this.rng.chance((r.confidence ?? 0.8) * (1 - this.stealth * 0.4))) continue;
        this.detect(d.id, c.id, t, technique);
        if (r.response === 'isolate') {
          if (h.status === 'compromised') this.contain(d.id, c.id, t);
          return { ok: false, by: c.id, msg: `${c.name} rule "${r.name || 'custom'}" isolated the host`, contained: true };
        }
        if (r.response === 'block') return { ok: false, by: c.id, msg: `${c.name} rule "${r.name || 'custom'}" blocked the behaviour` };
        break;
      }
    }
    if (this.on('edr', d) && EDR_DETECT[behaviour]) {
      const p = EDR_DETECT[behaviour] * (1 - this.stealth * 0.6);
      if (this.rng.chance(p)) {
        this.detect(d.id, 'edr', t, technique);
        if (this.param('edr', 'autoIsolate') !== false) {
          if (h.status === 'compromised') this.contain(d.id, 'edr', t);
          return { ok: false, by: 'edr', msg: 'EDR flagged the behaviour, killed the process and isolated the host', contained: true };
        }
      }
    }
    return { ok: true };
  }

  /** Payload lands on a host: execution controls decide if it becomes a foothold. */
  infect(d, { t, technique, via, privilege }) {
    const h = this.hosts[d.id];
    h.targeted++;
    const noMalware = via === 'credentials-only';
    const chk = noMalware || !d.endpoint ? { ok: true } : this.host(d, 'execute', t, technique);
    if (!chk.ok) {
      this.setStatus(d.id, 'blocked', t);
      this.emit({ t, technique, dst: d.id, outcome: 'blocked', by: chk.by, message: `${d.id}: ${chk.msg}`, effects: [{ device: d.id, status: 'blocked' }] });
      return false;
    }
    this.setStatus(d.id, 'compromised', t);
    h.via = via;
    h.privilege = privilege || (d.admin && !this.on('least_privilege', d) ? 'admin' : 'user');
    if (!d.endpoint) h.privilege = 'admin';
    return true;
  }

  // ------------------------------------------------------------------ stage handlers

  stagePhishing(s, t) {
    let recipients = this.opt.patientZero
      ? selectDevices(this.twin, this.opt.patientZero)
      : selectDevices(this.twin, s.targets || 'type:workstation,type:laptop');
    if (s.count && !this.opt.patientZero) recipients = this.rng.shuffle(recipients).slice(0, s.count);
    let landed = 0;
    for (const [i, d] of recipients.entries()) {
      const tt = t + i;
      if (this.enabled('email_filter') && this.rng.chance(Number(this.param('email_filter', 'strictness') ?? 0.8) * (1 - this.evasion * 0.5))) {
        this.setStatus(d.id, 'blocked', tt);
        this.emit({ t: tt, technique: s.technique, src: this.twin.internet.id, dst: d.id, outcome: 'blocked', by: 'email_filter', message: `Malicious email to ${d.user || d.id} quarantined by the email gateway`, effects: [{ device: d.id, status: 'blocked' }] });
        continue;
      }
      this.findings.add('phish-delivered');
      const click = this.opt.patientZero ? 1 : (s.clickRate ?? 0.35) * (this.enabled('user_training') ? 0.3 : 1);
      if (!this.rng.chance(click)) {
        const reported = this.enabled('user_training');
        this.emit({ t: tt, technique: s.technique, src: this.twin.internet.id, dst: d.id, outcome: 'failed', by: reported ? 'user_training' : null, message: `${d.user || d.id} ${reported ? 'recognised and reported' : 'ignored'} the phishing email` });
        continue;
      }
      this.findings.add('phish-clicked');
      this.hosts[d.id].status = 'delivered';
      this.hosts[d.id].targeted++;
      this.emit({ t: tt, technique: s.technique, src: this.twin.internet.id, dst: d.id, outcome: 'success', message: `${d.user || d.id} opened the ${s.vector || 'attachment'} on ${d.id}`, effects: [{ device: d.id, status: 'delivered' }] });
      landed++;
    }
    return landed;
  }

  stageExploitPublic(s, t) {
    let targets = selectDevices(this.twin, s.targets || 'any');
    if (this.opt.patientZero) targets = targets.filter((d) => d.id === this.opt.patientZero);
    const ports = s.ports || (s.port ? [s.port] : null);
    let wins = 0;
    let tried = 0;
    for (const d of targets) {
      const candidatePorts = (ports || d.services.map((x) => x.port)).filter((p) => d.services.some((x) => x.port === p));
      for (const port of candidatePorts) {
        const res = this.flow({ src: this.twin.internet.id, dst: d.id, port, behaviour: 'exploit', technique: s.technique });
        if (!res.allowed && (res.by === 'nat' || res.by === null)) continue; // not reachable at all: attacker never sees it
        tried++;
        this.hosts[d.id].targeted++;
        this.applyDetections(res, { src: null, dst: d.id, t, technique: s.technique });
        if (!res.allowed) {
          this.setStatus(d.id, 'blocked', t);
          this.emit({ t, technique: s.technique, src: this.twin.internet.id, dst: d.id, port, outcome: 'blocked', by: res.by, message: res.reason, effects: [{ device: d.id, status: 'blocked' }] });
          continue;
        }
        this.findings.add('internet-exposed');
        const v = this.isVulnerable(d, { exploit: s.exploit, port });
        if (!v.vulnerable) {
          this.emit({ t, technique: s.technique, src: this.twin.internet.id, dst: d.id, port, outcome: 'failed', by: v.patched ? 'patching' : null, message: v.patched ? `${d.id} is patched against ${s.exploit || 'the exploit'}` : `${d.id}:${port} is not vulnerable to ${s.exploit || 'the exploit'}` });
          continue;
        }
        if (!this.rng.chance(s.reliability ?? 0.85)) {
          this.emit({ t, technique: s.technique, src: this.twin.internet.id, dst: d.id, port, outcome: 'failed', message: `Exploit of ${v.vuln.id} on ${d.id} crashed and failed` });
          continue;
        }
        this.findings.add('unpatched-exploited');
        if (this.infect(d, { t, technique: s.technique, via: `exploit ${v.vuln.id}` })) {
          wins++;
          this.emit({ t, technique: s.technique, src: this.twin.internet.id, dst: d.id, port, outcome: 'success', message: `Exploited ${v.vuln.id} (${v.vuln.name}) on ${d.id} from the internet`, effects: [{ device: d.id, status: 'compromised' }] });
          break;
        }
      }
    }
    if (!tried) this.emit({ t, technique: s.technique, src: this.twin.internet.id, outcome: 'failed', by: this.enabled('perimeter_firewall') ? 'perimeter_firewall' : null, message: 'Internet scan found no reachable service to exploit' });
    return wins;
  }

  stageBruteForce(s, t, dur) {
    const port = s.port || 3389;
    let targets = selectDevices(this.twin, s.targets || 'exposed').filter((d) => d.services.some((x) => x.port === port));
    if (this.opt.patientZero) targets = targets.filter((d) => d.id === this.opt.patientZero);
    let wins = 0;
    let reachable = 0;
    for (const d of targets) {
      const res = this.flow({ src: this.twin.internet.id, dst: d.id, port, behaviour: 'bruteforce', technique: s.technique });
      if (!res.allowed && (res.by === 'nat' || res.by === null)) continue;
      reachable++;
      this.hosts[d.id].targeted++;
      this.findings.add('internet-exposed');
      if (port === 3389) this.findings.add('rdp-exposed');
      this.applyDetections(res, { src: null, dst: d.id, t, technique: s.technique });
      if (!res.allowed) {
        this.setStatus(d.id, 'blocked', t);
        this.emit({ t, technique: s.technique, src: this.twin.internet.id, dst: d.id, port, outcome: 'blocked', by: res.by, message: res.reason, effects: [{ device: d.id, status: 'blocked' }] });
        continue;
      }
      // SOC watching failed logins can ban the source before the password falls
      if (this.enabled('siem') && this.rng.chance(0.9)) {
        const seen = t + 30;
        const respond = seen + Number(this.param('siem', 'responseMin') ?? 60);
        this.detect(d.id, 'siem', seen, s.technique);
        if (respond < t + dur) {
          this.setStatus(d.id, 'blocked', respond);
          this.pendingContain = this.pendingContain.filter((p) => p.id !== d.id);
          this.emit({ t: respond, technique: s.technique, src: this.twin.internet.id, dst: d.id, port, outcome: 'blocked', by: 'siem', message: `SOC saw thousands of failed logins on ${d.id} and banned the attacker's IP`, effects: [{ device: d.id, status: 'blocked' }] });
          continue;
        }
      }
      const pGuess = this.enabled('account_lockout') ? 0.15 : 0.8;
      if (!this.rng.chance(pGuess)) {
        this.emit({ t: t + dur, technique: s.technique, src: this.twin.internet.id, dst: d.id, port, outcome: 'blocked', by: this.enabled('account_lockout') ? 'account_lockout' : null, message: this.enabled('account_lockout') ? 'Account lockout stopped the password guessing' : 'Password guessing did not find a valid password' });
        this.setStatus(d.id, 'blocked', t + dur);
        continue;
      }
      if (this.enabled('mfa') && REMOTE_LOGIN_PORTS.has(port)) {
        this.setStatus(d.id, 'blocked', t + dur);
        this.emit({ t: t + dur, technique: s.technique, src: this.twin.internet.id, dst: d.id, port, outcome: 'blocked', by: 'mfa', message: `Password for ${d.id} was guessed, but the MFA challenge stopped the login` });
        continue;
      }
      this.findings.add('bruteforce-success');
      const privilege = s.account === 'admin' && !this.on('least_privilege', d) ? 'admin' : 'user';
      this.infect(d, { t: t + dur, technique: s.technique, via: 'credentials-only', privilege });
      this.emit({ t: t + dur, technique: s.technique, src: this.twin.internet.id, dst: d.id, port, outcome: 'success', message: `Weak password guessed: attacker logged in to ${d.id} over ${port === 3389 ? 'RDP' : `port ${port}`} as ${privilege}`, effects: [{ device: d.id, status: 'compromised' }] });
      wins++;
    }
    if (!reachable) this.emit({ t, technique: s.technique, src: this.twin.internet.id, outcome: 'failed', by: this.enabled('perimeter_firewall') ? 'perimeter_firewall' : null, message: `No login service on port ${port} is reachable from the internet` });
    return wins;
  }

  stageLocalEntry(s, t, kind) {
    let targets = this.opt.patientZero ? selectDevices(this.twin, this.opt.patientZero) : selectDevices(this.twin, s.targets || 'type:workstation');
    if (!this.opt.patientZero) targets = [this.rng.pick(targets)].filter(Boolean);
    let wins = 0;
    for (const d of targets) {
      if (kind === 'valid_account') {
        this.infect(d, { t, technique: s.technique, via: 'credentials-only', privilege: 'user' });
        this.emit({ t, technique: s.technique, dst: d.id, outcome: 'success', message: `${d.user || 'A user'} on ${d.id} starts acting maliciously with their own valid account`, effects: [{ device: d.id, status: 'compromised' }] });
        this.findings.add('insider');
        wins++;
      } else {
        this.hosts[d.id].status = 'delivered';
        this.hosts[d.id].targeted++;
        this.emit({ t, technique: s.technique, dst: d.id, outcome: 'success', message: `Infected ${s.vector || 'USB drive / visitor laptop'} connected at ${d.id}`, effects: [{ device: d.id, status: 'delivered' }] });
        wins++;
      }
    }
    return wins;
  }

  stageExecute(s, t) {
    let n = 0;
    const pending = Object.values(this.hosts).filter((h) => h.status === 'delivered');
    for (const h of pending) {
      const d = this.dev(h.id);
      if (this.infect(d, { t, technique: s.technique, via: 'user execution' })) {
        n++;
        this.findings.add('exec-unblocked');
        this.emit({ t, technique: s.technique, dst: d.id, outcome: 'success', message: `Payload running on ${d.id} as ${this.hosts[d.id].privilege}`, effects: [{ device: d.id, status: 'compromised' }] });
      }
    }
    return n;
  }

  stageHostBehaviour(s, t, behaviour, onSuccess) {
    let n = 0;
    for (const h of this.active()) {
      const d = this.dev(h.id);
      if (!d.endpoint && behaviour !== 'discovery') { n++; onSuccess?.(d, h); continue; }
      const chk = this.host(d, behaviour, t, s.technique);
      if (!chk.ok) {
        this.emit({ t, technique: s.technique, dst: d.id, outcome: 'blocked', by: chk.by, message: `${d.id}: ${chk.msg}`, effects: chk.contained ? [{ device: d.id, status: 'contained' }] : [] });
        continue;
      }
      const r = onSuccess ? onSuccess(d, h) : true;
      if (r !== false) n++;
    }
    return n;
  }

  stagePrivEsc(s, t) {
    return this.stageHostBehaviour(s, t, 'privilege_escalation', (d, h) => {
      if (h.privilege === 'admin') return true;
      const v = this.isVulnerable(d, { exploit: s.exploit, kind: 'local' });
      if (!v.vulnerable || !this.rng.chance(0.8)) {
        this.emit({ t, technique: s.technique, dst: d.id, outcome: 'failed', by: v.patched ? 'patching' : null, message: v.patched ? `${d.id} is patched against local privilege escalation` : `No working privilege escalation on ${d.id}` });
        return false;
      }
      h.privilege = 'admin';
      this.findings.add('privesc');
      this.emit({ t, technique: s.technique, dst: d.id, outcome: 'success', message: `Escalated to admin on ${d.id} via ${v.vuln.id}` });
      return true;
    });
  }

  stageDefenseEvasion(s, t) {
    return this.stageHostBehaviour(s, t, 'defense_evasion', (d, h) => {
      if (h.privilege !== 'admin') {
        this.emit({ t, technique: s.technique, dst: d.id, outcome: 'failed', by: this.on('least_privilege', d) ? 'least_privilege' : null, message: `Could not tamper with security tools on ${d.id} without admin rights` });
        return false;
      }
      h.avDisabled = true;
      this.emit({ t, technique: s.technique, dst: d.id, outcome: 'success', message: `Disabled antivirus real-time protection on ${d.id}${this.on('edr', d) ? ' (EDR tamper protection keeps EDR running)' : ''}` });
      return true;
    });
  }

  stageDiscovery(s, t) {
    let n = 0;
    for (const h of this.active()) {
      const d = this.dev(h.id);
      if (d.endpoint) {
        const chk = this.host(d, 'discovery', t, s.technique);
        if (!chk.ok) {
          this.emit({ t, technique: s.technique, dst: d.id, outcome: 'blocked', by: chk.by, message: `${d.id}: ${chk.msg}`, effects: chk.contained ? [{ device: d.id, status: 'contained' }] : [] });
          continue;
        }
      }
      // a scan sweeps the switch: the network sensors get one look at it
      const res = this.flow({ src: d.id, dst: this.twin.coreId || this.twin.edgeId, port: null, behaviour: 'scan', technique: s.technique });
      this.applyDetections(res, { src: d.id, dst: d.id, t, technique: s.technique });
      if (!res.allowed && res.by === 'ips') {
        this.emit({ t, technique: s.technique, src: d.id, outcome: 'blocked', by: 'ips', message: `IPS dropped the port scan from ${d.id}; the attacker falls back to slower, quieter discovery` });
        continue;
      }
      const visible = this.twin.devices.filter((x) => x.id !== d.id && (s.ports || [445]).some((p) => x.services.some((sv) => sv.port === p)));
      this.emit({ t, technique: s.technique, src: d.id, outcome: 'success', message: `${d.id} scanned the network and found ${visible.length} hosts with ${(s.ports || [445]).join('/')} open` });
      n++;
    }
    return n;
  }

  stageCredentials(s, t) {
    return this.stageHostBehaviour(s, t, 'credential_access', (d, h) => {
      if (s.requiresAdmin !== false && h.privilege !== 'admin') {
        this.emit({ t, technique: s.technique, dst: d.id, outcome: 'failed', by: this.on('least_privilege', d) ? 'least_privilege' : null, message: `Credential dumping on ${d.id} needs admin rights` });
        return false;
      }
      const domain = (d.admin || d.type === 'server') && !this.on('least_privilege', d);
      const got = s.requiresAdmin === false ? 'user' : domain ? 'domain' : 'user';
      if (got === 'domain' || this.creds === 'none') this.creds = got;
      this.findings.add(got === 'domain' ? 'domain-creds' : 'user-creds');
      this.emit({ t, technique: s.technique, dst: d.id, outcome: 'success', message: got === 'domain' ? `Dumped a cached domain admin password on ${d.id}` : `Harvested a standard user's password on ${d.id}` });
      return true;
    });
  }

  stageLateral(s, t, dur) {
    const port = s.port || 445;
    const method = s.method || 'auto';
    const waves = Math.max(1, s.waves || 2);
    let total = 0;
    const tried = new Set();
    for (let w = 0; w < waves; w++) {
      const tw = t + (dur * w) / waves;
      this.tick(tw);
      const sources = this.active();
      if (!sources.length) break;
      let gained = 0;
      for (const sh of sources) {
        if (sh.status !== 'compromised') continue;
        const sd = this.dev(sh.id);
        if (sd.endpoint) {
          const chk = this.host(sd, 'lateral', tw, s.technique);
          if (!chk.ok) {
            this.emit({ t: tw, technique: s.technique, src: sd.id, outcome: 'blocked', by: chk.by, message: `${sd.id}: ${chk.msg}`, effects: chk.contained ? [{ device: sd.id, status: 'contained' }] : [] });
            continue;
          }
        }
        let targets = selectDevices(this.twin, s.targets || 'endpoints', { exclude: [sd.id] })
          .filter((x) => ['clean', 'blocked'].includes(this.hosts[x.id].status) && !tried.has(`${sd.id}>${x.id}`));
        targets = this.rng.shuffle(targets).slice(0, s.maxTargetsPerHost || 12);
        for (const [i, dd] of targets.entries()) {
          if (this.hosts[sd.id].status !== 'compromised') break;
          if (this.hosts[dd.id].status === 'compromised') continue;
          tried.add(`${sd.id}>${dd.id}`);
          const te = tw + i * 0.5;
          this.tick(te);
          const res = this.flow({ src: sd.id, dst: dd.id, port, behaviour: method === 'credentials' ? 'lateral' : 'exploit', technique: s.technique });
          if (!res.allowed && res.by === null) continue; // nothing listening: not a real attempt
          this.hosts[dd.id].targeted++;
          this.applyDetections(res, { src: sd.id, dst: dd.id, t: te, technique: s.technique });
          if (!res.allowed) {
            this.setStatus(dd.id, 'blocked', te);
            this.emit({ t: te, technique: s.technique, src: sd.id, dst: dd.id, port, outcome: 'blocked', by: res.by, message: res.reason, effects: [{ device: dd.id, status: 'blocked' }] });
            continue;
          }
          let how = null;
          if (method !== 'credentials') {
            const v = this.isVulnerable(dd, { exploit: s.exploit, port });
            if (v.vulnerable && this.rng.chance(s.reliability ?? 0.85)) how = `exploit ${v.vuln.id}`;
            else if (method === 'exploit') {
              this.emit({ t: te, technique: s.technique, src: sd.id, dst: dd.id, port, outcome: 'failed', by: v.patched ? 'patching' : null, message: v.patched ? `${dd.id} is patched, exploit failed` : `${dd.id} is not vulnerable to ${s.exploit || 'the exploit'}` });
              if (v.patched) this.setStatus(dd.id, 'blocked', te);
              continue;
            }
          }
          if (!how) {
            if (this.creds === 'domain') {
              if (this.enabled('mfa') && REMOTE_LOGIN_PORTS.has(port)) {
                this.setStatus(dd.id, 'blocked', te);
                this.emit({ t: te, technique: s.technique, src: sd.id, dst: dd.id, port, outcome: 'blocked', by: 'mfa', message: `Stolen admin password used on ${dd.id}, but MFA blocked the remote login` });
                continue;
              }
              how = 'stolen admin credentials';
            } else if (this.creds === 'user' && ['server', 'nas'].includes(dd.type) && port === 445) {
              if (!this.hosts[dd.id].shareAccess) {
                this.hosts[dd.id].shareAccess = true;
                this.findings.add('share-access');
                this.emit({ t: te, technique: s.technique, src: sd.id, dst: dd.id, port, outcome: 'success', message: `Mapped ${dd.id} file shares with a stolen user password (data access, no code execution)`, effects: [{ device: dd.id, flag: 'share' }] });
              }
              continue;
            } else {
              this.emit({ t: te, technique: s.technique, src: sd.id, dst: dd.id, port, outcome: 'failed', by: this.on('least_privilege', sd) ? 'least_privilege' : null, message: `No usable exploit or admin credentials for ${dd.id}` });
              continue;
            }
          }
          if (this.infect(dd, { t: te, technique: s.technique, via: how })) {
            gained++;
            total++;
            this.findings.add(how.startsWith('exploit') ? 'lateral-exploit' : 'lateral-creds');
            if (how.startsWith('exploit')) this.findings.add('unpatched-exploited');
            this.emit({ t: te, technique: s.technique, src: sd.id, dst: dd.id, port, outcome: 'success', message: `${sd.id} → ${dd.id} via ${how}`, effects: [{ device: dd.id, status: 'compromised' }] });
          }
        }
      }
      if (!gained) break;
    }
    return total;
  }

  stageC2(s, t) {
    const port = s.port || 443;
    let ok = 0;
    for (const h of this.active()) {
      const d = this.dev(h.id);
      let blockedBy = null;
      let why = '';
      if (this.enabled('dns_filter') && s.channel !== 'ip') {
        const rep = s.domainReputation || 'malicious';
        const p = rep === 'malicious' ? 0.85 : rep === 'new' ? 0.5 : 0.05;
        if (this.rng.chance(p)) { blockedBy = 'dns_filter'; why = `DNS filter refused to resolve the ${rep === 'new' ? 'newly registered' : 'known-bad'} C2 domain`; }
      }
      let res = null;
      if (!blockedBy) {
        res = this.flow({ src: d.id, dst: this.twin.internet.id, port, proto: s.proto || 'tcp', behaviour: 'c2', technique: s.technique });
        this.applyDetections(res, { src: d.id, dst: d.id, t, technique: s.technique });
        if (!res.allowed) { blockedBy = res.by; why = res.reason; }
      }
      if (blockedBy) {
        if (s.required !== false) h.dormant = true;
        this.emit({ t, technique: s.technique, src: d.id, dst: this.twin.internet.id, port, outcome: 'blocked', by: blockedBy, message: `${why}${s.required !== false ? `; implant on ${d.id} cannot get instructions` : ''}` });
        continue;
      }
      h.c2 = true;
      ok++;
      this.findings.add('c2');
      this.emit({ t, technique: s.technique, src: d.id, dst: this.twin.internet.id, port, outcome: 'success', message: `${d.id} beaconing to the attacker's server over ${port === 443 ? 'HTTPS' : `port ${port}`}` });
    }
    return ok;
  }

  stageCollection(s, t) {
    return this.stageHostBehaviour(s, t, 'collection', (d) => {
      for (const tag of d.data) this.collected.add(`${d.id}:${tag}`);
      const servers = this.twin.devices.filter((x) => ['server', 'nas'].includes(x.type) && x.data.length && x.id !== d.id);
      for (const sv of servers) {
        const sh = this.hosts[sv.id];
        if (sh.status === 'compromised' || sh.shareAccess || this.creds !== 'none' || s.shares !== false) {
          const res = this.flow({ src: d.id, dst: sv.id, port: 445, behaviour: 'lateral', technique: 'T1039' });
          if (res.allowed) for (const tag of sv.data) this.collected.add(`${sv.id}:${tag}`);
        }
      }
      this.emit({ t, technique: s.technique, src: d.id, outcome: 'success', message: `${d.id} staged data for theft (${this.collected.size} data sets so far)` });
      return true;
    });
  }

  stageExfil(s, t) {
    const port = s.port || 443;
    if (!this.collected.size) {
      for (const h of this.active()) for (const tag of this.dev(h.id).data) this.collected.add(`${h.id}:${tag}`);
    }
    if (!this.collected.size) {
      this.emit({ t, technique: s.technique, outcome: 'failed', message: 'No valuable data was reachable to exfiltrate' });
      return 0;
    }
    const sources = this.active().filter((h) => !this.profile.stages.some((x) => x.action === 'c2') || h.c2);
    for (const h of sources) {
      const d = this.dev(h.id);
      if (s.destination === 'cloud-storage' && this.enabled('dns_filter') && this.param('dns_filter', 'blockFileSharing')) {
        this.emit({ t, technique: s.technique, src: d.id, dst: this.twin.internet.id, port, outcome: 'blocked', by: 'dns_filter', message: 'DNS filter blocks personal cloud file-sharing sites' });
        continue;
      }
      const res = this.flow({ src: d.id, dst: this.twin.internet.id, port, behaviour: 'exfiltration', technique: s.technique });
      this.applyDetections(res, { src: d.id, dst: d.id, t, technique: s.technique });
      if (!res.allowed) {
        this.emit({ t, technique: s.technique, src: d.id, dst: this.twin.internet.id, port, outcome: 'blocked', by: res.by, message: res.reason });
        continue;
      }
      const sets = [...this.collected];
      this.exfiltrated = sets;
      const owners = new Set(sets.map((x) => x.split(':')[0]));
      for (const id of owners) if (this.hosts[id]) this.hosts[id].exfiltrated = true;
      this.findings.add('exfil');
      this.emit({ t, technique: s.technique, src: d.id, dst: this.twin.internet.id, port, outcome: 'success', message: `Exfiltrated ~${s.volumeMB || 1500} MB (${sets.map((x) => x.split(':')[1]).filter((v, i, a) => a.indexOf(v) === i).join(', ')}) from ${d.id}`, effects: [...owners].map((id) => ({ device: id, flag: 'exfiltrated' })) });
      return 1;
    }
    return 0;
  }

  stageInhibitRecovery(s, t) {
    const backups = this.enabled('backups');
    if (backups && this.param('backups', 'immutable') !== false) {
      this.emit({ t, technique: s.technique, outcome: 'blocked', by: 'backups', message: 'Backups are immutable/offline: the attacker cannot delete them' });
      // still try to wipe local shadow copies
    }
    let n = this.stageHostBehaviour(s, t, 'inhibit_recovery', (d, h) => {
      if (h.privilege !== 'admin') return false;
      this.emit({ t, technique: s.technique, dst: d.id, outcome: 'success', message: `Deleted volume shadow copies on ${d.id}` });
      return true;
    });
    if (backups && this.param('backups', 'immutable') !== false) return n;
    const nas = this.twin.devices.find((x) => x.type === 'nas');
    if (!nas) return n;
    const src = this.active()[0];
    if (!src) return n;
    const res = this.flow({ src: src.id, dst: nas.id, port: 445, behaviour: 'lateral', technique: s.technique });
    this.applyDetections(res, { src: src.id, dst: nas.id, t, technique: s.technique });
    if (res.allowed && (this.creds === 'domain' || this.hosts[nas.id].status === 'compromised')) {
      this.backupsDestroyed = true;
      this.findings.add('backups-destroyed');
      this.emit({ t, technique: s.technique, src: src.id, dst: nas.id, outcome: 'success', message: `Backup volumes on ${nas.id} deleted with admin credentials`, effects: [{ device: nas.id, flag: 'encrypted' }] });
      this.hosts[nas.id].encrypted = true;
      n++;
    } else {
      this.emit({ t, technique: s.technique, src: src.id, dst: nas.id, outcome: 'failed', by: res.allowed ? null : res.by, message: res.allowed ? `Could not log in to ${nas.id} to delete backups` : res.reason });
    }
    return n;
  }

  stageImpact(s, t) {
    const effect = s.effect || 'encrypt';
    if (effect === 'ddos') {
      let n = 0;
      for (const h of this.active()) {
        const res = this.flow({ src: h.id, dst: this.twin.internet.id, port: s.port || 80, behaviour: 'ddos', technique: s.technique });
        this.applyDetections(res, { src: h.id, dst: h.id, t, technique: s.technique });
        if (!res.allowed) {
          this.emit({ t, technique: s.technique, src: h.id, dst: this.twin.internet.id, outcome: 'blocked', by: res.by, message: res.reason });
          continue;
        }
        n++;
        this.findings.add('ddos');
        this.emit({ t, technique: s.technique, src: h.id, dst: this.twin.internet.id, outcome: 'success', message: `${h.id} is flooding a third-party target as part of a botnet`, effects: [{ device: h.id, flag: 'impact' }] });
      }
      return n;
    }
    if (effect === 'account') {
      return this.stageHostBehaviour(s, t, 'persistence', (d) => {
        this.emit({ t, technique: s.technique, dst: d.id, outcome: 'success', message: `Backdoor admin account created on ${d.id}` });
        return true;
      });
    }
    // encrypt / wipe
    let n = this.stageHostBehaviour(s, t, 'encryption', (d, h) => {
      h.encrypted = true;
      this.findings.add('encrypted');
      this.emit({ t, technique: s.technique, dst: d.id, outcome: 'success', message: `${effect === 'wipe' ? 'Wiped' : 'Encrypted'} files on ${d.id}`, effects: [{ device: d.id, flag: 'encrypted' }] });
      return true;
    });
    // ransomware also encrypts mapped network shares from any surviving client
    const clients = this.active().filter((h) => h.encrypted);
    if (clients.length) {
      for (const sv of this.twin.devices.filter((x) => ['server', 'nas'].includes(x.type))) {
        const sh = this.hosts[sv.id];
        if (sh.encrypted || sh.status === 'contained') continue;
        if (sh.status !== 'compromised' && !sh.shareAccess && this.creds === 'none') continue;
        const src = clients[0].id;
        const res = this.flow({ src, dst: sv.id, port: 445, behaviour: 'lateral', technique: s.technique });
        if (!res.allowed) {
          this.emit({ t, technique: s.technique, src, dst: sv.id, port: 445, outcome: 'blocked', by: res.by, message: `Share encryption on ${sv.id}: ${res.reason}` });
          continue;
        }
        if (this.on('edr', sv) && this.rng.chance(0.6 * (1 - this.stealth * 0.5))) {
          this.detect(sv.id, 'edr', t, s.technique);
          this.emit({ t, technique: s.technique, src, dst: sv.id, outcome: 'blocked', by: 'edr', message: `EDR on ${sv.id} spotted mass file renames over SMB and blocked the writing client` });
          continue;
        }
        sh.encrypted = true;
        n++;
        this.emit({ t, technique: s.technique, src, dst: sv.id, port: 445, outcome: 'success', message: `Encrypted the network shares on ${sv.id}`, effects: [{ device: sv.id, flag: 'encrypted' }] });
      }
    }
    return n;
  }

  // ------------------------------------------------------------------ main loop

  run() {
    const stages = this.profile.stages || [];
    let started = false;
    for (const [i, s] of stages.entries()) {
      this.stageIndex = i;
      this.stageAction = s.action;
      const dur = Number(s.duration ?? DEFAULT_DURATION[s.action] ?? 15);
      const t = this.t;
      this.tick(t);
      const isIA = INITIAL_ACCESS.has(s.action);
      if (!isIA && !this.active().length && !Object.values(this.hosts).some((h) => h.status === 'delivered')) {
        this.emit({ t, technique: s.technique, outcome: 'not-reached', message: `${s.name || s.action}: not reached (no active foothold)` });
        this.t += 1;
        continue;
      }
      this.emit({ t, technique: s.technique, outcome: 'stage', message: s.name || s.action });
      let n = 0;
      switch (s.action) {
        case 'phishing': n = this.stagePhishing(s, t); break;
        case 'exploit_public': n = this.stageExploitPublic(s, t); break;
        case 'brute_force': n = this.stageBruteForce(s, t, dur); break;
        case 'removable_media': n = this.stageLocalEntry(s, t, 'removable_media'); break;
        case 'valid_account': n = this.stageLocalEntry(s, t, 'valid_account'); break;
        case 'execute': n = this.stageExecute(s, t); break;
        case 'persistence': n = this.stageHostBehaviour(s, t, 'persistence', (d) => { this.emit({ t, technique: s.technique, dst: d.id, outcome: 'success', message: `Persistence installed on ${d.id}` }); }); break;
        case 'privilege_escalation': n = this.stagePrivEsc(s, t); break;
        case 'defense_evasion': n = this.stageDefenseEvasion(s, t); break;
        case 'discovery': n = this.stageDiscovery(s, t); break;
        case 'credential_access': n = this.stageCredentials(s, t); break;
        case 'lateral_movement': n = this.stageLateral(s, t, dur); break;
        case 'c2': n = this.stageC2(s, t); break;
        case 'collection': n = this.stageCollection(s, t); break;
        case 'exfiltration': n = this.stageExfil(s, t); break;
        case 'inhibit_recovery': n = this.stageInhibitRecovery(s, t); break;
        case 'impact': n = this.stageImpact(s, t); break;
        default:
          this.emit({ t, technique: s.technique, outcome: 'failed', message: `Unknown action "${s.action}" skipped` });
      }
      if (isIA && n > 0) started = true;
      // delivered-but-never-executed payloads auto-run if the profile has no execute stage
      if (isIA && !stages.some((x) => x.action === 'execute')) this.stageExecute({ technique: s.technique }, t + 1);
      this.t = t + dur;
    }
    // the response team still acts after the attacker is done (for MTTC metrics)
    this.tick(Infinity);
    void started;
    return this.result();
  }

  result() {
    const devices = {};
    for (const [id, h] of Object.entries(this.hosts)) {
      devices[id] = { ...h, finalStatus: finalStatus(h) };
    }
    const sim = {
      profile: { id: this.profile.id, name: this.profile.name, family: this.profile.family, objective: this.profile.objective },
      seed: this.opt.seed,
      duration: this.t,
      events: this.events,
      devices,
      creds: this.creds,
      exfiltrated: this.exfiltrated,
      backupsDestroyed: this.backupsDestroyed,
      firstDetection: this.firstDetection,
      firstCompromise: this.firstCompromise,
      findings: [...this.findings],
    };
    sim.report = buildReport(sim, { twin: this.twin, defences: this.def, customDefences: this.custom, profile: this.profile });
    return sim;
  }
}

export function finalStatus(h) {
  if (h.status === 'contained') return 'contained';
  if (h.status === 'compromised') return h.detected ? 'detected' : 'compromised';
  if (h.status === 'blocked') return 'blocked';
  if (h.shareAccess || h.encrypted || h.exfiltrated) return 'impacted';
  if (h.status === 'delivered') return 'blocked';
  return 'clean';
}

function nameOf(id, custom) {
  if (!id) return null;
  if (id === 'nat') return 'NAT router';
  const c = (custom || []).find((x) => x.id === id);
  if (c) return c.name;
  return DEFENCE_BY_ID[id]?.name || id;
}

function clamp01(x) {
  return Math.max(0, Math.min(1, Number(x) || 0));
}

// ---------------------------------------------------------------------------- public api

export function simulate(input) {
  validateProfile(input.profile, true);
  return new Sim(input).run();
}

/** Run the same scenario many times with different seeds to estimate probabilities. */
export function monteCarlo(input, runs = 200) {
  const counts = {};
  const scores = [];
  const mttd = [];
  let detectedRuns = 0;
  let objective = 0;
  for (const d of input.twin.devices) counts[d.id] = { compromised: 0, encrypted: 0, exfiltrated: 0 };
  for (let i = 0; i < runs; i++) {
    const r = new Sim({ ...input, options: { ...(input.options || {}), seed: (input.options?.seed || 1) * 7919 + i } }).run();
    scores.push(r.report.score);
    if (r.report.metrics.objectiveAchieved) objective++;
    if (r.firstDetection !== null) detectedRuns++;
    // Same definition as the single-run report. A run with no compromise has no
    // detection delay to measure, so it is left out of the mean.
    if (r.firstCompromise !== null && r.report.metrics.timeToDetect !== null) mttd.push(r.report.metrics.timeToDetect);
    for (const [id, h] of Object.entries(r.devices)) {
      if (h.compromisedAt !== null) counts[id].compromised++;
      if (h.encrypted) counts[id].encrypted++;
      if (h.exfiltrated) counts[id].exfiltrated++;
    }
  }
  scores.sort((a, b) => a - b);
  const pct = (q) => scores[Math.min(scores.length - 1, Math.floor(q * scores.length))];
  const perDevice = Object.fromEntries(Object.entries(counts).map(([id, c]) => [id, {
    compromised: c.compromised / runs, encrypted: c.encrypted / runs, exfiltrated: c.exfiltrated / runs,
  }]));
  return {
    runs,
    meanScore: Math.round(scores.reduce((a, b) => a + b, 0) / runs),
    p10: pct(0.1), median: pct(0.5), p90: pct(0.9),
    objectiveRate: objective / runs,
    detectionRate: detectedRuns / runs,
    meanTimeToDetect: mttd.length ? Math.round(mttd.reduce((a, b) => a + b, 0) / mttd.length) : null,
    perDevice,
  };
}

export const ACTIONS = Object.keys(DEFAULT_DURATION);

/** Validate a malware/attack profile. Throws on hard errors when strict, else returns problems. */
export function validateProfile(p, strict = false) {
  const problems = [];
  if (!p || typeof p !== 'object') problems.push('Profile must be an object');
  else {
    if (!p.name) problems.push('name is required');
    if (!Array.isArray(p.stages) || !p.stages.length) problems.push('stages must be a non-empty array');
    else {
      if (!INITIAL_ACCESS.has(p.stages[0].action)) problems.push(`first stage should be initial access (${[...INITIAL_ACCESS].join(', ')})`);
      p.stages.forEach((s, i) => {
        if (!ACTIONS.includes(s.action)) problems.push(`stage ${i + 1}: unknown action "${s.action}"`);
      });
    }
    for (const k of ['evasion', 'stealth']) if (p[k] !== undefined && !(p[k] >= 0 && p[k] <= 1)) problems.push(`${k} must be between 0 and 1`);
    if (p.payload || p.code || p.shellcode) problems.push('profiles describe behaviour only: executable payload fields are not allowed');
  }
  if (strict && problems.length) throw new Error(`Invalid profile: ${problems.join('; ')}`);
  return problems;
}
