// Digital twin generation: turns a declarative network description (config/network.json,
// an nmap import, or a hand-edited JSON) into a validated, enriched model that the
// simulator and the 3D scene both use.
import { vulnsForDevice } from './vulnCatalog.js';

export const DEVICE_TYPES = ['workstation', 'server', 'nas', 'firewall', 'switch', 'printer', 'camera', 'ap', 'iot', 'laptop'];
const ENDPOINT_TYPES = new Set(['workstation', 'laptop', 'server', 'nas']);

export const TYPE_LABEL = {
  workstation: 'Workstation', laptop: 'Laptop', server: 'Server', nas: 'Backup NAS', firewall: 'Firewall / router',
  switch: 'Switch', printer: 'Printer', camera: 'IP camera', ap: 'Wi-Fi AP', iot: 'IoT device',
};

function ipToInt(ip) {
  return ip.split('.').reduce((a, o) => (a << 8) + Number(o), 0) >>> 0;
}
function intToIp(n) {
  return [24, 16, 8, 0].map((s) => (n >>> s) & 255).join('.');
}
export function parseCidr(cidr) {
  const [ip, bitsStr] = String(cidr).split('/');
  const bits = Number(bitsStr);
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(ip || '') || !(bits >= 8 && bits <= 30)) throw new Error(`Invalid CIDR "${cidr}"`);
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  const net = ipToInt(ip) & mask;
  return { network: net >>> 0, mask, bits, first: (net + 1) >>> 0, last: ((net | ~mask) - 1) >>> 0 };
}
export function ipInCidr(ip, cidr) {
  const c = parseCidr(cidr);
  return ((ipToInt(ip) & c.mask) >>> 0) === c.network;
}

function macFor(id) {
  let h = 0;
  for (const ch of id) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
  const b = [0x02, 0x1a, (h >>> 24) & 255, (h >>> 16) & 255, (h >>> 8) & 255, h & 255];
  return b.map((x) => x.toString(16).padStart(2, '0')).join(':');
}

/**
 * Validate and enrich a network config.
 * @returns {{ok:boolean, errors:string[], warnings:string[], twin:object|null}}
 */
export function generateTwin(config) {
  const errors = [];
  const warnings = [];
  if (!config || typeof config !== 'object') return { ok: false, errors: ['Config must be a JSON object'], warnings, twin: null };
  const subnets = (config.subnets || []).map((s) => ({ ...s }));
  if (!subnets.length) errors.push('At least one subnet is required');
  const subnetById = new Map();
  for (const s of subnets) {
    if (!s.id) { errors.push('Every subnet needs an id'); continue; }
    try { s._range = parseCidr(s.cidr); } catch (e) { errors.push(e.message); continue; }
    s.name = s.name || s.id;
    subnetById.set(s.id, s);
  }
  const devices = [];
  const seen = new Set();
  const usedIps = new Set();
  for (const raw of config.devices || []) {
    const d = { ...raw };
    if (!d.id) { errors.push('Every device needs an id'); continue; }
    if (seen.has(d.id)) { errors.push(`Duplicate device id ${d.id}`); continue; }
    seen.add(d.id);
    d.type = (d.type || 'workstation').toLowerCase();
    if (!DEVICE_TYPES.includes(d.type)) warnings.push(`${d.id}: unknown type "${d.type}", treated as iot`);
    if (!DEVICE_TYPES.includes(d.type)) d.type = 'iot';
    if (!d.subnet || !subnetById.has(d.subnet)) {
      const fallback = d.ip && subnets.find((s) => s._range && ipInCidr(d.ip, s.cidr));
      if (fallback) d.subnet = fallback.id;
      else { warnings.push(`${d.id}: subnet "${d.subnet}" not found, using ${subnets[0]?.id}`); d.subnet = subnets[0]?.id; }
    }
    if (d.ip) {
      const s = subnetById.get(d.subnet);
      if (s && !ipInCidr(d.ip, s.cidr)) warnings.push(`${d.id}: ${d.ip} is outside ${s.cidr}`);
      if (usedIps.has(d.ip)) errors.push(`${d.id}: IP ${d.ip} already in use`);
      usedIps.add(d.ip);
    }
    d.name = d.name || d.id;
    d.os = d.os || 'Unknown';
    d.criticality = Math.max(1, Math.min(5, Number(d.criticality) || 2));
    d.services = (d.services || []).map((s) => ({ port: Number(s.port), proto: (s.proto || 'tcp').toLowerCase(), name: s.name || String(s.port) }));
    d.data = d.data || [];
    d.admin = !!d.admin;
    devices.push(d);
  }
  // DHCP-style address assignment for devices without a static IP
  for (const d of devices) {
    if (d.ip) continue;
    const s = subnetById.get(d.subnet);
    if (!s?._range) continue;
    let n = s._range.first + 100;
    while (usedIps.has(intToIp(n)) && n < s._range.last) n++;
    d.ip = intToIp(n);
    d.ipSource = 'dhcp';
    usedIps.add(d.ip);
  }
  for (const d of devices) {
    d.mac = macFor(d.id);
    d.vlan = subnetById.get(d.subnet)?.vlan ?? null;
    d.vulns = vulnsForDevice(d);
    d.endpoint = ENDPOINT_TYPES.has(d.type);
  }

  // topology: endpoints -> core switch -> firewall -> internet (wireless devices hang off the AP)
  const firewall = devices.find((d) => d.type === 'firewall');
  const core = devices.find((d) => d.type === 'switch');
  const ap = devices.find((d) => d.type === 'ap');
  if (!firewall) warnings.push('No firewall/router found: the twin assumes an unmanaged ISP router at the edge');
  if (!core) warnings.push('No switch found: devices are linked straight to the edge router');
  const internetId = config.internet?.id || 'INTERNET';
  const links = [];
  const edgeId = firewall?.id || 'EDGE';
  links.push({ a: internetId, b: edgeId, kind: 'wan' });
  if (core) links.push({ a: edgeId, b: core.id, kind: 'trunk' });
  for (const d of devices) {
    if (d === firewall || d === core) continue;
    const uplink = d.wireless && ap ? ap.id : core?.id || edgeId;
    links.push({ a: d.id, b: uplink, kind: d.wireless ? 'wifi' : 'ethernet' });
  }

  const forwards = (config.perimeter?.portForwards || []).map((f) => ({ port: Number(f.port), proto: (f.proto || 'tcp').toLowerCase(), to: f.to, note: f.note || '' }));
  for (const f of forwards) {
    if (!seen.has(f.to)) errors.push(`Port forward ${f.port} points at unknown device ${f.to}`);
  }

  const twin = {
    name: config.name || 'Untitled network',
    description: config.description || '',
    generatedAt: new Date().toISOString(),
    internet: { id: internetId, name: config.internet?.name || 'Internet' },
    edgeId,
    coreId: core?.id || null,
    subnets: subnets.map(({ _range, ...s }) => ({ ...s, hosts: devices.filter((d) => d.subnet === s.id).map((d) => d.id) })),
    devices,
    links,
    perimeter: { portForwards: forwards },
  };
  twin.summary = summarise(twin);
  return { ok: errors.length === 0, errors, warnings, twin };
}

function summarise(twin) {
  const byType = {};
  for (const d of twin.devices) byType[d.type] = (byType[d.type] || 0) + 1;
  const vulnCount = twin.devices.reduce((a, d) => a + d.vulns.length, 0);
  const exposed = twin.perimeter.portForwards.map((f) => `${f.to}:${f.port}/${f.proto}`);
  return { devices: twin.devices.length, byType, subnets: twin.subnets.length, vulnerabilities: vulnCount, exposedServices: exposed };
}

export function deviceById(twin, id) {
  return twin.devices.find((d) => d.id === id) || null;
}

/** Resolve a target selector: "any", "WS-03", "id:WS-03", "type:workstation", "subnet:USERS", "exposed". */
export function selectDevices(twin, selector, { exclude = [] } = {}) {
  const ex = new Set(exclude);
  const sels = Array.isArray(selector) ? selector : String(selector || 'any').split(',').map((s) => s.trim());
  const out = new Map();
  for (const sel of sels) {
    let list;
    if (sel === 'any' || sel === '*') list = twin.devices;
    else if (sel === 'endpoints') list = twin.devices.filter((d) => d.endpoint);
    else if (sel === 'exposed') {
      const ids = new Set(twin.perimeter.portForwards.map((f) => f.to));
      list = twin.devices.filter((d) => ids.has(d.id));
    } else if (sel.startsWith('type:')) list = twin.devices.filter((d) => d.type === sel.slice(5));
    else if (sel.startsWith('subnet:')) list = twin.devices.filter((d) => d.subnet === sel.slice(7));
    else list = twin.devices.filter((d) => d.id === sel.replace(/^id:/, ''));
    for (const d of list) if (!ex.has(d.id)) out.set(d.id, d);
  }
  return [...out.values()];
}
