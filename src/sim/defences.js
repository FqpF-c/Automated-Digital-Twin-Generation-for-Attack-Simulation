// Built-in defence catalogue. "network" controls protect the whole office,
// "host" controls are applied per device (targets = 'all' or a list of device ids).
export const DEFENCES = [
  {
    id: 'perimeter_firewall', name: 'Perimeter firewall (NGFW)', scope: 'network', category: 'Firewall',
    description: 'Stateful edge firewall. Drops unsolicited inbound traffic (no UPnP), and can restrict outbound traffic to web/DNS only.',
    params: {
      egress: { type: 'select', label: 'Outbound policy', options: ['open', 'restricted'], default: 'restricted' },
      keepForwards: { type: 'bool', label: 'Keep port forwards from the twin config', default: true },
    },
  },
  {
    id: 'host_firewall', name: 'Host firewall', scope: 'host', category: 'Firewall', appliesTo: ['workstation', 'laptop', 'server', 'nas'],
    description: 'Windows Defender Firewall / pf style rules: workstations refuse inbound SMB, RDP, SSH and WinRM from peers; servers only expose their declared services.',
    params: {},
  },
  {
    id: 'segmentation', name: 'Network segmentation (VLAN ACLs)', scope: 'network', category: 'Network',
    description: 'Inter-VLAN access control on the core switch: staff can reach server file/auth services and printers only, IoT is isolated, management is admin-only.',
    params: {
      isolateClients: { type: 'bool', label: 'Client isolation (block workstation-to-workstation)', default: false },
    },
  },
  {
    id: 'ids', name: 'Network IDS (e.g. Suricata / Snort, alert-only)', scope: 'network', category: 'IDS/IPS',
    description: 'Passive sensor on a switch SPAN port. Raises alerts on scans, exploits, brute force, beaconing and large transfers. Alerts do nothing unless someone responds (see SIEM).',
    params: { sensitivity: { type: 'range', label: 'Sensitivity', min: 0.3, max: 0.95, step: 0.05, default: 0.7 } },
  },
  {
    id: 'ips', name: 'Network IPS (inline)', scope: 'network', category: 'IDS/IPS',
    description: 'Inline prevention on the firewall/core switch. Drops flows that match signatures, so detections also block.',
    params: { sensitivity: { type: 'range', label: 'Sensitivity', min: 0.3, max: 0.95, step: 0.05, default: 0.65 } },
  },
  {
    id: 'antivirus', name: 'Antivirus (signature based)', scope: 'host', category: 'Endpoint', appliesTo: ['workstation', 'laptop', 'server', 'nas'],
    description: 'Scans files on write and execute. Very good against known malware, weak against new or packed samples.',
    params: {},
  },
  {
    id: 'edr', name: 'EDR (behavioural, auto-isolate)', scope: 'host', category: 'Endpoint', appliesTo: ['workstation', 'laptop', 'server'],
    description: 'Endpoint detection & response: watches process behaviour (credential dumping, mass encryption, lateral movement) and can isolate the host from the network.',
    params: { autoIsolate: { type: 'bool', label: 'Auto-isolate on detection', default: true } },
  },
  {
    id: 'app_allowlist', name: 'Application allow-listing', scope: 'host', category: 'Endpoint', appliesTo: ['workstation', 'laptop', 'server'],
    description: 'Only approved programs can run (AppLocker / WDAC). Blocks dropped executables, but scripts abusing built-in tools may slip through.',
    params: {},
  },
  {
    id: 'patching', name: 'Patch management', scope: 'host', category: 'Hardening',
    description: 'Keeps OS and firmware updated. "partial" = critical security patches, "full" = all updates plus hardening (default passwords changed, legacy protocols off).',
    params: { level: { type: 'select', label: 'Patch level', options: ['partial', 'full'], default: 'full' } },
  },
  {
    id: 'least_privilege', name: 'Least privilege (no local admin)', scope: 'host', category: 'Hardening', appliesTo: ['workstation', 'laptop', 'server'],
    description: 'Users work without admin rights and admins use separate accounts, so stolen credentials are worth much less.',
    params: {},
  },
  {
    id: 'mfa', name: 'Multi-factor authentication', scope: 'network', category: 'Identity',
    description: 'MFA on remote access (RDP gateway, VPN, SSH), email and admin consoles. Stops password guessing and replayed credentials on those services.',
    params: {},
  },
  {
    id: 'account_lockout', name: 'Account lockout policy', scope: 'network', category: 'Identity',
    description: 'Locks accounts after repeated failed logins, which slows brute-force and password spraying.',
    params: {},
  },
  {
    id: 'email_filter', name: 'Email security gateway', scope: 'network', category: 'Email',
    description: 'Attachment sandboxing, URL rewriting and reputation filtering for inbound mail.',
    params: { strictness: { type: 'range', label: 'Strictness', min: 0.4, max: 0.95, step: 0.05, default: 0.8 } },
  },
  {
    id: 'user_training', name: 'Security awareness training', scope: 'network', category: 'People',
    description: 'Phishing simulations and training lower the chance that a user opens a malicious attachment or link.',
    params: {},
  },
  {
    id: 'dns_filter', name: 'DNS filtering', scope: 'network', category: 'Network',
    description: 'Protective DNS resolver that blocks known-malicious and newly registered domains.',
    params: { blockFileSharing: { type: 'bool', label: 'Block personal cloud file-sharing', default: false } },
  },
  {
    id: 'backups', name: 'Offline / immutable backups', scope: 'network', category: 'Recovery',
    description: 'Daily backups to the NAS with an immutable snapshot copy off-site. They do not stop an attack but make encrypted data recoverable.',
    params: { immutable: { type: 'bool', label: 'Immutable / offline copy', default: true } },
  },
  {
    id: 'siem', name: 'SIEM / SOC monitoring', scope: 'network', category: 'Monitoring',
    description: 'Centralised logging with someone watching. Turns IDS, antivirus and login alerts into a response: the affected host is isolated after the response time.',
    params: { responseMin: { type: 'range', label: 'Response time (minutes)', min: 5, max: 480, step: 5, default: 60 } },
  },
];

export const DEFENCE_BY_ID = Object.fromEntries(DEFENCES.map((d) => [d.id, d]));

export function defaultParams(id) {
  const def = DEFENCE_BY_ID[id];
  const out = {};
  for (const [k, p] of Object.entries(def?.params || {})) out[k] = p.default;
  return out;
}

export function emptyDefenceState() {
  const state = {};
  for (const d of DEFENCES) state[d.id] = { enabled: false, targets: 'all', params: defaultParams(d.id) };
  return state;
}

function preset(enabledIds, overrides = {}) {
  const s = emptyDefenceState();
  for (const id of enabledIds) s[id].enabled = true;
  for (const [id, o] of Object.entries(overrides)) {
    s[id] = { ...s[id], ...o, params: { ...s[id].params, ...(o.params || {}) } };
  }
  return s;
}

export const PRESETS = {
  none: { name: 'No defences (flat network)', build: () => preset([]) },
  typical: {
    name: 'Typical small business',
    build: () => preset(['perimeter_firewall', 'antivirus', 'patching', 'backups', 'email_filter'], {
      perimeter_firewall: { params: { egress: 'open' } },
      patching: { params: { level: 'partial' } },
      backups: { params: { immutable: false } },
      email_filter: { params: { strictness: 0.6 } },
    }),
  },
  recommended: {
    name: 'Recommended baseline (Cyber Essentials style)',
    build: () => preset(['perimeter_firewall', 'host_firewall', 'antivirus', 'patching', 'mfa', 'account_lockout', 'backups',
      'email_filter', 'least_privilege', 'user_training', 'dns_filter']),
  },
  hardened: {
    name: 'Hardened (defence in depth)',
    build: () => preset(DEFENCES.map((d) => d.id).filter((id) => id !== 'ids'), {
      segmentation: { params: { isolateClients: true } },
      siem: { params: { responseMin: 30 } },
    }),
  },
};

/** Id of the preset the state matches exactly, or null for a custom mix. */
export function matchPreset(state) {
  const key = (s) => JSON.stringify(DEFENCES.filter((d) => s[d.id]?.enabled).map((d) => [d.id, s[d.id].targets, Object.keys(d.params).map((k) => s[d.id].params?.[k])]));
  const now = key(state || {});
  return Object.keys(PRESETS).find((id) => key(PRESETS[id].build()) === now) || null;
}

/** Does a host-scoped defence apply to the given device? */
export function appliesTo(state, id, device) {
  const s = state?.[id];
  if (!s?.enabled) return false;
  const def = DEFENCE_BY_ID[id];
  if (def?.scope === 'network') return true;
  if (def?.appliesTo && !def.appliesTo.includes(device.type)) return false;
  return s.targets === 'all' || (Array.isArray(s.targets) && s.targets.includes(device.id));
}

// ---------------------------------------------------------------------------- custom controls

/**
 * Custom defences let users add their own firewalls, IDS/IPS or endpoint agents:
 * {
 *   id, name, kind: 'firewall' | 'ids' | 'ips' | 'endpoint', enabled,
 *   placement: 'perimeter' | 'internal' | 'host',  targets: [deviceIds] (placement 'host'),
 *   defaultAction: 'allow' | 'deny'               (firewall only),
 *   rules: [ ...see below ]
 * }
 * Firewall rule: { action: 'allow'|'deny', direction: 'inbound'|'outbound'|'any', proto: 'tcp'|'udp'|'any',
 *                  ports: 'any' | '445' | '135-139,445', src: selector, dst: selector, note }
 * IDS/IPS rule:  { name, behaviour: 'scan'|'exploit'|'lateral'|'bruteforce'|'c2'|'exfiltration'|'ddos'|'any',
 *                  technique: 'T1021.002' (optional, prefix match), ports, proto, signature: text (optional,
 *                  matched against the malware profile's signatures/iocs), confidence: 0..1 }
 * Endpoint rule: { name, behaviour: 'execute'|'credential_access'|'persistence'|'privilege_escalation'|
 *                  'encryption'|'collection'|'any', technique, signature, confidence, response: 'alert'|'block'|'isolate' }
 * Selectors: 'any', 'INTERNET', a device id, 'type:workstation', 'subnet:USERS'.
 */
export const CUSTOM_KINDS = {
  firewall: 'Firewall',
  ids: 'IDS (alert)',
  ips: 'IPS (block)',
  endpoint: 'Endpoint agent',
};

export function exampleCustomDefences() {
  return [
    {
      id: 'custom-fw-1', name: 'pfSense internal firewall', kind: 'firewall', enabled: false, placement: 'internal', defaultAction: 'allow',
      rules: [
        { action: 'allow', direction: 'any', proto: 'tcp', ports: '445', src: 'subnet:USERS', dst: 'SRV-01', note: 'File shares' },
        { action: 'deny', direction: 'any', proto: 'tcp', ports: '135-139,445,3389,5985', src: 'subnet:USERS', dst: 'subnet:USERS', note: 'No peer-to-peer admin protocols' },
      ],
    },
    {
      id: 'custom-ids-1', name: 'Suricata custom rules', kind: 'ips', enabled: false, placement: 'internal',
      rules: [
        { name: 'SMB exploit attempt (MS17-010 / SMBGhost)', behaviour: 'exploit', ports: '445', confidence: 0.9 },
        { name: 'Telnet login to IoT', behaviour: 'any', ports: '23', confidence: 0.95 },
      ],
    },
  ];
}

export function parsePorts(spec) {
  if (spec === undefined || spec === null || spec === '' || String(spec).toLowerCase() === 'any') return null;
  const out = [];
  for (const part of String(spec).split(',')) {
    const p = part.trim();
    if (!p) continue;
    if (p.includes('-')) {
      const [a, b] = p.split('-').map(Number);
      if (Number.isFinite(a) && Number.isFinite(b)) out.push([Math.min(a, b), Math.max(a, b)]);
    } else if (Number.isFinite(Number(p))) out.push([Number(p), Number(p)]);
  }
  return out;
}

export function portMatches(spec, port) {
  const ranges = parsePorts(spec);
  if (!ranges) return true;
  if (port === undefined || port === null) return false;
  return ranges.some(([a, b]) => port >= a && port <= b);
}

/** Validates a custom defence object, returns list of problems (empty = ok). */
export function validateCustomDefence(c) {
  const problems = [];
  if (!c || typeof c !== 'object') return ['must be an object'];
  if (!c.name) problems.push('name is required');
  if (!CUSTOM_KINDS[c.kind]) problems.push(`kind must be one of ${Object.keys(CUSTOM_KINDS).join(', ')}`);
  if (c.kind !== 'endpoint' && !['perimeter', 'internal', 'host'].includes(c.placement)) problems.push('placement must be perimeter, internal or host');
  if (!Array.isArray(c.rules)) problems.push('rules must be an array');
  for (const [i, r] of (c.rules || []).entries()) {
    if (c.kind === 'firewall' && !['allow', 'deny'].includes(r.action)) problems.push(`rule ${i + 1}: action must be allow or deny`);
    if (r.ports && parsePorts(r.ports)?.length === 0) problems.push(`rule ${i + 1}: cannot read ports "${r.ports}"`);
    if (r.confidence !== undefined && !(r.confidence >= 0 && r.confidence <= 1)) problems.push(`rule ${i + 1}: confidence must be 0..1`);
  }
  return problems;
}
