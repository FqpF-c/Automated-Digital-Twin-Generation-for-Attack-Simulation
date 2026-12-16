// Turns a raw simulation into metrics, a resilience score and recommendations.
import { DEFENCE_BY_ID } from './defences.js';
import { techniqueInfo } from './mitre.js';

const OUTCOME_RANK = { success: 4, detected: 3, blocked: 2, failed: 1, 'not-reached': 0 };

export function grade(score) {
  if (score >= 90) return 'A';
  if (score >= 75) return 'B';
  if (score >= 60) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

export function buildReport(sim, { twin, defences, customDefences, profile }) {
  const hosts = Object.values(sim.devices);
  const crit = Object.fromEntries(twin.devices.map((d) => [d.id, d.criticality]));
  const recoverable = !!defences.backups?.enabled && !sim.backupsDestroyed;

  let loss = 0;
  let maxLoss = 0;
  for (const h of hosts) {
    const c = crit[h.id] || 1;
    maxLoss += c * 2.2;
    let l = 0;
    if (h.compromisedAt !== null) l += h.containedAt !== null ? 0.5 : 1;
    else if (h.shareAccess) l += 0.3;
    if (h.encrypted) l += recoverable ? 0.3 : 1;
    if (h.exfiltrated) l += 1.2;
    loss += c * l;
  }
  let score = Math.max(0, Math.min(100, Math.round(100 * (1 - loss / maxLoss))));

  const compromised = hosts.filter((h) => h.compromisedAt !== null);
  const contained = hosts.filter((h) => h.containedAt !== null);
  const mttc = contained.length
    ? Math.round(contained.reduce((a, h) => a + (h.containedAt - (h.compromisedAt ?? h.containedAt)), 0) / contained.length)
    : null;
  const mttd = sim.firstDetection !== null ? Math.max(0, sim.firstDetection - (sim.firstCompromise ?? sim.firstDetection)) : null;

  const objective = profile.objective || 'access';
  const objectiveAchieved = {
    encrypt: hosts.some((h) => h.encrypted),
    exfiltrate: sim.exfiltrated.length > 0,
    disrupt: sim.findings.includes('ddos'),
    access: compromised.length > 0,
  }[objective] ?? compromised.length > 0;

  // which controls did what
  const eff = {};
  for (const e of sim.events) {
    if (!e.by || !['blocked', 'detected', 'contained', 'failed'].includes(e.outcome)) continue;
    const k = e.by;
    eff[k] = eff[k] || { id: k, name: e.byName || k, blocked: 0, detected: 0, contained: 0 };
    if (e.outcome === 'blocked' || e.outcome === 'failed') eff[k].blocked++;
    if (e.outcome === 'detected') eff[k].detected++;
    if (e.outcome === 'contained') eff[k].contained++;
  }
  const effectiveness = Object.values(eff).sort((a, b) => (b.blocked + b.contained * 2 + b.detected) - (a.blocked + a.contained * 2 + a.detected));

  // ATT&CK coverage: best outcome the attacker achieved per technique
  const tech = {};
  for (const e of sim.events) {
    if (!e.technique || e.outcome === 'stage' || e.outcome === 'contained' || e.outcome === 'info') continue;
    const cur = tech[e.technique];
    const rank = OUTCOME_RANK[e.outcome] ?? 0;
    if (!cur || rank > cur.rank) tech[e.technique] = { ...techniqueInfo(e.technique), outcome: e.outcome, rank };
  }
  const techniques = Object.values(tech).map(({ rank, ...t }) => t);

  const stageOutcomes = (profile.stages || []).map((s, i) => {
    const evs = sim.events.filter((e) => e.stage === i && e.outcome !== 'stage');
    let outcome = 'not-reached';
    if (evs.some((e) => e.outcome === 'success')) outcome = 'success';
    else if (evs.some((e) => e.outcome === 'blocked' || e.outcome === 'failed')) outcome = 'blocked';
    else if (evs.some((e) => e.outcome === 'detected')) outcome = 'detected';
    return { index: i, name: s.name || s.action, action: s.action, technique: s.technique, outcome };
  });

  // the attacker reaching its goal is a failed defence, however little else was touched
  if (objectiveAchieved) score = Math.round(score * 0.6);

  const metrics = {
    devices: hosts.length,
    compromised: compromised.length,
    contained: contained.length,
    detected: hosts.filter((h) => h.detected).length,
    encrypted: hosts.filter((h) => h.encrypted).length,
    exfiltrated: sim.exfiltrated.length,
    blockedAttempts: sim.events.filter((e) => e.outcome === 'blocked').length,
    timeToDetect: mttd,
    timeToContain: mttc,
    attackDuration: sim.duration,
    objective,
    objectiveAchieved,
    recoverable: hosts.some((h) => h.encrypted) ? recoverable : null,
    credentials: sim.creds,
  };

  return {
    score,
    grade: grade(score),
    verdict: verdictText(metrics, profile),
    metrics,
    effectiveness,
    techniques,
    stageOutcomes,
    recommendations: recommend(sim, defences, twin, metrics),
    customDefencesUsed: (customDefences || []).map((c) => c.name),
  };
}

function verdictText(m, profile) {
  const name = profile.name || 'The attack';
  if (!m.compromised) return `${name} never got a foothold: every initial access attempt was stopped.`;
  if (!m.objectiveAchieved) {
    return `${name} compromised ${m.compromised} device${m.compromised > 1 ? 's' : ''} but did not reach its goal (${m.objective}).`;
  }
  const bits = [`${name} reached its goal (${m.objective})`, `${m.compromised}/${m.devices} devices compromised`];
  if (m.encrypted) bits.push(`${m.encrypted} encrypted${m.recoverable ? ', recoverable from backup' : ', no clean backup'}`);
  if (m.exfiltrated) bits.push('data stolen');
  return `${bits.join(', ')}.`;
}

function rec(list, defences, id, priority, title, detail, params) {
  if (list.some((r) => r.id === `${id}:${title}`)) return;
  const state = defences[id];
  const alreadyOn = state?.enabled && (!params || Object.entries(params).every(([k, v]) => state.params?.[k] === v)) && (state.targets === 'all' || DEFENCE_BY_ID[id]?.scope === 'network');
  if (alreadyOn) return;
  list.push({ id: `${id}:${title}`, defence: id, defenceName: DEFENCE_BY_ID[id]?.name || id, priority, title, detail, apply: { defence: id, params: params || null } });
}

function recommend(sim, defences, twin, m) {
  const f = new Set(sim.findings);
  const out = [];
  const on = (id) => !!defences[id]?.enabled;
  if (f.has('phish-clicked') || f.has('phish-delivered')) {
    rec(out, defences, 'email_filter', 'high', 'Filter inbound email', 'Malicious email reached staff inboxes. An email security gateway sandboxes attachments and rewrites links.');
    rec(out, defences, 'user_training', 'medium', 'Run phishing awareness training', 'A user opened the lure. Regular phishing simulations cut click rates by roughly two thirds.');
  }
  if (f.has('exec-unblocked') || f.has('lateral-exploit') || f.has('lateral-creds')) {
    rec(out, defences, 'edr', 'high', 'Deploy EDR with auto-isolation', 'Malware ran undetected on endpoints. Behavioural EDR catches credential dumping and mass encryption and isolates the host.');
    rec(out, defences, 'app_allowlist', 'medium', 'Enable application allow-listing', 'Unknown executables could run. Allow-listing stops dropped payloads from executing at all.');
  }
  if (f.has('unpatched-exploited')) {
    rec(out, defences, 'patching', 'high', 'Patch exploited vulnerabilities', 'The attack exploited known CVEs. Apply security updates within 14 days of release.', { level: 'full' });
  }
  if (f.has('privesc')) rec(out, defences, 'patching', 'medium', 'Close local privilege escalation', 'A local exploit gave the attacker admin rights.', { level: 'full' });
  if (f.has('lateral-exploit') || f.has('lateral-creds') || f.has('share-access')) {
    rec(out, defences, 'host_firewall', 'high', 'Turn on host firewalls', 'Malware spread workstation-to-workstation over SMB/RDP. Workstations never need inbound admin protocols from peers.');
    rec(out, defences, 'segmentation', 'medium', 'Segment the network', 'One compromised PC could reach every other device. VLAN ACLs with client isolation contain the blast radius.', { isolateClients: true });
  }
  if (f.has('domain-creds')) rec(out, defences, 'least_privilege', 'high', 'Remove local admin rights', 'A cached admin password was dumped from a workstation and reused everywhere.');
  if (f.has('rdp-exposed') || f.has('bruteforce-success')) {
    rec(out, defences, 'mfa', 'high', 'Require MFA for remote access', 'Remote Desktop is reachable from the internet. MFA stops guessed or leaked passwords from being enough.');
    rec(out, defences, 'account_lockout', 'medium', 'Enable account lockout', 'Unlimited login attempts make password guessing cheap.');
    if (twin.perimeter.portForwards.some((p) => p.port === 3389)) {
      out.push({ id: 'config:rdp-forward', defence: null, priority: 'high', title: 'Remove the RDP port forward', detail: 'Publish remote access through a VPN or RD Gateway with MFA instead of forwarding 3389 to the server (edit perimeter.portForwards in the twin config).', apply: null });
    }
  }
  if (f.has('upnp-exposure')) rec(out, defences, 'perimeter_firewall', 'high', 'Use a real perimeter firewall', 'The basic router auto-exposed IoT devices to the internet through UPnP.');
  if (f.has('c2')) {
    rec(out, defences, 'dns_filter', 'medium', 'Add protective DNS', 'Implants reached their command server. A DNS filter blocks known-bad and newly registered domains.');
    if (on('perimeter_firewall') && defences.perimeter_firewall.params?.egress !== 'restricted') {
      rec(out, defences, 'perimeter_firewall', 'medium', 'Restrict outbound traffic', 'Anything inside can talk to any internet port. Allow only web and DNS outbound.', { egress: 'restricted' });
    } else rec(out, defences, 'perimeter_firewall', 'medium', 'Restrict outbound traffic', 'Allow only web and DNS outbound so non-standard C2 ports are blocked.', { egress: 'restricted' });
  }
  if (f.has('exfil')) {
    rec(out, defences, 'ids', 'medium', 'Monitor for large outbound transfers', 'Gigabytes left the network unnoticed. An IDS flags unusual transfer volumes.');
    rec(out, defences, 'dns_filter', 'low', 'Block personal file-sharing sites', 'Data left through a cloud storage service.', { blockFileSharing: true });
  }
  if (f.has('encrypted') && !on('backups')) rec(out, defences, 'backups', 'high', 'Keep offline / immutable backups', 'Files were encrypted with no clean backup to restore from.');
  if (f.has('backups-destroyed')) rec(out, defences, 'backups', 'high', 'Make backups immutable', 'The attacker deleted the online backups with stolen admin credentials.', { immutable: true });
  if (f.has('alert-unanswered') || (m.detected && !m.contained && m.compromised)) {
    rec(out, defences, 'siem', 'high', 'Have someone respond to alerts', 'Security tools raised alerts but nobody acted on them. A SIEM/SOC (or managed detection service) turns alerts into containment.');
  }
  if (m.compromised && m.timeToDetect === null) {
    rec(out, defences, 'ids', 'medium', 'Add network detection', 'The attack was never detected. An IDS on the core switch sees scans, exploits and beaconing.');
    rec(out, defences, 'edr', 'high', 'Add endpoint detection', 'No endpoint control saw the attacker.');
  }
  if (f.has('ddos')) {
    rec(out, defences, 'perimeter_firewall', 'medium', 'Block IoT outbound traffic', 'Office IoT devices took part in a DDoS botnet. Restricted egress stops IoT from reaching the internet.', { egress: 'restricted' });
    rec(out, defences, 'segmentation', 'medium', 'Isolate IoT on its own VLAN', 'Compromised cameras and printers should not be able to reach staff PCs or servers.');
  }
  const order = { high: 0, medium: 1, low: 2 };
  return out.sort((a, b) => order[a.priority] - order[b.priority]).slice(0, 10);
}
