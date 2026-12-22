import { test } from 'node:test';
import assert from 'node:assert/strict';
import { simulate, monteCarlo, validateProfile } from '../src/sim/engine.js';
import { PRESETS, emptyDefenceState } from '../src/sim/defences.js';
import { profileFromBinary } from '../src/sim/profiles.js';
import { loadTwin, profile } from './helpers.js';

const twin = loadTwin();
const run = (name, defences, options = {}, customDefences = []) =>
  simulate({ twin, defences, customDefences, profile: profile(name), options: { seed: 42, ...options } });

test('simulation is deterministic for a given seed', () => {
  const a = run('ransomware', PRESETS.typical.build());
  const b = run('ransomware', PRESETS.typical.build());
  assert.deepEqual(a.events, b.events);
  assert.equal(a.report.score, b.report.score);
});

test('every built-in profile is valid and runs', () => {
  for (const name of ['ransomware', 'worm', 'trojan', 'bruteforce', 'exfiltration', 'iot-botnet']) {
    assert.deepEqual(validateProfile(profile(name)), [], name);
    const r = run(name, PRESETS.none.build());
    assert.ok(r.events.length > 0);
    assert.ok(r.report.score >= 0 && r.report.score <= 100);
  }
});

test('defences lower the expected damage of ransomware', () => {
  const input = { twin, profile: profile('ransomware'), options: { seed: 7 } };
  const none = monteCarlo({ ...input, defences: PRESETS.none.build() }, 120);
  const hardened = monteCarlo({ ...input, defences: PRESETS.hardened.build() }, 120);
  assert.ok(hardened.meanScore > none.meanScore + 30, `${hardened.meanScore} vs ${none.meanScore}`);
  assert.ok(hardened.objectiveRate < none.objectiveRate);
});

test('worm spreads over SMB on a flat, unpatched network', () => {
  const r = run('worm', PRESETS.none.build(), { patientZero: 'WS-06' });
  assert.ok(r.report.metrics.compromised >= 4, `compromised ${r.report.metrics.compromised}`);
  assert.ok(r.events.some((e) => e.technique === 'T1210' && e.outcome === 'success'));
});

test('patching stops the SMB worm from spreading', () => {
  const d = emptyDefenceState();
  d.patching.enabled = true;
  const r = run('worm', d, { patientZero: 'WS-06' });
  assert.equal(r.report.metrics.compromised, 1, 'only patient zero');
  assert.ok(r.events.some((e) => e.by === 'patching'));
});

test('a custom firewall rule can block lateral movement', () => {
  const custom = [{
    id: 'fw-test', name: 'Test internal firewall', kind: 'firewall', placement: 'internal', defaultAction: 'allow', enabled: true,
    rules: [{ action: 'deny', direction: 'any', proto: 'tcp', ports: '445', src: 'type:workstation', dst: 'any' }],
  }];
  const r = run('worm', PRESETS.none.build(), { patientZero: 'WS-06' }, custom);
  assert.equal(r.report.metrics.compromised, 1);
  assert.ok(r.events.some((e) => e.by === 'fw-test' && e.outcome === 'blocked'));
});

test('a custom IPS signature drops matching traffic', () => {
  const custom = [{
    id: 'ips-test', name: 'Custom Suricata', kind: 'ips', placement: 'internal', enabled: true,
    rules: [{ name: 'EternalBlue', behaviour: 'exploit', ports: '445', signature: 'eternalblue', confidence: 1 }],
  }];
  const r = run('worm', PRESETS.none.build(), { patientZero: 'WS-06' }, custom);
  assert.ok(r.events.some((e) => e.by === 'ips-test' && e.outcome === 'blocked'));
  assert.ok(r.report.metrics.compromised < 4);
});

test('MFA stops RDP brute force even with a guessed password', () => {
  const d = emptyDefenceState();
  d.mfa.enabled = true;
  for (let seed = 1; seed < 20; seed++) {
    const r = run('bruteforce', d, { seed });
    assert.equal(r.report.metrics.compromised, 0, `seed ${seed}`);
  }
});

test('segmentation stops an IoT botnet pivoting into the LAN', () => {
  const d = emptyDefenceState();
  d.segmentation.enabled = true;
  const r = run('iot-botnet', d);
  assert.ok(r.devices['CAM-01'].compromisedAt !== null, 'camera is exposed via UPnP without a perimeter firewall');
  const pivots = r.events.filter((e) => e.technique === 'T1210' && e.outcome === 'success');
  assert.equal(pivots.length, 0);
  assert.ok(r.events.some((e) => e.by === 'segmentation'));
});

test('a perimeter firewall removes UPnP exposure', () => {
  const d = emptyDefenceState();
  d.perimeter_firewall.enabled = true;
  const r = run('iot-botnet', d);
  assert.equal(r.report.metrics.compromised, 0);
});

test('recommends backups when ransomware encrypts without them', () => {
  const r = run('ransomware', PRESETS.none.build(), { patientZero: 'WS-01' });
  assert.ok(r.report.metrics.encrypted > 0);
  assert.ok(r.report.recommendations.some((x) => x.defence === 'backups'));
});

test('profiles must describe behaviour, not carry code', () => {
  assert.ok(validateProfile({ name: 'x', stages: [{ action: 'phishing' }], payload: 'TVqQAAMAAAAEAAAA' }).length > 0);
  assert.ok(validateProfile({ name: 'x', stages: [{ action: 'teleport' }] }).length > 0);
  assert.throws(() => simulate({ twin, defences: emptyDefenceState(), profile: { name: 'bad', stages: [] } }));
});

test('an uploaded binary becomes an unknown-sample profile from metadata only', () => {
  const p = profileFromBinary({ name: 'invoice.exe', size: 123456, sha256: 'a'.repeat(64), entropy: 7.6, format: 'PE (Windows executable)' });
  assert.deepEqual(validateProfile(p), []);
  assert.equal(p.known, false);
  assert.ok(p.evasion > 0.4, 'packed (high entropy) samples evade more');
  const r = simulate({ twin, defences: PRESETS.typical.build(), profile: p, options: { seed: 3, patientZero: 'WS-02' } });
  assert.ok(r.events.length > 0);
});

test('a custom endpoint agent with no target list protects every endpoint', () => {
  const custom = [{
    id: 'edr-test', name: 'Custom endpoint agent', kind: 'endpoint', placement: 'host', targets: [], enabled: true,
    rules: [{ name: 'Block any execution', behaviour: 'execute', response: 'block', confidence: 1 }],
  }];
  const r = run('ransomware', PRESETS.none.build(), { patientZero: 'WS-03' }, custom);
  assert.ok(r.events.some((e) => e.by === 'edr-test'));
  assert.equal(r.report.metrics.encrypted, 0);
});

test('Monte Carlo time to detect uses the same definition as the report', () => {
  for (const name of ['bruteforce', 'ransomware', 'worm']) {
    const input = { twin, profile: profile(name), defences: PRESETS.hardened.build(), options: { seed: 3 } };
    const runs = 60;
    const delays = [];
    let detected = 0;
    for (let i = 0; i < runs; i++) {
      const r = simulate({ ...input, options: { seed: 3 * 7919 + i } });
      if (r.firstDetection !== null) detected++;
      if (r.firstCompromise !== null && r.firstDetection !== null) delays.push(r.report.metrics.timeToDetect);
    }
    const mc = monteCarlo(input, runs);
    const mean = delays.length ? Math.round(delays.reduce((a, b) => a + b, 0) / delays.length) : null;
    assert.equal(mc.meanTimeToDetect, mean, name);
    assert.equal(mc.detectionRate, detected / runs, name);
    assert.ok(mc.meanTimeToDetect === null || mc.meanTimeToDetect >= 0, name);
  }
});
