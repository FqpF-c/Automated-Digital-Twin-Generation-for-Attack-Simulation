#!/usr/bin/env node
// Reproduces every number reported in the paper.
//
//   npm run experiments            writes experiments/results.json and the CSV tables
//   npm run experiments -- --runs 200   quicker, less precise
//
// All results are outputs of the simulation model with its hand-set probabilities. They
// compare configurations under that model; they are not measurements of real products.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import { generateTwin } from '../src/twin/generator.js';
import { simulate, monteCarlo } from '../src/sim/engine.js';
import { DEFENCES, PRESETS } from '../src/sim/defences.js';

const arg = process.argv.indexOf('--runs');
const RUNS = arg > 0 ? Number(process.argv[arg + 1]) : 1000;
const OUT = 'experiments';
const PROFILES = ['ransomware', 'worm', 'trojan', 'bruteforce', 'exfiltration', 'iot-botnet'];
const read = (f) => JSON.parse(readFileSync(f, 'utf8'));
const config = read('config/network.json');
const twin = generateTwin(config).twin;
const profiles = Object.fromEntries(PROFILES.map((p) => [p, read(`profiles/${p}.json`)]));

const mean = (a) => (a.length ? a.reduce((x, y) => x + y, 0) / a.length : null);
const sd = (a) => { const m = mean(a); return Math.sqrt(a.reduce((x, y) => x + (y - m) ** 2, 0) / (a.length - 1)); };
const round = (x, d = 2) => (x === null ? null : Number(x.toFixed(d)));

/** 95% Wilson score interval for a proportion. */
function wilson(k, n) {
  const z = 1.96;
  const p = k / n;
  const den = 1 + (z * z) / n;
  const mid = (p + (z * z) / (2 * n)) / den;
  const half = (z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n))) / den;
  return [Math.max(0, mid - half), Math.min(1, mid + half)];
}

/** Runs seeds firstSeed..firstSeed+runs-1; every configuration sees the same seeds. */
function batch(profile, defences, { runs = RUNS, firstSeed = 1, net = twin } = {}) {
  const scores = [];
  const ttd = [];
  const ttc = [];
  let success = 0;
  let foothold = 0;
  let detected = 0;
  let compromised = 0;
  for (let i = 0; i < runs; i++) {
    const r = simulate({ twin: net, defences, customDefences: [], profile, options: { seed: firstSeed + i } });
    const m = r.report.metrics;
    scores.push(r.report.score);
    compromised += m.compromised;
    if (m.objectiveAchieved) success++;
    if (r.firstDetection !== null) detected++;
    if (m.compromised) {
      foothold++;
      if (m.timeToDetect !== null) ttd.push(m.timeToDetect);
      if (m.timeToContain !== null) ttc.push(m.timeToContain);
    }
  }
  const [lo, hi] = wilson(success, runs);
  return {
    runs, score: round(mean(scores)), scoreCi95: round((1.96 * sd(scores)) / Math.sqrt(runs)),
    success: round(success / runs, 4), successLo: round(lo, 4), successHi: round(hi, 4),
    foothold: round(foothold / runs, 4), detected: round(detected / runs, 4), meanCompromised: round(compromised / runs),
    meanTtd: round(mean(ttd), 1), meanTtc: round(mean(ttc), 1),
  };
}
const overProfiles = (build, opts) => {
  const rows = PROFILES.map((p) => batch(opts?.mutate ? opts.mutate(profiles[p]) : profiles[p], build(), opts));
  return { score: round(mean(rows.map((r) => r.score))), success: round(mean(rows.map((r) => r.success)), 4), rows };
};

const results = { runs: RUNS, node: process.version, cpu: os.cpus()[0].model.trim(), platform: `${os.type()} ${os.release()}` };

// E2: every preset against every profile
results.presets = {};
for (const [id, p] of Object.entries(PRESETS)) {
  const o = overProfiles(p.build);
  results.presets[id] = { name: p.name, score: o.score, success: o.success, profiles: Object.fromEntries(PROFILES.map((k, i) => [k, o.rows[i]])) };
}
// the figures the app itself shows (300 runs, seed 42)
results.appDefault = Object.fromEntries(Object.entries(PRESETS).map(([id, p]) => [id, Object.fromEntries(PROFILES.map((k) => {
  const m = monteCarlo({ twin, defences: p.build(), customDefences: [], profile: profiles[k], options: { seed: 42 } }, 300);
  return [k, { score: m.meanScore, success: round(m.objectiveRate, 4) }];
}))]));

// E3: one control added to nothing, one control removed from the recommended and hardened presets
const toggled = (build, id, enabled) => () => { const s = build(); s[id].enabled = enabled; return s; };
results.ablation = DEFENCES.map((d) => {
  const row = { id: d.id, name: d.name };
  const add = overProfiles(toggled(PRESETS.none.build, d.id, true));
  row.addScore = round(add.score - results.presets.none.score);
  row.addSuccess = round(add.success - results.presets.none.success, 4);
  for (const base of ['recommended', 'hardened']) {
    if (!PRESETS[base].build()[d.id].enabled) { row[`${base}Score`] = null; row[`${base}Success`] = null; continue; }
    const rem = overProfiles(toggled(PRESETS[base].build, d.id, false));
    row[`${base}Score`] = round(rem.score - results.presets[base].score);
    row[`${base}Success`] = round(rem.success - results.presets[base].success, 4);
  }
  return row;
});

// E4: is the preset ranking stable when the attacker is made more or less capable?
const clamp = (x) => Math.max(0, Math.min(1, x));
results.sensitivity = [-0.3, -0.2, -0.1, 0, 0.1, 0.2, 0.3, 0.4].map((delta) => {
  const mutate = (p) => ({ ...p, evasion: clamp((p.evasion ?? 0.3) + delta), stealth: clamp((p.stealth ?? 0.3) + delta) });
  const row = { delta };
  for (const [id, p] of Object.entries(PRESETS)) {
    const o = overProfiles(p.build, { mutate });
    row[id] = { score: o.score, success: o.success, scores: o.rows.map((r) => r.score) };
  }
  row.rankingHolds = row.none.score < row.typical.score && row.typical.score < row.recommended.score && row.recommended.score < row.hardened.score;
  return row;
});

// E5: how many runs are enough? Spread of the estimate over 40 independent batches.
results.convergence = [25, 50, 100, 300, 1000].map((n) => {
  const est = Array.from({ length: 40 }, (_, b) => batch(profiles.ransomware, PRESETS.typical.build(), { runs: n, firstSeed: 100000 + b * n }));
  return { n, scoreSd: round(sd(est.map((e) => e.score))), successSd: round(sd(est.map((e) => e.success)), 4) };
});

// E6: cost against network size (extra workstations added to the sample office)
function scaled(n) {
  const c = structuredClone(config);
  c.subnets.find((s) => s.id === 'USERS').cidr = '10.10.0.0/16';
  for (let i = c.devices.length; i < n; i++) {
    c.devices.push({ id: `PC-${i}`, type: 'workstation', os: i % 2 ? 'Windows 10' : 'Windows 11', subnet: 'USERS', criticality: 2, services: [{ port: 445, proto: 'tcp', name: 'smb' }] });
  }
  return c;
}
const median = (a) => a.sort((x, y) => x - y)[Math.floor(a.length / 2)];
const timeIt = (fn, reps) => median(Array.from({ length: reps }, () => { const t = performance.now(); fn(); return performance.now() - t; }));
results.scaling = [13, 25, 50, 100, 200].map((n) => {
  const cfg = scaled(n);
  const net = generateTwin(cfg).twin;
  const input = { twin: net, defences: PRESETS.none.build(), customDefences: [], profile: profiles.ransomware, options: { seed: 1 } };
  let seed = 1;
  const once = () => simulate({ ...input, options: { seed: seed++ } });
  for (let i = 0; i < 20; i++) once();
  seed = 1;
  return { devices: net.devices.length, generateMs: round(timeIt(() => generateTwin(cfg), 31), 3), runMs: round(timeIt(once, n > 100 ? 41 : 101), 3) };
});
results.monteCarlo300Ms = Object.fromEntries(Object.entries(PRESETS).map(([id, p]) => [id, round(mean(PROFILES.map((k) =>
  timeIt(() => monteCarlo({ twin, defences: p.build(), customDefences: [], profile: profiles[k], options: { seed: 42 } }, 300), 5))), 1)]));

mkdirSync(OUT, { recursive: true });
writeFileSync(`${OUT}/results.json`, `${JSON.stringify(results, null, 2)}\n`);
const csv = (name, head, rows) => writeFileSync(`${OUT}/${name}.csv`, `${[head, ...rows].map((r) => r.map((x) => (/[,"]/.test(String(x)) ? `"${String(x).replace(/"/g, '""')}"` : x ?? '')).join(',')).join('\n')}\n`);
const cols = ['score', 'scoreCi95', 'success', 'successLo', 'successHi', 'foothold', 'detected', 'meanCompromised', 'meanTtd', 'meanTtc'];
csv('presets', ['preset', 'profile', ...cols], Object.entries(results.presets).flatMap(([id, p]) => PROFILES.map((k) => [id, k, ...cols.map((c) => p.profiles[k][c])])));
const ab = ['id', 'name', 'addScore', 'addSuccess', 'recommendedScore', 'recommendedSuccess', 'hardenedScore', 'hardenedSuccess'];
csv('ablation', ab, results.ablation.map((r) => ab.map((c) => r[c])));
csv('sensitivity', ['delta', ...Object.keys(PRESETS).flatMap((p) => [`${p}_score`, `${p}_success`]), 'ranking_holds'], results.sensitivity.map((r) => [r.delta, ...Object.keys(PRESETS).flatMap((p) => [r[p].score, r[p].success]), r.rankingHolds]));
csv('scaling', ['devices', 'generate_ms', 'run_ms'], results.scaling.map((r) => [r.devices, r.generateMs, r.runMs]));

console.log(`Wrote ${OUT}/ (${RUNS} runs per cell)`);
for (const [id, p] of Object.entries(results.presets)) console.log(id.padEnd(12), `score ${p.score}`, `attacker success ${(p.success * 100).toFixed(1)}%`);
