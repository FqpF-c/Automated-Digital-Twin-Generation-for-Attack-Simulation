#!/usr/bin/env node
// Command-line runner: simulate an attack profile against a defence preset (or a saved
// defences.json exported from the web app) and print the report.
//
//   npm run simulate -- --profile profiles/ransomware.json --preset recommended
//   npm run simulate -- --profile my-profile.yaml --defences defences.json --runs 500
import { readFileSync } from 'node:fs';
import { basename } from 'node:path';
import { generateTwin } from '../src/twin/generator.js';
import { simulate, monteCarlo } from '../src/sim/engine.js';
import { PRESETS, emptyDefenceState } from '../src/sim/defences.js';
import { parseProfileText } from '../src/sim/profiles.js';

const args = process.argv.slice(2);
const opt = (name, fallback) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 && args[i + 1] !== undefined ? args[i + 1] : fallback;
};
if (args.includes('--help') || args.includes('-h')) {
  console.log(`Usage: npm run simulate -- [options]
  --config <file>     network config (default config/network.json)
  --profile <file>    attack profile .json/.yaml (default profiles/ransomware.json)
  --preset <name>     ${Object.keys(PRESETS).join(' | ')} (default typical)
  --defences <file>   defences.json exported from the web app (overrides --preset)
  --seed <n>          random seed (default 42)
  --runs <n>          also run a Monte Carlo validation with n runs
  --patient-zero <id> force the first infected device
  --json              print the raw result as JSON`);
  process.exit(0);
}

const configPath = opt('config', 'config/network.json');
const profilePath = opt('profile', 'profiles/ransomware.json');
const { ok, errors, twin } = generateTwin(JSON.parse(readFileSync(configPath, 'utf8')));
if (!ok) {
  console.error(`Config errors:\n- ${errors.join('\n- ')}`);
  process.exit(1);
}
const profile = parseProfileText(readFileSync(profilePath, 'utf8'), basename(profilePath));

let defences;
let custom = [];
const defPath = opt('defences');
if (defPath) {
  const saved = JSON.parse(readFileSync(defPath, 'utf8'));
  defences = { ...emptyDefenceState(), ...(saved.defences || saved) };
  custom = saved.custom || [];
} else {
  const preset = PRESETS[opt('preset', 'typical')];
  if (!preset) {
    console.error(`Unknown preset. Use one of: ${Object.keys(PRESETS).join(', ')}`);
    process.exit(1);
  }
  defences = preset.build();
}

const input = { twin, defences, customDefences: custom, profile, options: { seed: Number(opt('seed', 42)), patientZero: opt('patient-zero', null) } };
const sim = simulate(input);
const runs = Number(opt('runs', 0));
const mc = runs > 0 ? monteCarlo(input, runs) : null;

if (args.includes('--json')) {
  console.log(JSON.stringify({ report: sim.report, events: sim.events, monteCarlo: mc }, null, 2));
  process.exit(0);
}

const r = sim.report;
const m = r.metrics;
const fmt = (min) => (min === null || min === undefined ? '-' : `${Math.floor(min / 60)}h${String(Math.round(min % 60)).padStart(2, '0')}m`);
console.log(`\n${twin.name}  vs  ${profile.name}`);
console.log(`Defences: ${Object.entries(defences).filter(([, s]) => s.enabled).map(([id]) => id).join(', ') || 'none'}${custom.length ? ` + ${custom.length} custom` : ''}\n`);
for (const e of sim.events) {
  if (e.outcome === 'stage') console.log(`\n  == Stage ${e.stage + 1}: ${e.message} ${e.technique ? `(${e.technique})` : ''}`);
  else console.log(`  ${fmt(e.t).padStart(6)}  ${e.outcome.padEnd(10)} ${e.message}${e.byName ? `  [${e.byName}]` : ''}`);
}
console.log(`\nScore ${r.score}/100, grade ${r.grade}: ${r.verdict}`);
console.log(`Compromised ${m.compromised}/${m.devices}, detected ${m.detected}, isolated ${m.contained}, encrypted ${m.encrypted}, data stolen: ${m.exfiltrated ? 'yes' : 'no'}`);
console.log(`Time to detect ${fmt(m.timeToDetect)}, time to contain ${fmt(m.timeToContain)}, attacker goal (${m.objective}) ${m.objectiveAchieved ? 'ACHIEVED' : 'denied'}`);
if (r.recommendations.length) {
  console.log('\nRecommendations:');
  for (const x of r.recommendations) console.log(`  [${x.priority}] ${x.title}`);
}
if (mc) console.log(`\nMonte Carlo (${mc.runs} runs): mean score ${mc.meanScore} (P10 ${mc.p10}, P90 ${mc.p90}), attacker success ${Math.round(mc.objectiveRate * 100)}%, detected in ${Math.round(mc.detectionRate * 100)}% of runs`);
