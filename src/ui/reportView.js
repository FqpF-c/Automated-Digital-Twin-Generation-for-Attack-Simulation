import { esc, fmtTime } from './util.js';
import { attackUrl } from '../sim/mitre.js';
import { STATUS_COLORS } from './theme.js';

const OUTCOME_TEXT = { success: 'Succeeded', blocked: 'Blocked', detected: 'Detected', failed: 'Failed', 'not-reached': 'Not reached' };
const OBJECTIVE_TEXT = { encrypt: 'encrypt files', exfiltrate: 'steal data', disrupt: 'disrupt service', access: 'gain access' };
const STATUS_TEXT = { clean: 'Untouched', blocked: 'Attack blocked', compromised: 'Compromised', detected: 'Attack detected', contained: 'Isolated', encrypted: 'Files encrypted', impacted: 'Data accessed' };
const outcome = (o) => `<span class="outcome o-${o}">${OUTCOME_TEXT[o] || o}</span>`;
const fact = (k, v, tone = '') => `<div><dt>${k}</dt><dd class="${tone}">${v}</dd></div>`;
const scoreTone = (n) => (n >= 75 ? 'o-good' : n >= 50 ? 'o-warn' : 'o-bad');

export function renderReport(sim, { twin, mc, compare, stale }) {
  if (!sim) return '<p class="empty">Run a simulation to see what was compromised, which defences held and what to fix first.</p>';
  const r = sim.report;
  const m = r.metrics;
  const maxEff = Math.max(1, ...r.effectiveness.map((e) => e.blocked + e.detected + e.contained));
  const encrypted = m.encrypted ? `${m.encrypted} of ${m.devices} devices, ${m.recoverable ? 'restorable' : 'no clean backup'}` : 'None';
  return `
    ${stale ? '<div class="note">These results are from your previous setup. <button id="run-again" style="margin-top:7px;display:block">Run again</button></div>' : ''}
    <div class="score"><div><div class="num ${scoreTone(r.score)}">${r.score}<small> / 100</small></div><div class="grade">Resilience, grade ${r.grade}</div></div><div>${esc(r.verdict)}</div></div>
    ${mc ? renderMc(mc, twin) : ''}
    ${compare ? renderCompare(compare) : ''}
    ${mc || compare ? '<h2>This run</h2>' : ''}
    <dl class="facts">
      ${fact(`Attacker's goal: ${esc(OBJECTIVE_TEXT[m.objective] || m.objective)}`, m.objectiveAchieved ? 'Reached' : 'Denied', m.objectiveAchieved ? 'o-bad' : 'o-good')}
      ${fact('Devices compromised', `${m.compromised} of ${m.devices}`, m.compromised ? 'o-bad' : '')}
      ${fact('Files encrypted', encrypted, m.encrypted ? 'o-bad' : '')}
      ${fact('Data stolen', m.exfiltrated ? 'Yes' : 'No', m.exfiltrated ? 'o-bad' : '')}
      ${fact('Attempts blocked', m.blockedAttempts)}
      ${fact('Time to detect', !m.compromised ? 'No foothold' : m.timeToDetect === null ? 'Never detected' : fmtTime(m.timeToDetect))}
      ${fact('Time to contain', !m.compromised ? 'No foothold' : m.timeToContain === null ? 'Never contained' : fmtTime(m.timeToContain))}
    </dl>
    ${m.encrypted > m.compromised ? '<p class="muted" style="margin-top:8px">More devices are encrypted than compromised because shared drives can be encrypted over the network.</p>' : ''}
    <h2>What to fix first</h2>
    ${r.recommendations.length ? `<div class="list">${r.recommendations.map((x) => `
      <div class="rec"><header><span>${esc(x.title)}</span><span class="outcome ${x.priority === 'high' ? 'o-bad' : x.priority === 'medium' ? 'o-warn' : 'o-not-reached'}">${x.priority[0].toUpperCase()}${x.priority.slice(1)}</span></header>
      <p>${esc(x.detail)}</p>${x.apply ? `<button data-apply-rec="${esc(x.id)}">Turn on ${esc(x.defenceName.split(' (')[0])}</button>` : ''}</div>`).join('')}</div>` : '<p class="muted">Nothing to add for this attack. Try another one, or repeat this one 300 times.</p>'}
    <h2>How far the attack got</h2>
    <ol class="chain">${r.stageOutcomes.map((s) => `<li class="${s.outcome}"><span>${esc(s.name)}</span>${outcome(s.outcome)}</li>`).join('')}</ol>
    <h2>Which controls worked</h2>
    ${r.effectiveness.length ? r.effectiveness.map((e) => `
      <div class="meter"><span>${esc(e.name)}</span><span class="muted">${[e.blocked && `${e.blocked} blocked`, e.detected && `${e.detected} detected`, e.contained && `${e.contained} isolated`].filter(Boolean).join(', ')}</span>
      <div class="bar"><i style="width:${((e.blocked + e.detected + e.contained) / maxEff) * 100}%"></i></div></div>`).join('') : '<p class="muted">No control interfered with the attack.</p>'}
    <details class="first"><summary>MITRE ATT&amp;CK techniques (${r.techniques.length})</summary>
      <table class="data"><tr><th>Technique</th><th class="n">Result</th></tr>
      ${r.techniques.map((t) => `<tr><td>${attackUrl(t.id) ? `<a class="mono" href="${attackUrl(t.id)}" target="_blank" rel="noopener">${esc(t.id)}</a>` : esc(t.id)} ${esc(t.name)}<div class="muted">${esc(t.tacticName)}</div></td><td class="n">${outcome(t.outcome)}</td></tr>`).join('')}</table></details>
    <details><summary>Devices after the attack</summary>
      ${Object.values(sim.devices).map((h) => {
        const d = twin.devices.find((x) => x.id === h.id);
        const st = h.encrypted ? 'encrypted' : h.finalStatus;
        return `<div class="item"><span class="dot" style="background:${STATUS_COLORS[st] || STATUS_COLORS.clean}"></span><span class="grow">${esc(h.id)} <span class="muted">${esc(d?.name || '')}</span></span><span class="muted">${esc(STATUS_TEXT[st] || st)}</span></div>`;
      }).join('')}</details>
    <div class="btn-row" style="margin-top:16px"><button id="dl-report-md">Download report</button><button id="dl-report-json">Download raw data</button></div>`;
}

export function renderMc(mc, twin) {
  const pct = (x) => `${Math.round(x * 100)}%`;
  return `<h2>Repeated ${mc.runs} times</h2>
    <dl class="facts">
      ${fact('Attacker succeeds', `${pct(mc.objectiveRate)} of runs`, mc.objectiveRate > 0.5 ? 'o-bad' : mc.objectiveRate > 0.1 ? 'o-warn' : 'o-good')}
      ${fact('Average score', mc.meanScore)}
      ${fact('Middle 80% of scores', `${mc.p10} to ${mc.p90}`)}
      ${fact('Attack detected', `${pct(mc.detectionRate)} of runs`)}
      ${fact('Average time to detect', mc.meanTimeToDetect === null ? 'No detections' : fmtTime(mc.meanTimeToDetect))}
    </dl>
    <h2>Chance of each device being compromised</h2>
    ${twin.devices.map((d) => {
      const p = mc.perDevice[d.id]?.compromised || 0;
      return `<div class="prob"><span>${esc(d.id)}</span><div class="bar"><i style="width:${p * 100}%"></i></div><span>${pct(p)}</span></div>`;
    }).join('')}`;
}

export function renderCompare(rows) {
  return `<h2>Presets against this attack</h2>
    <table class="data"><tr><th>Defences</th><th class="n">Score</th><th class="n">Attacker wins</th></tr>
    ${rows.map((r) => `<tr class="${r.current ? 'current' : ''}"><td>${esc(r.name.split(' (')[0])}</td><td class="n">${r.meanScore}</td><td class="n">${Math.round(r.objectiveRate * 100)}%</td></tr>`).join('')}</table>`;
}

export function reportMarkdown(sim, { twin, defences, mc, compare, defenceNames }) {
  const r = sim.report;
  const m = r.metrics;
  const lines = [
    `# Attack simulation report`, '',
    `- **Network twin:** ${twin.name} (${twin.devices.length} devices)`,
    `- **Attack profile:** ${sim.profile.name}`,
    `- **Seed:** ${sim.seed}`,
    `- **Generated:** ${new Date().toISOString()}`, '',
    `## Result: ${r.score}/100 (grade ${r.grade})`, '', r.verdict, '',
    '| Metric | Value |', '|---|---|',
    `| Devices compromised | ${m.compromised}/${m.devices} |`, `| Detected | ${m.detected} |`, `| Isolated | ${m.contained} |`,
    `| Encrypted | ${m.encrypted} |`, `| Data exfiltrated | ${m.exfiltrated ? 'yes' : 'no'} |`, `| Time to detect | ${fmtTime(m.timeToDetect)} |`,
    `| Time to contain | ${fmtTime(m.timeToContain)} |`, `| Attacker objective (${m.objective}) | ${m.objectiveAchieved ? 'achieved' : 'denied'} |`, '',
    '## Active defences', '',
    ...Object.entries(defences).filter(([, s]) => s.enabled).map(([id, s]) => `- ${defenceNames[id] || id}${s.targets !== 'all' && Array.isArray(s.targets) ? ` (on ${s.targets.join(', ')})` : ''}`),
    ...(r.customDefencesUsed.length ? r.customDefencesUsed.map((n) => `- Custom: ${n}`) : []), '',
    '## Kill chain', '', '| # | Stage | Technique | Outcome |', '|---|---|---|---|',
    ...r.stageOutcomes.map((s, i) => `| ${i + 1} | ${s.name} | ${s.technique || ''} | ${OUTCOME_TEXT[s.outcome]} |`), '',
    '## Control effectiveness', '', '| Control | Blocked | Detected | Isolated |', '|---|---|---|---|',
    ...r.effectiveness.map((e) => `| ${e.name} | ${e.blocked} | ${e.detected} | ${e.contained} |`), '',
    '## Recommendations', '', ...r.recommendations.map((x) => `- **[${x.priority}] ${x.title}:** ${x.detail}`), '',
    '## Timeline', '', '| Time | Outcome | Event |', '|---|---|---|',
    ...sim.events.filter((e) => e.outcome !== 'stage').map((e) => `| ${fmtTime(e.t)} | ${e.outcome}${e.byName ? ` (${e.byName})` : ''} | ${String(e.message).replace(/\|/g, '/')} |`),
  ];
  if (mc) {
    lines.push('', `## Monte Carlo validation (${mc.runs} runs)`, '', `Mean score ${mc.meanScore} (P10 ${mc.p10}, P90 ${mc.p90}); attacker success ${Math.round(mc.objectiveRate * 100)}%; detected in ${Math.round(mc.detectionRate * 100)}% of runs.`);
  }
  if (compare) {
    lines.push('', '## Configurations compared', '', '| Configuration | Mean score | Attacker success |', '|---|---|---|', ...compare.map((c) => `| ${c.name} | ${c.meanScore} | ${Math.round(c.objectiveRate * 100)}% |`));
  }
  lines.push('', '_Simulation only: no malicious code was executed._');
  return lines.join('\n');
}
