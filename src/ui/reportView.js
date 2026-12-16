import { esc, fmtTime } from './util.js';
import { attackUrl } from '../sim/mitre.js';
import { STATUS_COLORS } from '../scene/office.js';

const OUTCOME_BADGE = { success: 'red', blocked: 'green', detected: 'amber', failed: 'green', 'not-reached': '' };
const OUTCOME_TEXT = { success: 'attacker succeeded', blocked: 'blocked', detected: 'detected', failed: 'failed', 'not-reached': 'not reached' };

export function scoreRing(score, grade) {
  const r = 30;
  const c = 2 * Math.PI * r;
  const color = score >= 75 ? '#22c55e' : score >= 50 ? '#f59e0b' : '#ef4444';
  return `<svg width="78" height="78" viewBox="0 0 78 78" role="img" aria-label="Score ${score}">
    <circle cx="39" cy="39" r="${r}" fill="none" stroke="rgba(255,255,255,.1)" stroke-width="7"/>
    <circle cx="39" cy="39" r="${r}" fill="none" stroke="${color}" stroke-width="7" stroke-linecap="round"
      stroke-dasharray="${(c * score) / 100} ${c}" transform="rotate(-90 39 39)"/>
    <text x="39" y="37" text-anchor="middle" fill="#fff" font-size="18" font-weight="700">${score}</text>
    <text x="39" y="53" text-anchor="middle" fill="${color}" font-size="12" font-weight="700">${grade}</text></svg>`;
}

export function renderReport(sim, { twin, mc, compare }) {
  if (!sim) {
    return `<p class="muted">Run a simulation from the <b>Attack</b> tab to see which defences held, what was compromised and what to fix.</p>${mc ? renderMc(mc, twin) : ''}${compare ? renderCompare(compare) : ''}`;
  }
  const r = sim.report;
  const m = r.metrics;
  const maxEff = Math.max(1, ...r.effectiveness.map((e) => e.blocked + e.detected + e.contained));
  return `
    <div class="score">${scoreRing(r.score, r.grade)}<div><div class="muted">Resilience score</div><div class="verdict">${esc(r.verdict)}</div></div></div>
    <h2>Impact</h2>
    <div class="stat-grid">
      <div class="stat"><b style="color:${m.compromised ? '#f87171' : '#86efac'}">${m.compromised}/${m.devices}</b><span>compromised</span></div>
      <div class="stat"><b>${m.detected}</b><span>detected</span></div>
      <div class="stat"><b>${m.contained}</b><span>isolated</span></div>
      <div class="stat"><b>${m.encrypted}</b><span>encrypted${m.recoverable === true ? ' (restorable)' : m.recoverable === false ? ' (no backup)' : ''}</span></div>
      <div class="stat"><b>${m.exfiltrated ? 'Yes' : 'No'}</b><span>data stolen</span></div>
      <div class="stat"><b>${m.blockedAttempts}</b><span>attempts blocked</span></div>
      <div class="stat"><b>${fmtTime(m.timeToDetect)}</b><span>time to detect</span></div>
      <div class="stat"><b>${fmtTime(m.timeToContain)}</b><span>time to contain</span></div>
      <div class="stat"><b>${m.objectiveAchieved ? '<span style="color:#f87171">Reached</span>' : '<span style="color:#86efac">Denied</span>'}</b><span>attacker goal (${esc(m.objective)})</span></div>
    </div>
    <h2>Kill chain</h2>
    <ol class="chain">${r.stageOutcomes.map((s) => `<li class="${s.outcome}"><div>${esc(s.name)} <span class="badge ${OUTCOME_BADGE[s.outcome]}">${OUTCOME_TEXT[s.outcome]}</span></div><div class="tech">${esc(s.technique || '')} · ${esc(s.action)}</div></li>`).join('')}</ol>
    <h2>What stopped what</h2>
    ${r.effectiveness.length ? r.effectiveness.map((e) => `
      <div class="eff-row"><span>${esc(e.name)}</span><span class="muted">${[e.blocked && `${e.blocked} blocked`, e.detected && `${e.detected} detected`, e.contained && `${e.contained} isolated`].filter(Boolean).join(' · ')}</span>
      <div class="bar"><i style="width:${((e.blocked + e.detected + e.contained) / maxEff) * 100}%"></i></div></div>`).join('') : '<p class="muted">No control interfered with the attack.</p>'}
    <h2>Recommendations</h2>
    ${r.recommendations.length ? r.recommendations.map((x) => `
      <div class="card rec ${x.priority}"><div class="row between"><b>${esc(x.title)}</b><span class="badge ${x.priority === 'high' ? 'red' : x.priority === 'low' ? 'blue' : 'amber'}">${x.priority}</span></div>
      <p class="muted">${esc(x.detail)}</p>${x.apply ? `<button class="small" data-apply-rec="${esc(x.id)}">Apply: ${esc(x.defenceName)}</button>` : ''}</div>`).join('') : '<p class="muted">Nothing to add for this scenario. Try a stronger attack or run the Monte Carlo validation.</p>'}
    <h2>MITRE ATT&amp;CK techniques</h2>
    <table class="tech"><tr><th>Technique</th><th>Tactic</th><th>Result</th></tr>
      ${r.techniques.map((t) => `<tr><td>${attackUrl(t.id) ? `<a href="${attackUrl(t.id)}" target="_blank" rel="noopener">${esc(t.id)}</a>` : esc(t.id)} ${esc(t.name)}</td><td class="muted">${esc(t.tacticName)}</td><td><span class="badge ${OUTCOME_BADGE[t.outcome] || ''}">${OUTCOME_TEXT[t.outcome] || t.outcome}</span></td></tr>`).join('')}
    </table>
    <h2>Devices</h2>
    ${Object.values(sim.devices).map((h) => {
      const d = twin.devices.find((x) => x.id === h.id);
      const st = h.encrypted ? 'encrypted' : h.finalStatus;
      return `<div class="row" style="margin-bottom:3px"><span class="dot" style="background:${STATUS_COLORS[st] || '#999'}"></span><span class="grow">${esc(h.id)} <span class="dim">${esc(d?.name || '')}</span></span><span class="muted">${esc(st)}</span></div>`;
    }).join('')}
    ${mc ? renderMc(mc, twin) : ''}
    ${compare ? renderCompare(compare) : ''}
    <div class="row wrap" style="margin-top:14px"><button class="small" id="dl-report-md">Download report (.md)</button><button class="small" id="dl-report-json">Download raw results (.json)</button></div>`;
}

export function renderMc(mc, twin) {
  return `<h2>Monte Carlo validation (${mc.runs} runs)</h2>
    <div class="stat-grid">
      <div class="stat"><b>${mc.meanScore}</b><span>mean score</span></div>
      <div class="stat"><b>${mc.p10}–${mc.p90}</b><span>P10–P90 score</span></div>
      <div class="stat"><b style="color:${mc.objectiveRate > 0.5 ? '#f87171' : mc.objectiveRate > 0.1 ? '#fcd34d' : '#86efac'}">${Math.round(mc.objectiveRate * 100)}%</b><span>attacker success</span></div>
      <div class="stat"><b>${Math.round(mc.detectionRate * 100)}%</b><span>runs detected</span></div>
      <div class="stat"><b>${fmtTime(mc.meanTimeToDetect)}</b><span>mean time to detect</span></div>
    </div>
    <p class="muted" style="margin-top:8px">Chance each device is compromised:</p>
    ${twin.devices.map((d) => {
      const p = mc.perDevice[d.id]?.compromised || 0;
      return `<div class="prob"><span>${esc(d.id)}</span><div class="bar"><i style="width:${p * 100}%"></i></div><span class="muted">${Math.round(p * 100)}%</span></div>`;
    }).join('')}`;
}

export function renderCompare(rows) {
  return `<h2>Defence configurations compared</h2>
    <table class="tech"><tr><th>Configuration</th><th>Mean score</th><th>Attacker success</th></tr>
    ${rows.map((r) => `<tr${r.current ? ' style="background:rgba(94,234,212,.08)"' : ''}><td>${esc(r.name)}${r.current ? ' <span class="badge teal">current</span>' : ''}</td><td>${r.meanScore}</td><td>${Math.round(r.objectiveRate * 100)}%</td></tr>`).join('')}</table>`;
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
