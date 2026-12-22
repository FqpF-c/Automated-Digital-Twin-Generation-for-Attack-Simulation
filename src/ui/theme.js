// The one place colours are defined for JavaScript (3D scene, SVG, inline dots).
// The same values are exposed to CSS as --st-<status>, set on :root by applyTheme().
// "Online" is deliberately neutral, so any colour in the office means something happened.
export const STATUS_COLORS = {
  clean: '#7b8b99',
  delivered: '#c39100',
  compromised: '#d4351c',
  detected: '#dd6b00',
  contained: '#5b4fc9',
  blocked: '#1e8a4c',
  encrypted: '#7d1128',
  impacted: '#b83f78',
  unmapped: '#b4bec7',
};

export const STATUS_LABEL = {
  clean: 'Online',
  delivered: 'Payload delivered',
  compromised: 'Compromised',
  detected: 'Attack detected',
  contained: 'Isolated',
  blocked: 'Attack blocked',
  encrypted: 'Files encrypted',
  impacted: 'Data accessed',
};

export const OUTCOME_COLORS = {
  success: STATUS_COLORS.compromised,
  blocked: STATUS_COLORS.blocked,
  detected: STATUS_COLORS.detected,
  failed: STATUS_COLORS.clean,
  contained: STATUS_COLORS.contained,
  'not-reached': STATUS_COLORS.unmapped,
};

export const ACCENT = '#1d5c8f';
export const STAGE_BACKGROUND = '#e6eaed';

export function applyTheme(root = document.documentElement) {
  for (const [k, v] of Object.entries(STATUS_COLORS)) root.style.setProperty(`--st-${k}`, v);
  root.style.setProperty('--accent', ACCENT);
  root.style.setProperty('--stage', STAGE_BACKGROUND);
}
