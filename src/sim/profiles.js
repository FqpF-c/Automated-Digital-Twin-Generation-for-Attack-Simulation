// Loading and converting attack/malware profiles.
// A profile is a *behaviour description* (JSON or YAML). Uploaded binaries are never
// executed or disassembled: we only read their size, hash, file format and entropy and
// turn that into a generic "unknown sample" profile.
import YAML from 'yaml';
import { validateProfile } from './engine.js';

export function parseProfileText(text, filename = '') {
  const trimmed = text.trim();
  const data = /\.ya?ml$/i.test(filename) || !/^[{[]/.test(trimmed) ? YAML.parse(trimmed) : JSON.parse(trimmed);
  const problems = validateProfile(data);
  if (problems.length) throw new Error(problems.join('; '));
  return { ...data, id: data.id || `custom-${slug(data.name)}`, custom: true };
}

function slug(s) {
  return String(s || 'profile').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 40);
}

export function shannonEntropy(bytes) {
  if (!bytes.length) return 0;
  const counts = new Array(256).fill(0);
  for (const b of bytes) counts[b]++;
  let h = 0;
  for (const c of counts) {
    if (!c) continue;
    const p = c / bytes.length;
    h -= p * Math.log2(p);
  }
  return h;
}

export function detectFormat(bytes) {
  const b = bytes;
  if (b[0] === 0x4d && b[1] === 0x5a) return 'PE (Windows executable)';
  if (b[0] === 0x7f && b[1] === 0x45 && b[2] === 0x4c && b[3] === 0x46) return 'ELF (Linux executable)';
  if ((b[0] === 0xcf || b[0] === 0xce) && b[1] === 0xfa && b[2] === 0xed && b[3] === 0xfe) return 'Mach-O (macOS executable)';
  if (b[0] === 0x50 && b[1] === 0x4b) return 'ZIP / Office document';
  if (b[0] === 0xd0 && b[1] === 0xcf && b[2] === 0x11 && b[3] === 0xe0) return 'OLE2 (legacy Office document)';
  if (b[0] === 0x25 && b[1] === 0x50 && b[2] === 0x44 && b[3] === 0x46) return 'PDF';
  return 'Unknown binary';
}

/** Read-only static metadata of an uploaded file (ArrayBuffer). Nothing is executed. */
export async function analyseBinary(name, buffer) {
  const bytes = new Uint8Array(buffer);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  const sha256 = [...new Uint8Array(digest)].map((x) => x.toString(16).padStart(2, '0')).join('');
  const sample = bytes.length > 4 * 1024 * 1024 ? bytes.subarray(0, 4 * 1024 * 1024) : bytes;
  return { name, size: bytes.length, sha256, entropy: Number(shannonEntropy(sample).toFixed(2)), format: detectFormat(bytes) };
}

/** Generic profile for an unknown sample, tuned by its static metadata. */
export function profileFromBinary(meta) {
  const packed = meta.entropy >= 7.2;
  const isDoc = /Office|PDF|ZIP/.test(meta.format);
  return {
    id: `sample-${meta.sha256.slice(0, 12)}`,
    name: `Unknown sample: ${meta.name}`,
    family: 'unknown',
    description: `Static metadata only: ${meta.format}, ${meta.size} bytes, entropy ${meta.entropy}${packed ? ' (likely packed/encrypted)' : ''}, SHA-256 ${meta.sha256}. The file was not executed; it is modelled as a generic trojan with typical behaviours.`,
    objective: 'exfiltrate',
    known: false,
    evasion: packed ? 0.55 : 0.35,
    stealth: packed ? 0.5 : 0.35,
    livingOffTheLand: isDoc,
    signatures: [meta.sha256, meta.name],
    iocs: { hashes: [meta.sha256] },
    sample: meta,
    custom: true,
    stages: [
      isDoc
        ? { action: 'phishing', technique: 'T1566.001', name: `Email attachment ${meta.name}`, vector: 'attachment', targets: 'type:workstation', clickRate: 0.35 }
        : { action: 'removable_media', technique: 'T1204.002', name: `User runs ${meta.name}`, vector: 'downloaded file', targets: 'type:workstation' },
      { action: 'execute', technique: isDoc ? 'T1204.002' : 'T1059.001', name: 'Sample executes' },
      { action: 'persistence', technique: 'T1547.001', name: 'Autostart persistence' },
      { action: 'c2', technique: 'T1071.001', name: 'HTTPS command and control', port: 443, domainReputation: 'new', required: true },
      { action: 'discovery', technique: 'T1018', name: 'Remote system discovery', ports: [445, 3389] },
      { action: 'credential_access', technique: 'T1003.001', name: 'Credential theft', requiresAdmin: true },
      { action: 'lateral_movement', technique: 'T1021.002', name: 'Spread with stolen credentials', method: 'credentials', port: 445, targets: 'endpoints', waves: 2 },
      { action: 'collection', technique: 'T1005', name: 'Collect local and share data' },
      { action: 'exfiltration', technique: 'T1041', name: 'Exfiltrate over C2', port: 443, volumeMB: 500 },
    ],
  };
}
