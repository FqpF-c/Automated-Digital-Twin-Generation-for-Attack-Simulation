// Illustrative vulnerability catalogue used to derive each device's attack surface.
// fixedAt: the patch level that removes the weakness ('partial' = critical patches,
// 'full' = all vendor updates + hardening such as changing default passwords).
export const VULNS = [
  { id: 'CVE-2017-0144', name: 'SMBv1 remote code execution (EternalBlue, MS17-010)', service: 'smb', port: 445,
    os: /windows (7|8|10|server 20(08|12|16))/i, severity: 'critical', cvss: 8.1, fixedAt: 'partial', kind: 'remote' },
  { id: 'CVE-2020-0796', name: 'SMBv3 compression RCE (SMBGhost)', service: 'smb', port: 445,
    os: /windows (10|server 2019)/i, severity: 'critical', cvss: 10.0, fixedAt: 'partial', kind: 'remote' },
  { id: 'CVE-2021-34527', name: 'Print Spooler RCE / privilege escalation (PrintNightmare)', service: null, port: null,
    os: /windows/i, severity: 'high', cvss: 8.8, fixedAt: 'partial', kind: 'local' },
  { id: 'CVE-2023-27997', name: 'FortiOS SSL-VPN heap overflow', service: 'https-admin', port: 443,
    os: /fortios 7\.[0-2]/i, severity: 'critical', cvss: 9.8, fixedAt: 'partial', kind: 'remote' },
  { id: 'WEAK-RDP-NLA', name: 'RDP exposed without Network Level Authentication hardening', service: 'rdp', port: 3389,
    os: /windows/i, severity: 'medium', cvss: 5.9, fixedAt: 'full', kind: 'config' },
  { id: 'DEFAULT-CREDS-TELNET', name: 'Telnet enabled with factory default credentials', service: 'telnet', port: 23,
    os: /embedded|linux|firmware/i, severity: 'critical', cvss: 9.8, fixedAt: 'full', kind: 'remote' },
  { id: 'IOT-WEB-RCE', name: 'Unauthenticated command injection in device web UI (illustrative)', service: 'http', port: 80,
    os: /embedded|firmware/i, severity: 'high', cvss: 8.6, fixedAt: 'full', kind: 'remote' },
  { id: 'MACOS-LPE', name: 'Kernel local privilege escalation (illustrative)', service: null, port: null,
    os: /macos/i, severity: 'high', cvss: 7.8, fixedAt: 'partial', kind: 'local' },
  { id: 'NAS-ADMIN-RCE', name: 'NAS admin console remote code execution (illustrative)', service: 'https-admin', port: 5001,
    os: /dsm|nas/i, severity: 'critical', cvss: 9.0, fixedAt: 'partial', kind: 'remote' },
];

export const PATCH_RANK = { none: 0, partial: 1, full: 2 };

export function vulnsForDevice(device) {
  const services = device.services || [];
  return VULNS.filter((v) => {
    if (!v.os.test(device.os || '')) return false;
    if (v.service === null) return true;
    return services.some((s) => s.name === v.service || s.port === v.port);
  }).map((v) => ({ id: v.id, name: v.name, severity: v.severity, cvss: v.cvss, fixedAt: v.fixedAt, kind: v.kind,
    service: v.service, port: v.port }));
}
