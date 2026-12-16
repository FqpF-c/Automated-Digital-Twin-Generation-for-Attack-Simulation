// Subset of MITRE ATT&CK (Enterprise) techniques used by the built-in profiles.
// Custom profiles may use any technique id; unknown ids are shown as-is.
export const TACTICS = {
  'initial-access': 'Initial Access',
  execution: 'Execution',
  persistence: 'Persistence',
  'privilege-escalation': 'Privilege Escalation',
  'defense-evasion': 'Defense Evasion',
  'credential-access': 'Credential Access',
  discovery: 'Discovery',
  'lateral-movement': 'Lateral Movement',
  collection: 'Collection',
  'command-and-control': 'Command and Control',
  exfiltration: 'Exfiltration',
  impact: 'Impact',
};

export const TECHNIQUES = {
  'T1566.001': ['Phishing: Spearphishing Attachment', 'initial-access'],
  'T1566.002': ['Phishing: Spearphishing Link', 'initial-access'],
  'T1190': ['Exploit Public-Facing Application', 'initial-access'],
  'T1133': ['External Remote Services', 'initial-access'],
  'T1091': ['Replication Through Removable Media', 'initial-access'],
  'T1078': ['Valid Accounts', 'initial-access'],
  'T1078.001': ['Valid Accounts: Default Accounts', 'initial-access'],
  'T1110': ['Brute Force', 'credential-access'],
  'T1110.001': ['Brute Force: Password Guessing', 'credential-access'],
  'T1110.003': ['Brute Force: Password Spraying', 'credential-access'],
  'T1204.001': ['User Execution: Malicious Link', 'execution'],
  'T1204.002': ['User Execution: Malicious File', 'execution'],
  'T1059.001': ['Command and Scripting Interpreter: PowerShell', 'execution'],
  'T1059.004': ['Command and Scripting Interpreter: Unix Shell', 'execution'],
  'T1547.001': ['Boot or Logon Autostart: Registry Run Keys', 'persistence'],
  'T1053.005': ['Scheduled Task/Job: Scheduled Task', 'persistence'],
  'T1136.001': ['Create Account: Local Account', 'persistence'],
  'T1068': ['Exploitation for Privilege Escalation', 'privilege-escalation'],
  'T1562.001': ['Impair Defenses: Disable or Modify Tools', 'defense-evasion'],
  'T1003.001': ['OS Credential Dumping: LSASS Memory', 'credential-access'],
  'T1555.003': ['Credentials from Web Browsers', 'credential-access'],
  'T1046': ['Network Service Discovery', 'discovery'],
  'T1087.002': ['Account Discovery: Domain Account', 'discovery'],
  'T1018': ['Remote System Discovery', 'discovery'],
  'T1210': ['Exploitation of Remote Services', 'lateral-movement'],
  'T1021.001': ['Remote Services: Remote Desktop Protocol', 'lateral-movement'],
  'T1021.002': ['Remote Services: SMB/Windows Admin Shares', 'lateral-movement'],
  'T1021.004': ['Remote Services: SSH', 'lateral-movement'],
  'T1570': ['Lateral Tool Transfer', 'lateral-movement'],
  'T1005': ['Data from Local System', 'collection'],
  'T1039': ['Data from Network Shared Drive', 'collection'],
  'T1560.001': ['Archive Collected Data: Archive via Utility', 'collection'],
  'T1071.001': ['Application Layer Protocol: Web Protocols', 'command-and-control'],
  'T1071.004': ['Application Layer Protocol: DNS', 'command-and-control'],
  'T1571': ['Non-Standard Port', 'command-and-control'],
  'T1041': ['Exfiltration Over C2 Channel', 'exfiltration'],
  'T1048.003': ['Exfiltration Over Unencrypted Non-C2 Protocol', 'exfiltration'],
  'T1567.002': ['Exfiltration to Cloud Storage', 'exfiltration'],
  'T1490': ['Inhibit System Recovery', 'impact'],
  'T1486': ['Data Encrypted for Impact', 'impact'],
  'T1485': ['Data Destruction', 'impact'],
  'T1498': ['Network Denial of Service', 'impact'],
  'T1496': ['Resource Hijacking', 'impact'],
};

export function techniqueInfo(id) {
  const t = TECHNIQUES[id];
  if (!t) return { id, name: id || 'Unmapped behaviour', tactic: 'unknown', tacticName: 'Unmapped' };
  return { id, name: t[0], tactic: t[1], tacticName: TACTICS[t[1]] };
}

export function attackUrl(id) {
  if (!/^T\d{4}(\.\d{3})?$/.test(id || '')) return null;
  return `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`;
}
