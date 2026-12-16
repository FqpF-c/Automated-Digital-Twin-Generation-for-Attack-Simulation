// Import an nmap XML scan (nmap -sV -O -oX scan.xml 192.168.10.0/24) as a twin config.
// Uses plain string parsing so it runs both in the browser and under Node.
const attr = (tag, name) => {
  const m = tag.match(new RegExp(`\\b${name}="([^"]*)"`));
  return m ? m[1] : null;
};

function guessType(ports, osName, vendor) {
  const p = new Set(ports.map((x) => x.port));
  const os = `${osName} ${vendor}`.toLowerCase();
  if (/forti|pfsense|opnsense|sonicwall|router|mikrotik/.test(os)) return 'firewall';
  if (/switch|catalyst|procurve/.test(os)) return 'switch';
  if (p.has(9100) || p.has(631) || /printer|hp|brother|canon|epson/.test(os)) return 'printer';
  if (p.has(554) || /camera|hikvision|dahua|axis/.test(os)) return 'camera';
  if (/synology|qnap|nas/.test(os) || p.has(5000) || p.has(5001)) return 'nas';
  if (p.has(88) || p.has(389) || /server/.test(os)) return 'server';
  if (/unifi|access point|ubiquiti/.test(os)) return 'ap';
  return 'workstation';
}

export function nmapXmlToConfig(xml, { name = 'Imported from nmap', cidr } = {}) {
  const hosts = xml.split(/<host[\s>]/).slice(1).map((h) => h.split('</host>')[0]);
  const devices = [];
  let n = 0;
  for (const h of hosts) {
    const status = h.match(/<status[^>]*>/);
    if (status && attr(status[0], 'state') !== 'up') continue;
    const addrTags = [...h.matchAll(/<address[^>]*>/g)].map((m) => m[0]);
    const ipTag = addrTags.find((t) => attr(t, 'addrtype') === 'ipv4');
    if (!ipTag) continue;
    const ip = attr(ipTag, 'addr');
    const macTag = addrTags.find((t) => attr(t, 'addrtype') === 'mac');
    const vendor = macTag ? attr(macTag, 'vendor') || '' : '';
    const hn = h.match(/<hostname[^>]*>/);
    const hostname = hn ? attr(hn[0], 'name') : null;
    const ports = [...h.matchAll(/<port\s[^>]*>[\s\S]*?<\/port>/g)].map((m) => {
      const t = m[0];
      const open = /<state[^>]*state="open"/.test(t);
      const svc = t.match(/<service[^>]*>/);
      return open ? { port: Number(attr(t, 'portid')), proto: attr(t, 'protocol') || 'tcp', name: svc ? attr(svc[0], 'name') : 'unknown' } : null;
    }).filter(Boolean).map((s) => ({ ...s, name: s.name === 'microsoft-ds' ? 'smb' : s.name === 'ms-wbt-server' ? 'rdp' : s.name }));
    const osm = h.match(/<osmatch[^>]*>/);
    const os = osm ? attr(osm[0], 'name') : vendor || 'Unknown';
    const type = guessType(ports, os, vendor);
    n++;
    devices.push({
      id: (hostname || `${type}-${String(n).padStart(2, '0')}`).toUpperCase().replace(/[^A-Z0-9-]/g, '-').slice(0, 24),
      name: hostname || `${type} at ${ip}`, type, os, ip, subnet: 'LAN',
      criticality: type === 'server' || type === 'firewall' ? 5 : type === 'nas' ? 4 : 2,
      services: ports, source: 'nmap',
    });
  }
  const first = devices[0]?.ip || '192.168.1.1';
  const guessCidr = cidr || `${first.split('.').slice(0, 3).join('.')}.0/24`;
  return { name, description: `Generated from nmap scan (${devices.length} live hosts)`, subnets: [{ id: 'LAN', name: 'Scanned LAN', cidr: guessCidr, vlan: 1 }], perimeter: { portForwards: [] }, devices };
}
