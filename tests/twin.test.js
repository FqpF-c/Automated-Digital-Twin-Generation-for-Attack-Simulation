import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { generateTwin, selectDevices, parseCidr, ipInCidr } from '../src/twin/generator.js';
import { nmapXmlToConfig } from '../src/twin/nmap.js';
import { ROOT, readJson } from './helpers.js';

test('generates a twin from the office config', () => {
  const { ok, errors, twin } = generateTwin(readJson('config/network.json'));
  assert.equal(ok, true, errors.join(', '));
  assert.equal(twin.devices.length, 13);
  assert.equal(selectDevices(twin, 'type:workstation').length, 6);
  // workstations have no static IP in the config, so they get DHCP addresses in their subnet
  for (const ws of selectDevices(twin, 'type:workstation')) {
    assert.equal(ws.ipSource, 'dhcp');
    assert.ok(ipInCidr(ws.ip, '192.168.10.0/24'), ws.ip);
  }
  assert.equal(new Set(twin.devices.map((d) => d.ip)).size, 13, 'IPs are unique');
  // every non-core device is linked to the switch, and the edge links to the internet
  assert.ok(twin.links.some((l) => l.a === 'INTERNET' && l.b === 'FW-01'));
  assert.ok(twin.links.some((l) => l.a === 'WS-03' && l.b === 'SW-01'));
});

test('derives vulnerabilities from OS and services', () => {
  const { twin } = generateTwin(readJson('config/network.json'));
  const ws2 = twin.devices.find((d) => d.id === 'WS-02');
  assert.ok(ws2.vulns.some((v) => v.id === 'CVE-2017-0144'), 'Windows 10 with SMB has EternalBlue');
  const cam = twin.devices.find((d) => d.id === 'CAM-01');
  assert.ok(cam.vulns.some((v) => v.id === 'DEFAULT-CREDS-TELNET'));
  const mac = twin.devices.find((d) => d.id === 'WS-03');
  assert.ok(!mac.vulns.some((v) => v.id.startsWith('CVE-2017')), 'macOS does not get Windows CVEs');
});

test('reports config errors', () => {
  const r = generateTwin({ subnets: [{ id: 'A', cidr: '10.0.0.0/24' }], devices: [{ id: 'X' }, { id: 'X' }], perimeter: { portForwards: [{ port: 22, to: 'NOPE' }] } });
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e) => e.includes('Duplicate')));
  assert.ok(r.errors.some((e) => e.includes('NOPE')));
  assert.throws(() => parseCidr('10.0.0.0/40'));
});

test('imports an nmap XML scan as a twin config', () => {
  const xml = fs.readFileSync(path.join(ROOT, 'tests/fixtures/sample-nmap.xml'), 'utf8');
  const cfg = nmapXmlToConfig(xml);
  assert.equal(cfg.devices.length, 4, 'down hosts are skipped');
  const byIp = Object.fromEntries(cfg.devices.map((d) => [d.ip, d]));
  assert.equal(byIp['10.0.0.1'].type, 'firewall');
  assert.equal(byIp['10.0.0.10'].type, 'server');
  assert.equal(byIp['10.0.0.40'].type, 'camera');
  assert.ok(byIp['10.0.0.10'].services.some((s) => s.name === 'smb'));
  const { ok, twin } = generateTwin(cfg);
  assert.equal(ok, true);
  assert.equal(twin.subnets[0].cidr, '10.0.0.0/24');
});
