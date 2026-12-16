#!/usr/bin/env node
// Turn an nmap XML scan of your own network into a twin config:
//   nmap -sV -O -oX scan.xml 192.168.1.0/24      (only scan networks you own or are allowed to test)
//   npm run import-nmap -- scan.xml > config/my-office.json
import { readFileSync } from 'node:fs';
import { nmapXmlToConfig } from '../src/twin/nmap.js';
import { generateTwin } from '../src/twin/generator.js';

const [file, name] = process.argv.slice(2);
if (!file) {
  console.error('Usage: npm run import-nmap -- <scan.xml> [network name] > config.json');
  process.exit(1);
}
const config = nmapXmlToConfig(readFileSync(file, 'utf8'), { name: name || `Imported from ${file}` });
const { ok, errors, warnings, twin } = generateTwin(config);
for (const w of warnings) console.error(`warning: ${w}`);
if (!ok) {
  console.error(`errors:\n- ${errors.join('\n- ')}`);
  process.exit(1);
}
console.error(`${twin.devices.length} devices, ${twin.summary.vulnerabilities} known weaknesses`);
console.log(JSON.stringify(config, null, 2));
