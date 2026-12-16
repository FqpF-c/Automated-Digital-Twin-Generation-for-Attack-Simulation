import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateTwin } from '../src/twin/generator.js';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const readJson = (rel) => JSON.parse(fs.readFileSync(path.join(ROOT, rel), 'utf8'));
export const loadTwin = () => generateTwin(readJson('config/network.json')).twin;
export const profile = (name) => readJson(`profiles/${name}.json`);
