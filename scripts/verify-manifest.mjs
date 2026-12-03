#!/usr/bin/env node
// Offline Atlassian Forge manifest.yml verifier (checks module parity, runtime, scopes, and paths).

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const MANIFEST_PATH = path.join(ROOT, 'manifest.yml');

if (!fs.existsSync(MANIFEST_PATH)) {
  console.error('manifest.yml not found');
  process.exit(1);
}

const raw = fs.readFileSync(MANIFEST_PATH, 'utf8');
const requiredTokens = [
  'nodejs22.x',
  'rovo:agent:',
  'action:',
  'jira:issuePanel:',
  'confluence:contentBylineItem:',
  'function:',
  'resources:',
  'permissions:',
  'scopes:',
  'read:jira-work',
  'write:jira-work',
  'read:confluence-content.summary',
];

const errors = [];
for (const tok of requiredTokens) {
  if (!raw.includes(tok)) errors.push(`manifest.yml missing required entry: ${tok}`);
}

// Verify all declared resource paths exist on disk.
const pathMatches = [...raw.matchAll(/^\s*path:\s*([^\s#]+)\s*$/gm)];
if (pathMatches.length < 2) errors.push('manifest.yml should declare resource paths');
for (const m of pathMatches) {
  const target = path.join(ROOT, m[1]);
  if (!fs.existsSync(target)) errors.push(`Resource path missing on disk: ${m[1]}`);
}

// Verify Rovo prompt resource file exists.
const promptMatch = raw.match(/prompt:\s*resource:([^;]+);([^\s#]+)/);
if (!promptMatch) {
  errors.push('manifest.yml missing rovo:agent prompt resource reference');
} else {
  const promptDirMatch = raw.match(new RegExp(`key:\\s*${promptMatch[1]}[\\s\\S]*?path:\\s*([^\\s#]+)`));
  if (!promptDirMatch) {
    errors.push(`Prompt resource key ${promptMatch[1]} not defined under resources:`);
  } else {
    const promptFile = path.join(ROOT, promptDirMatch[1], promptMatch[2]);
    if (!fs.existsSync(promptFile)) errors.push(`Prompt file missing on disk: ${promptFile}`);
  }
}

// Verify every manifest function handler export exists in src/index.js.
const indexExports = await import(pathToFileURL(path.join(ROOT, 'src', 'index.js')).href);
const handlerMatches = [...raw.matchAll(/^\s*handler:\s*index\.([A-Za-z0-9_]+)\s*$/gm)];
if (handlerMatches.length === 0) errors.push('No index.<fn> handlers found in manifest.yml');
for (const m of handlerMatches) {
  const fnName = m[1];
  if (typeof indexExports[fnName] !== 'function') {
    errors.push(`manifest.yml handler index.${fnName} is not exported as a function in src/index.js`);
  }
}

if (errors.length) {
  console.error('MANIFEST VERIFICATION FAILED:\n' + errors.map((e) => '  - ' + e).join('\n'));
  process.exit(1);
}

console.log(JSON.stringify({
  ok: true,
  manifest: 'manifest.yml',
  runtime: 'nodejs22.x',
  handlersVerified: handlerMatches.map((m) => m[1]),
  resourcePathsVerified: pathMatches.map((m) => m[1]),
}, null, 2));
