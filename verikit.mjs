#!/usr/bin/env node
/**
 * VeriKit — Zero-Dependency Local Verification CLI
 * Unifies secret-leak guards, unified-diff auth checks, strict JSON type assertions,
 * and funding.json v1.1.0 manifest validation with zero external packages.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const SECRET_PATTERNS = [
  { id: 'VK-SEC-001', label: 'Stripe live secret key', re: /\bsk_live_[A-Za-z0-9]{16,}\b/g },
  { id: 'VK-SEC-002', label: 'GitHub PAT token', re: /\bgh[po]_[A-Za-z0-9]{20,}\b/g },
  { id: 'VK-SEC-003', label: 'OpenAI/Anthropic key prefix', re: /\bsk-(?:proj-|ant-)[A-Za-z0-9_-]{16,}\b/g },
  { id: 'VK-SEC-004', label: 'Private key PEM header', re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
];

const DIFF_RULES = [
  { id: 'VK-DIFF-001', severity: 'P0', label: 'Removed auth guard annotation', re: /^-\s*@(?:PreAuthorize|Secured|RolesAllowed|RequireAuth)\b/m },
  { id: 'VK-DIFF-002', severity: 'P1', label: 'Removed transactional boundary', re: /^-\s*@Transactional\b/m },
  { id: 'VK-DIFF-003', severity: 'P1', label: 'Added empty catch block', re: /^\+\s*catch\s*\([^)]*\)\s*\{\s*\}/m },
];

export function sha256Digest(input) {
  return crypto.createHash('sha256').update(String(input)).digest('hex');
}

export function auditSecrets(text) {
  const findings = [];
  for (const rule of SECRET_PATTERNS) {
    const matches = String(text || '').match(rule.re);
    if (matches && matches.length > 0) {
      findings.push({ id: rule.id, label: rule.label, count: matches.length });
    }
  }
  return { ok: findings.length === 0, findings, digestSha256: sha256Digest(text) };
}

export function auditDiff(diffText) {
  const findings = [];
  for (const rule of DIFF_RULES) {
    if (rule.re.test(String(diffText || ''))) {
      findings.push({ id: rule.id, severity: rule.severity, label: rule.label });
    }
  }
  return { ok: findings.length === 0, findings, digestSha256: sha256Digest(diffText) };
}

export function auditStrictJson(rawText, requiredNumericFields = []) {
  let parsed;
  try {
    parsed = JSON.parse(String(rawText || ''));
  } catch (err) {
    return { ok: false, error: `Invalid JSON: ${err.message}` };
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { ok: false, error: 'Root payload must be a JSON object.' };
  }
  const issues = [];
  for (const field of requiredNumericFields) {
    const val = parsed[field];
    if (typeof val !== 'number' || !Number.isFinite(val)) {
      issues.push(`Field "${field}" must be a finite number (got ${typeof val}).`);
    }
  }
  return { ok: issues.length === 0, issues, digestSha256: sha256Digest(rawText) };
}

export function validateFundingManifest(manifest) {
  const issues = [];
  if (!manifest || typeof manifest !== 'object') return { ok: false, issues: ['Manifest must be an object.'] };
  if (!manifest.entity || typeof manifest.entity !== 'object') issues.push('Missing entity object.');
  if (!manifest.funding || typeof manifest.funding !== 'object') issues.push('Missing funding object.');

  const e = manifest.entity || {};
  for (const req of ['type', 'role', 'name', 'email', 'description', 'webpageUrl']) {
    if (!e[req]) issues.push(`Missing entity.${req}`);
  }
  if (e.phone) issues.push('Privacy guard: do not publish personal phone numbers in public funding.json.');

  const channelIds = new Set();
  for (const ch of manifest.funding?.channels || []) {
    if (!/^[a-z0-9-]+$/.test(ch.guid || '')) issues.push(`Invalid channel guid: ${ch.guid}`);
    channelIds.add(ch.guid);
  }
  for (const pl of manifest.funding?.plans || []) {
    if (!/^[a-z0-9-]+$/.test(pl.guid || '')) issues.push(`Invalid plan guid: ${pl.guid}`);
    if (!/^[A-Z]{3}$/.test(pl.currency || '')) issues.push(`Invalid ISO currency: ${pl.currency}`);
    for (const cid of pl.channels || []) {
      if (!channelIds.has(cid)) issues.push(`Plan ${pl.guid} references unknown channel ${cid}`);
    }
  }
  for (const pr of manifest.projects || []) {
    if (!/^[a-z0-9-]+$/.test(pr.guid || '')) issues.push(`Invalid project guid: ${pr.guid}`);
    if (!Array.isArray(pr.licenses) || !pr.licenses.every((l) => l.startsWith('spdx:'))) {
      issues.push(`Project ${pr.guid} licenses must use spdx: prefix.`);
    }
  }
  return { ok: issues.length === 0, issues };
}

if (import.meta.url === `file:///${process.argv[1].replace(/\\/g, '/')}`) {
  const [flag, target] = process.argv.slice(2);
  if (flag === '--demo') {
    console.log('=== VeriKit Zero-Dependency Local Demo ===');
    console.log('1. Secret Guard:', auditSecrets('rk_live_readonly_ok'));
    console.log('2. Diff Guard (catches deleted @PreAuthorize):', auditDiff('- @PreAuthorize("hasRole(\'ADMIN\')")\n+ // removed'));
    console.log('3. Strict JSON Guard (catches boolean as number):', auditStrictJson('{"score": true}', ['score']));
  } else if (flag === '--manifest-check' && target) {
    const raw = fs.readFileSync(path.resolve(target), 'utf8');
    const res = validateFundingManifest(JSON.parse(raw));
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.ok ? 0 : 1);
  } else if (flag === '--audit-secret' && target) {
    const raw = fs.readFileSync(path.resolve(target), 'utf8');
    const res = auditSecrets(raw);
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.ok ? 0 : 1);
  } else {
    console.log('Usage: node verikit.mjs --demo | --manifest-check <funding.json> | --audit-secret <file>');
  }
}
