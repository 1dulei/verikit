import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { auditDiff, auditSecrets, auditStrictJson, sha256Digest, validateFundingManifest } from './verikit.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

test('01. Secret guard passes clean text and outputs 64-hex SHA-256 digest', () => {
  const res = auditSecrets('Hello VeriKit with read-only key rk_live_12345');
  assert.equal(res.ok, true);
  assert.equal(res.findings.length, 0);
  assert.equal(res.digestSha256.length, 64);
});

test('02. Secret guard blocks Stripe live secret keys', () => {
  const sampleKey = ['sk', 'live', '51AbCdEfGhIjKlMnOpQrStUvWx'].join('_');
  const res = auditSecrets(`stripe = "${sampleKey}"`);
  assert.equal(res.ok, false);
  assert.equal(res.findings[0].id, 'VK-SEC-001');
});

test('03. Secret guard blocks GitHub PAT tokens', () => {
  const samplePat = ['ghp', '1234567890abcdefghij1234567890'].join('_');
  const res = auditSecrets(`token=${samplePat}`);
  assert.equal(res.ok, false);
  assert.equal(res.findings[0].id, 'VK-SEC-002');
});

test('04. Secret guard blocks PEM private key headers', () => {
  const res = auditSecrets('-----BEGIN OPENSSH PRIVATE KEY-----\nabc');
  assert.equal(res.ok, false);
  assert.equal(res.findings[0].id, 'VK-SEC-004');
});

test('05. Diff guard catches deleted @PreAuthorize annotation', () => {
  const res = auditDiff('- @PreAuthorize("hasRole(\'ADMIN\')")\n+ // temp');
  assert.equal(res.ok, false);
  assert.equal(res.findings[0].id, 'VK-DIFF-001');
});

test('06. Diff guard catches deleted @Transactional and added empty catch', () => {
  const res = auditDiff('- @Transactional\n+ catch (e) {}');
  assert.equal(res.ok, false);
  assert.equal(res.findings.length, 2);
});

test('07. Strict JSON rejects boolean masquerading as number', () => {
  const res = auditStrictJson('{"score": true}', ['score']);
  assert.equal(res.ok, false);
  assert.match(res.issues[0], /finite number/);
});

test('08. Strict JSON passes valid finite numbers', () => {
  const res = auditStrictJson('{"score": 0.75, "count": 18}', ['score', 'count']);
  assert.equal(res.ok, true);
});

test('09. Live funding.json passes schema and privacy validation (zero phone number)', () => {
  const raw = fs.readFileSync(path.join(__dirname, 'funding.json'), 'utf8');
  const manifest = JSON.parse(raw);
  const res = validateFundingManifest(manifest);
  assert.equal(res.ok, true, `Manifest issues: ${res.issues.join('; ')}`);
  assert.equal(manifest.entity.phone, undefined);
  assert.equal(/(?:\+86|188-1000-7664)/.test(raw), false);
});

test('10. sha256Digest is deterministic', () => {
  assert.equal(sha256Digest('verikit'), sha256Digest('verikit'));
  assert.notEqual(sha256Digest('verikit'), sha256Digest('verikit2'));
});
