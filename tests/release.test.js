import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import os from 'node:os';
import fs from 'node:fs';
import path from 'node:path';

const sha256 = (file) => crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');

test('unpacked builds include both licenses and notices, without tests or screenshots', (t) => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'tick2fa-package-'));
  t.after(() => fs.rmSync(cwd, { recursive: true, force: true }));
  const notices = ['LICENSE', 'THIRD_PARTY_NOTICES.md', 'lib/jsqr.LICENSE.txt'];
  for (const item of ['manifest.json', 'package.json', 'backup.html', 'src', 'icons', 'lib/jsqr.js', ...notices]) {
    fs.cpSync(item, path.join(cwd, item), { recursive: true });
  }
  for (const dir of ['tests', 'docs']) {
    fs.mkdirSync(path.join(cwd, dir));
    fs.writeFileSync(path.join(cwd, dir, 'example.txt'), 'development only');
  }
  execFileSync(process.execPath, [path.resolve('scripts/build.mjs')], { cwd });
  const root = path.join(cwd, 'dist', 'unpacked');
  for (const file of [...notices, 'lib/jsqr.js', 'manifest.json']) {
    assert.equal(sha256(path.join(root, file)), sha256(file), file);
  }
  for (const dir of ['tests', 'docs']) assert.equal(fs.existsSync(path.join(root, dir)), false);
});

function listFiles(target) {
  if (!fs.statSync(target).isDirectory()) return [target];
  return fs.readdirSync(target).flatMap((entry) => listFiles(path.join(target, entry)));
}

test('F5: line endings, jsQR hash, and Node version are pinned so builds match across machines', () => {
  assert.match(fs.readFileSync('.gitattributes', 'utf8'), /^\* text=auto eol=lf$/m);
  for (const file of ['manifest.json', 'backup.html', 'lib', 'src'].flatMap(listFiles)) {
    if (/\.(js|css|html|json|svg)$/.test(file)) {
      assert.equal(fs.readFileSync(file).includes('\r\n'), false, `${file} must use LF`);
    }
  }
  // SHA-256 of dist/jsQR.js in the official jsqr@1.4.0 npm tarball.
  const upstream = 'bc40c8a15196236b2314db0856f72ca0b49980cd5413b8c852a7349f5fee0859';
  assert.equal(sha256('lib/jsqr.js'), upstream);
  assert.ok(fs.readFileSync('THIRD_PARTY_NOTICES.md', 'utf8').toLowerCase().includes(upstream));
  assert.match(fs.readFileSync('.nvmrc', 'utf8'), /^\d+\.\d+\.\d+\s*$/);
  const ci = fs.readFileSync('.github/workflows/ci-release.yml', 'utf8');
  assert.equal((ci.match(/node-version-file: "\.nvmrc"/g) || []).length, 2);
});

test('F4: the release job verifies the tag signature and fails closed', () => {
  const ci = fs.readFileSync('.github/workflows/ci-release.yml', 'utf8');
  const release = ci.slice(ci.indexOf('\n  release:'));
  assert.doesNotMatch(ci, /show-signature/, 'git show exits 0 on unsigned tags');
  assert.match(release, /git verify-tag "\$\{GITHUB_REF_NAME\}"/);
  // Signers come from main, not from the tag that is being checked.
  assert.match(release, /git show origin\/main:\.github\/allowed_signers/);
  assert.ok(release.indexOf('git verify-tag') < release.indexOf('gh release create'));
});

test('F6: security lint rejects a widened CSP, permission changes, and a modified jsQR', async (t) => {
  const { spawnSync } = await import('node:child_process');
  const lint = path.resolve('scripts/lint-security.mjs');
  const runOnCopy = (mutate) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tick2fa-lint-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    for (const item of ['manifest.json', 'backup.html', 'src', 'lib', 'icons']) {
      fs.cpSync(item, path.join(dir, item), { recursive: true });
    }
    const file = path.join(dir, 'manifest.json');
    const manifest = JSON.parse(fs.readFileSync(file, 'utf8'));
    mutate(manifest, dir);
    fs.writeFileSync(file, JSON.stringify(manifest));
    return spawnSync(process.execPath, [lint], { cwd: dir }).status;
  };
  const csp = (m, from, to) => {
    m.content_security_policy.extension_pages = m.content_security_policy.extension_pages.replace(from, to);
  };

  assert.equal(runOnCopy(() => {}), 0, 'unmodified copy passes');
  assert.equal(runOnCopy((m) => csp(m, "script-src 'self'", "script-src 'self' https://evil.example")), 1);
  assert.equal(runOnCopy((m) => { m.content_security_policy.sandbox = 'sandbox allow-scripts'; }), 1);
  assert.equal(runOnCopy((m) => { m.optional_host_permissions = ['<all_urls>']; }), 1);
  assert.equal(runOnCopy((m) => { m.permissions.pop(); }), 1);
  assert.equal(runOnCopy((_m, dir) => fs.appendFileSync(path.join(dir, 'lib/jsqr.js'), '\n;')), 1);
});

test('R2: the release job checks the signed tag name, the manifest version, and main', () => {
  const ci = fs.readFileSync('.github/workflows/ci-release.yml', 'utf8');
  const step = ci.slice(ci.indexOf('git verify-tag'), ci.indexOf('gh release create'));
  assert.match(step, /git cat-file tag "\$\{GITHUB_REF_NAME\}"/);
  assert.match(step, /:manifest\.json/);
  assert.match(step, /git merge-base --is-ancestor "\$\{GITHUB_REF_NAME\}\^\{commit\}" origin\/main/);
});
