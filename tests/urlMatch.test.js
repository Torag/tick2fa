import test from 'node:test';
import assert from 'node:assert/strict';

import * as urlMatch from '../src/urlMatch.js';
import { accountMatchesTabHost, domainMatchesHost, parseTabHost } from '../src/urlMatch.js';

test('parseTabHost extracts hostname, baseDomain, and SLD cleanly', () => {
  const gh = parseTabHost('https://gist.github.com/octocat');
  assert.equal(gh.hostname, 'gist.github.com');
  assert.equal(gh.baseDomain, 'github.com');
  assert.equal(gh.sld, 'github');

  const uk = parseTabHost('https://login.portal.example.co.uk/auth');
  assert.equal(uk.baseDomain, 'example.co.uk');
  assert.equal(uk.sld, 'example');

  assert.equal(parseTabHost('chrome://extensions'), null);
  assert.equal(parseTabHost('about:blank'), null);
  assert.equal(parseTabHost('not-a-url'), null);
});

test('domainMatchesHost prevents suffix-spoofing like evil-github.com', () => {
  assert.equal(domainMatchesHost('github.com', 'github.com'), true);
  assert.equal(domainMatchesHost('gist.github.com', 'github.com'), true);
  assert.equal(domainMatchesHost('evil-github.com', 'github.com'), false);
});

test('accountMatchesTabHost matches issuers and aliases without email false-positives', () => {
  const ghTab = parseTabHost('https://github.com/login');
  const gmailTab = parseTabHost('https://mail.google.com/');
  const awsTab = parseTabHost('https://us-east-1.console.aws.amazon.com/');

  const ghAcc = { issuer: 'GitHub', name: 'alice@gmail.com' };
  const googleAcc = { issuer: 'Google', name: 'alice@gmail.com' };
  const awsAcc = { issuer: 'AWS', name: 'root' };

  // GitHub account matches github.com, NOT mail.google.com despite @gmail.com in name!
  assert.equal(accountMatchesTabHost(ghAcc, ghTab), true);
  assert.equal(accountMatchesTabHost(ghAcc, gmailTab), false);

  // Google account matches mail.google.com via alias
  assert.equal(accountMatchesTabHost(googleAcc, gmailTab), true);
  assert.equal(accountMatchesTabHost(googleAcc, ghTab), false);

  // AWS matches aws.amazon.com
  assert.equal(accountMatchesTabHost(awsAcc, awsTab), true);
  assert.equal(accountMatchesTabHost(awsAcc, ghTab), false);
});

test('A website saved by an older version no longer decides matching', () => {
  const oldPinned = { issuer: 'Work SSO', name: 'alice', domain: 'okta.com, evil.example' };
  assert.equal(accountMatchesTabHost(oldPinned, parseTabHost('https://acme.okta.com/')), false);
  assert.equal(accountMatchesTabHost(oldPinned, parseTabHost('https://evil.example/')), false);
  for (const name of ['accountMatchesAutofillStrict', 'suggestDomainPin', 'broaderWebsites']) {
    assert.equal(name in urlMatch, false, `${name} was removed with autofill`);
  }
});

test('RT-02: Smart Filter blocks lookalike subdomains, shared hosts, and partial words', () => {
  const gh = { issuer: 'GitHub', name: 'alice@example.com' };
  const acme = { issuer: 'Acme Corp', name: 'alice@example.com' };
  assert.equal(accountMatchesTabHost(gh, parseTabHost('https://github.evil-phish.com/login')), false);
  assert.equal(accountMatchesTabHost(gh, parseTabHost('https://github.com.evil.org/login')), false);
  assert.equal(accountMatchesTabHost(gh, parseTabHost('https://evil-phisher.github.io/login')), false);
  assert.equal(accountMatchesTabHost(acme, parseTabHost('https://corp.attacker.com/login')), false);
  assert.equal(accountMatchesTabHost(gh, parseTabHost('https://github.com/login')), true);
  assert.equal(accountMatchesTabHost(gh, parseTabHost('https://g\u0456thub.com/login')), false, 'Cyrillic lookalike host');
  assert.equal(accountMatchesTabHost(gh, parseTabHost('https://github.com@evil.com/login')), false);
});

test('F1: a domain never covers other sites under a shared suffix', () => {
  for (const [real, phish] of [
    ['https://login.mybank.com.cn', 'https://evil.com.cn'],
    ['https://portal.gov.uk', 'https://evil.gov.uk'],
    ['https://shop.azurewebsites.net', 'https://evil.azurewebsites.net'],
    ['https://192.168.1.1', 'https://10.9.1.1'],
  ]) {
    const { baseDomain } = parseTabHost(real);
    assert.equal(domainMatchesHost(parseTabHost(phish).hostname, baseDomain), false, `${baseDomain} must not cover ${phish}`);
  }
  for (const broad of ['com', '*.com', 'com.cn', '1.1', 'amazonaws.com', 'web.id', 'co.com', 'eu.org', 'notion.site', 'sharepoint.com']) {
    for (const host of ['evil.com', 'evil.com.cn', '10.9.1.1', 'evil.s3.amazonaws.com', `evil.${broad}`]) {
      assert.equal(domainMatchesHost(host, broad), false, `${broad} must not cover ${host}`);
    }
  }
  assert.equal(domainMatchesHost('gist.github.com', 'github.com'), true);
  assert.equal(domainMatchesHost('gist.github.com', '*.github.com'), true);
});

test('F18: a site that only shares the issuer name is reported as a name match', () => {
  const kind = (acc, url) => urlMatch.accountTabMatchKind(acc, parseTabHost(url));
  assert.equal(kind({ issuer: 'GitHub', name: 'a' }, 'https://github.xyz'), 'name');
  assert.equal(kind({ issuer: 'github.com', name: 'a' }, 'https://github.com'), 'site');
  assert.equal(kind({ issuer: 'Google', name: 'a' }, 'https://mail.google.com'), 'site');
});
