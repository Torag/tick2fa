/**
 * Offline URL / domain matching helpers for filtering TOTP accounts
 * relevant to the currently active browser tab.
 */

// Multi-part public suffixes and shared multi-tenant hosting suffixes so
// user-controlled subdomains (e.g. evil.github.io) do not resolve SLD as "github".
const SECOND_LEVEL_TLDS = new Set([
  'co.uk',
  'org.uk',
  'ac.uk',
  'net.uk',
  'com.au',
  'net.au',
  'org.au',
  'co.jp',
  'ne.jp',
  'or.jp',
  'co.nz',
  'com.br',
  'co.in',
  'com.sg',
  'com.hk',
  'com.bd',
  'co.za',
  'co.kr',
  'com.mx',
  'com.tr',
  'github.io',
  'gitlab.io',
  'pages.dev',
  'netlify.app',
  'vercel.app',
  'herokuapp.com',
  'appspot.com',
  'workers.dev',
  'web.app',
  'firebaseapp.com',
  'blogspot.com',
  'amazonaws.com',
  'cloudfront.net',
  'azurewebsites.net',
  'azureedge.net',
  'azurestaticapps.net',
  'cloudapp.net',
  'windows.net',
  'googleusercontent.com',
  'run.app',
  'r2.dev',
  'fly.dev',
  'onrender.com',
  'ondigitalocean.app',
  'digitaloceanspaces.com',
  'railway.app',
  'deno.dev',
  'surge.sh',
  'glitch.me',
  'replit.app',
  'ngrok.io',
  'ngrok.app',
  'ngrok-free.app',
  'trycloudflare.com',
  'myshopify.com',
  'wordpress.com',
  'wixsite.com',
  'weebly.com',
  'webflow.io',
  'tumblr.com',
  'sharepoint.com',
  'notion.site',
  'co.com',
  'eu.org',
  'web.id',
  'lg.jp',
]);

// "com.cn", "gov.uk", "co.id": a generic label directly under a country code.
const COUNTRY_SUFFIX_RE = /^(?:ac|co|com|edu|go|gob|gouv|gov|govt|gv|ltd|mil|ne|net|nhs|nom|or|org|plc|sch)\.[a-z]{2}$/;
const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;

function isSharedSuffix(domain) {
  return SECOND_LEVEL_TLDS.has(domain) || COUNTRY_SUFFIX_RE.test(domain);
}

const ISSUER_DOMAIN_ALIASES = {
  aws: ['amazonaws.com', 'aws.amazon.com'],
  amazonwebservices: ['amazonaws.com', 'aws.amazon.com'],
  google: ['google.com', 'gmail.com', 'youtube.com', 'googleapis.com'],
  microsoft: ['microsoft.com', 'live.com', 'outlook.com', 'office.com', 'azure.com', 'microsoftonline.com'],
  azure: ['azure.com', 'microsoftonline.com', 'microsoft.com'],
  apple: ['apple.com', 'icloud.com'],
  meta: ['facebook.com', 'meta.com', 'instagram.com'],
  facebook: ['facebook.com', 'meta.com'],
  twitter: ['x.com', 'twitter.com'],
  x: ['x.com', 'twitter.com'],
  proton: ['proton.me', 'protonmail.com'],
  protonmail: ['proton.me', 'protonmail.com'],
  npm: ['npmjs.com'],
  steam: ['steampowered.com', 'steamcommunity.com'],
  twitch: ['twitch.tv'],
  bitbucket: ['bitbucket.org'],
  pypi: ['pypi.org'],
};

/**
 * Extract normalized hostname and domain labels from a browser tab URL.
 * Returns null for non-http(s) URLs (e.g. chrome://, about:, file:).
 * @param {string | undefined | null} rawUrl
 * @returns {{ hostname: string, baseDomain: string, sld: string, labels: string[] } | null}
 */
export function parseTabHost(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    return null;
  }

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return null;
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return null;
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (!hostname) return null;

  const labels = hostname.split('.').filter(Boolean);
  if (labels.length === 0) return null;

  // Determine base domain & primary second-level label (SLD)
  let baseDomain = hostname;
  let sld = labels[0];

  if (labels.length >= 2 && !IPV4_RE.test(hostname)) {
    const lastTwo = labels.slice(-2).join('.');
    if (labels.length >= 3 && isSharedSuffix(lastTwo)) {
      baseDomain = labels.slice(-3).join('.');
      sld = labels[labels.length - 3];
    } else {
      baseDomain = lastTwo;
      sld = labels[labels.length - 2];
    }
  }

  return { protocol: parsed.protocol, origin: parsed.origin, hostname, baseDomain, sld, labels };
}

/**
 * Check if a candidate domain matches the active tab hostname (exact or subdomain).
 * IP addresses, single labels, and shared suffixes match only the exact host, never subdomains.
 * @param {string} activeHost
 * @param {string} candidateDomain
 * @returns {boolean}
 */
export function domainMatchesHost(activeHost, candidateDomain) {
  const host = activeHost.toLowerCase().replace(/^\.+|\.+$/g, '');
  const cand = candidateDomain.toLowerCase().trim().replace(/^https?:\/\//, '').split('/')[0].replace(/^\*\.|\.+$/g, '');
  if (!host || !cand || cand === '*') return false;
  if (host === cand) return true;
  if (!cand.includes('.') || /^[\d.]+$/.test(cand) || isSharedSuffix(cand)) return false;
  return host.endsWith(`.${cand}`);
}

/**
 * Normalize a string into compact lowercase alphanumeric token (e.g. "Digital Ocean" -> "digitalocean").
 * @param {string} value
 * @returns {string}
 */
function compactToken(value) {
  return String(value || '').toLowerCase().replace(/[^a-z0-9]/g, '');
}

/**
 * Extract domain-like tokens from an account's name (e.g. email domain) or issuer.
 * @param {string} text
 * @returns {string[]}
 */
function extractEmbeddedDomains(text) {
  const matches = String(text || '').toLowerCase().match(/[a-z0-9-]+(?:\.[a-z0-9-]+)+/g);
  return matches || [];
}

/**
 * Determine whether a saved account is relevant to the parsed active tab host.
 * @param {{ issuer?: string, name?: string }} account
 * @param {{ hostname: string, baseDomain: string, sld: string, labels: string[] } | null} tabHost
 * @returns {boolean}
 */
export function accountMatchesTabHost(account, tabHost) {
  return !tabHost || accountTabMatchKind(account, tabHost) !== null;
}

/**
 * Say how an account matches the active tab: 'site' for a known address, or 'name' when only
 * the issuer name equals the site name (github.xyz also has that, so it proves nothing).
 * @returns {'site' | 'name' | null}
 */
export function accountTabMatchKind(account, tabHost) {
  const issuer = String(account.issuer || '').trim();
  const name = String(account.name || '').trim();

  // 1. Embedded domains in issuer (or non-email account name, e.g. "github.com")
  const nameDomains = name.includes('@') ? [] : extractEmbeddedDomains(name);
  for (const dom of [...extractEmbeddedDomains(issuer), ...nameDomains]) {
    if (domainMatchesHost(tabHost.hostname, dom) || domainMatchesHost(dom, tabHost.baseDomain)) {
      return 'site';
    }
  }

  // 2. Known brand -> domain aliases
  const issuerCompact = compactToken(issuer);
  if (issuerCompact && ISSUER_DOMAIN_ALIASES[issuerCompact]) {
    if (ISSUER_DOMAIN_ALIASES[issuerCompact].some((d) => domainMatchesHost(tabHost.hostname, d))) {
      return 'site';
    }
  }

  // 3. Exact registered second-level domain (SLD) match only — never arbitrary subdomains
  // or partial multi-word issuer collisions (prevents github.evil.com and corp.attacker.com).
  const sldCompact = compactToken(tabHost.sld);
  if (issuerCompact.length >= 3 && sldCompact === issuerCompact) {
    return 'name';
  }

  return null;
}

