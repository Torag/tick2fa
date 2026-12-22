import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  ALLOWED_MANIFEST_KEYS,
  EXPECTED_CSP,
  EXPECTED_PERMISSIONS,
  JSQR_SHA256,
} from './pins.mjs';

const FORBIDDEN_CODE_PATTERNS = [
  { name: 'innerHTML', regex: /\.innerHTML\b/ },
  { name: 'outerHTML', regex: /\.outerHTML\b/ },
  { name: 'insertAdjacentHTML', regex: /\binsertAdjacentHTML\b/ },
  { name: 'document.write', regex: /\bdocument\.write\b/ },
  { name: 'eval()', regex: /\beval\s*\(/ },
  { name: 'new Function', regex: /\bnew\s+Function\b/ },
  // Any mention of fetch, so aliases such as "const f = globalThis.fetch" are caught too.
  { name: 'fetch', regex: /\bfetch\b/ },
  { name: 'EventSource', regex: /\bEventSource\b/ },
  { name: 'importScripts / dynamic import()', regex: /\bimportScripts\b|\bimport\s*\(/ },
  { name: 'createElement of script/iframe/object/embed/frame', regex: /createElement(?:NS)?\s*\([^)]*['"`](?:script|iframe|object|embed|frame)['"`]/i },
  { name: 'Function constructor via constructor', regex: /\.constructor\s*\(/ },
  { name: 'bracket access to a dangerous property', regex: /\[\s*['"`](?:innerHTML|outerHTML|style|cssText|fetch|eval|srcdoc|insertAdjacentHTML)['"`]\s*\]/ },
  { name: 'computed property key built from strings', regex: /\[\s*['"`][^'"`\]]*['"`]\s*\+/ },
  { name: 'srcdoc', regex: /\bsrcdoc\b/i },
  { name: 'setTimeout/setInterval with a string', regex: /\bset(?:Timeout|Interval)\s*\(\s*['"`]/ },
  { name: 'XMLHttpRequest', regex: /\bXMLHttpRequest\b/ },
  { name: 'WebSocket', regex: /\bnew\s+WebSocket\b/ },
  { name: 'sendBeacon', regex: /\bnavigator\.sendBeacon\b/ },
  { name: 'Math.random()', regex: /\bMath\.random\s*\(/ },
  { name: 'console.log()', regex: /\bconsole\.log\s*\(/ },
  { name: 'setAttribute("style")', regex: /\bsetAttribute\s*\(\s*['"]style['"]/ },
  { name: 'cssText', regex: /\.cssText\b/ },
  { name: 'inline .style mutation', regex: /\.style\./ },
  { name: 'javascript: URL', regex: /\bjavascript:/i },
];

const ISOLATED_POPUP_BG_FILES = [
  'src/background.js',
  'src/popup/popup.js',
  'src/popup/popup.html',
  'src/popup/reauth.js',
];

const FORBIDDEN_ISOLATION_PATTERNS = [
  /backupEngine/,
  /backup\/migration/,
  /backup\/qr/,
  /backup\/wordlist/,
  /backup\/guard/,
  /decodeMigrationPayload/,
  /parseMigrationUri/,
  /createBackup\b/,
  /restoreBackup\b/,
  /otpauth-migration/i,
  /<input[^>]*type=["']file["']/i,
];

function walkFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, out);
    } else if (/\.(js|mjs|html|css)$/i.test(entry.name)) {
      out.push(full);
    }
  }
  return out;
}

const failures = [];

// 1. Manifest security & permission audit
const manifest = JSON.parse(fs.readFileSync('manifest.json', 'utf8'));
if (manifest.manifest_version !== 3) {
  failures.push('manifest.json: manifest_version must be 3');
}
if (!manifest.short_name || manifest.short_name.length > 12) {
  failures.push('manifest.json: short_name must exist and stay <= 12 characters');
}
if (!manifest.description || manifest.description.length > 132) {
  failures.push('manifest.json: description must exist and stay <= 132 characters');
}
for (const size of ['16', '32', '48', '128']) {
  const iconPath = manifest.icons?.[size];
  if (!iconPath || !fs.existsSync(iconPath)) {
    failures.push(`manifest.json: missing icon for size ${size} (${iconPath})`);
  }
}
const permissions = [...(manifest.permissions || [])].sort();
if (JSON.stringify(permissions) !== JSON.stringify(EXPECTED_PERMISSIONS)) {
  failures.push(`manifest.json: permissions must be exactly ${EXPECTED_PERMISSIONS.join(', ')}`);
}
for (const key of Object.keys(manifest)) {
  if (!ALLOWED_MANIFEST_KEYS.has(key)) {
    failures.push(`manifest.json: unexpected key "${key}"`);
  }
}
if (JSON.stringify(manifest.content_security_policy) !== JSON.stringify({ extension_pages: EXPECTED_CSP })) {
  failures.push('manifest.json: content_security_policy must match the pinned policy exactly');
}
const jsqrHash = crypto.createHash('sha256').update(fs.readFileSync('lib/jsqr.js')).digest('hex');
if (jsqrHash !== JSQR_SHA256) {
  failures.push(`lib/jsqr.js: SHA-256 ${jsqrHash} does not match the pinned release`);
}

// 2. Static source scan across backup.html and src/
const sourceFiles = [path.resolve('backup.html'), ...walkFiles(path.resolve('src'))];
for (const absPath of sourceFiles) {
  const rel = path.relative(process.cwd(), absPath).replace(/\\/g, '/');
  const content = fs.readFileSync(absPath, 'utf8');

  if (/\.(js|mjs)$/i.test(rel)) {
    for (const im of content.matchAll(/import\s*\{([^}]+)\}\s*from\s*['"][^'"]+['"];?/gs)) {
      for (const part of im[1].split(',')) {
        const local = part.trim().split(/\s+as\s+/).pop().trim();
        if (!local) continue;
        const count = (content.match(new RegExp(`\\b${local}\\b`, 'g')) || []).length;
        if (count <= 1) {
          failures.push(`${rel}: unused import "${local}"`);
        }
      }
    }
  }
  if (/\.(js|mjs|html)$/i.test(rel)) {
    for (const pat of FORBIDDEN_CODE_PATTERNS) {
      if (pat.regex.test(content)) {
        failures.push(`${rel}: forbidden pattern "${pat.name}"`);
      }
    }
  }
  if (/\.html$/i.test(rel)) {
    if (/\sstyle\s*=/i.test(content)) {
      failures.push(`${rel}: inline style="..." attribute found`);
    }
    if (/<style\b/i.test(content)) {
      failures.push(`${rel}: inline <style> tag found`);
    }
    if (/\bon(?:click|error|load|submit|change|input|keydown|focus|blur)\s*=/i.test(content)) {
      failures.push(`${rel}: inline event handler attribute found`);
    }
  }
}

// 3. Isolation check on popup & background
for (const rel of ISOLATED_POPUP_BG_FILES) {
  const content = fs.readFileSync(rel, 'utf8');
  for (const pat of FORBIDDEN_ISOLATION_PATTERNS) {
    if (pat.test(content)) {
      failures.push(`${rel}: violates backup/import isolation (${pat})`);
    }
  }
}

if (failures.length > 0) {
  console.error('Security lint failed:\n' + failures.map((f) => `  - ${f}`).join('\n'));
  process.exit(1);
}

console.info(`Security lint passed (${sourceFiles.length} extension files verified).`);
