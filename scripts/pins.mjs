// Reviewed values. Change them only together with a security review.

// SHA-256 of dist/jsQR.js in the official jsqr@1.4.0 npm tarball.
export const JSQR_SHA256 = 'bc40c8a15196236b2314db0856f72ca0b49980cd5413b8c852a7349f5fee0859';

export const EXPECTED_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; connect-src 'none'; img-src 'self' data:;";

export const EXPECTED_PERMISSIONS = [
  'activeTab',
  'alarms',
  'clipboardWrite',
  'storage',
];

// Any other top-level manifest key fails lint (host_permissions, content_scripts, and so on).
export const ALLOWED_MANIFEST_KEYS = new Set([
  'manifest_version',
  'name',
  'short_name',
  'version',
  'author',
  'homepage_url',
  'description',
  'icons',
  'action',
  'background',
  'permissions',
  'content_security_policy',
]);
