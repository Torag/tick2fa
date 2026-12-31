# Third-Party Notices — Tick2FA

Tick2FA (`tick2fa`) bundles the following third-party open-source library locally inside the package (zero CDN or remote script loading).

---

## jsQR

- **Component:** `lib/jsqr.js`
- **Version:** `1.4.0`
- **SHA-256:** `BC40C8A15196236B2314DB0856F72CA0B49980CD5413B8C852A7349F5FEE0859` (LF line endings, identical to `dist/jsQR.js` in the `jsqr@1.4.0` npm package)
- **License:** [Apache License 2.0](lib/jsqr.LICENSE.txt)
- **Upstream:** https://github.com/cozmo/jsQR

Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License. You may obtain a copy of the License at:

http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions and limitations under the License.

---

## Browser & Runtime APIs

- **Web Crypto API**, **Canvas / ImageBitmap API**, and **Chrome Extension Manifest V3 APIs** are provided by the host Chromium browser under its own licenses and terms.
- Automated tests run using built-in Node.js (`node --test`) and a local Chromium/Edge binary over Chrome DevTools Protocol (`tests/e2e/cdpClient.mjs`) without external npm runtime packages.
