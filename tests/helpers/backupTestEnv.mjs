const EXT_ID = 'test-extension-id';
const BACKUP_URL = `chrome-extension://${EXT_ID}/backup.html`;

export function installBackupPageGlobals(url = BACKUP_URL, framed = false) {
  const prevChrome = globalThis.chrome;
  const prevLocation = globalThis.location;
  const prevWindow = globalThis.window;

  globalThis.chrome = {
    ...(prevChrome || {}),
    runtime: {
      ...(prevChrome?.runtime || {}),
      id: EXT_ID,
      getURL: (p) => `chrome-extension://${EXT_ID}/${p}`,
    },
  };
  globalThis.location = { href: url };
  if (framed) {
    globalThis.window = { top: {} };
  } else {
    const win = {};
    win.top = win;
    globalThis.window = win;
  }

  return () => {
    if (prevChrome === undefined) delete globalThis.chrome;
    else globalThis.chrome = prevChrome;
    if (prevLocation === undefined) delete globalThis.location;
    else globalThis.location = prevLocation;
    if (prevWindow === undefined) delete globalThis.window;
    else globalThis.window = prevWindow;
  };
}
