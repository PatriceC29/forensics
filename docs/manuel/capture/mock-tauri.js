// Injected before the interface loads: stands in for Tauri's IPC so the real React
// interface runs in a plain browser. `window.__fixtures` (fixtures.js) answers every
// command; an unknown one is logged (`window.__unknown`) and answered with null.
(() => {
  const callbacks = new Map();
  let nextCallback = 1;
  const listeners = new Map(); // event name -> [{id, handlerId}]
  let nextListener = 1;
  window.__calls = [];
  window.__unknown = new Set();
  window.__tauriState = {};

  function transformCallback(cb, once) {
    const id = nextCallback++;
    callbacks.set(id, (data) => {
      if (once) callbacks.delete(id);
      return cb && cb(data);
    });
    return id;
  }

  async function invoke(cmd, args = {}, options) {
    window.__calls.push(cmd);
    (window.__callLog = window.__callLog || []).push([cmd, JSON.stringify(args).slice(0, 160)]);
    if (cmd === 'plugin:event|listen') {
      const id = nextListener++;
      const list = listeners.get(args.event) || [];
      list.push({ id, handler: args.handler });
      listeners.set(args.event, list);
      return id;
    }
    if (cmd === 'plugin:event|unlisten') return null;
    if (cmd === 'plugin:event|emit') return null;
    if (cmd.startsWith('plugin:app|')) {
      if (cmd.endsWith('name')) return 'Forensics';
      if (cmd.endsWith('version')) return '0.2.1';
      return null;
    }
    if (cmd.startsWith('plugin:window|')) return null;
    if (cmd.startsWith('plugin:dialog|')) return window.__dialogAnswer ?? null;
    const f = window.__fixtures;
    if (f && Object.prototype.hasOwnProperty.call(f, cmd)) {
      const v = f[cmd];
      return typeof v === 'function' ? await v(args, window.__tauriState) : v;
    }
    window.__unknown.add(cmd);
    return null;
  }

  window.__emit = (event, payload) => {
    for (const l of listeners.get(event) || []) {
      const cb = callbacks.get(l.handler);
      if (cb) cb({ event, id: l.id, payload });
    }
  };

  window.__TAURI_INTERNALS__ = {
    invoke,
    transformCallback,
    unregisterCallback: (id) => callbacks.delete(id),
    convertFileSrc: (p) => p,
    metadata: {
      currentWindow: { label: 'main' },
      currentWebview: { windowLabel: 'main', label: 'main' },
    },
  };
  window.__TAURI_EVENT_PLUGIN_INTERNALS__ = { unregisterListener: () => {} };
  window.isTauri = true;
})();
