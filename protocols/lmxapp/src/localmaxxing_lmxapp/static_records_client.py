"""Host-owned static records client, sealed by the package manifest."""


def render_static_records_client(*, clipboard=False, csv_export=False, notifications=False):
    source = r'''"use strict";
(() => {
  const bridge = window.webkit?.messageHandlers?.lmxRecords;
  async function invoke(request) {
    if (!bridge || typeof bridge.postMessage !== "function") throw new Error("records_runtime_unavailable");
    const result = await bridge.postMessage(request);
    if (!result || result.ok !== true) throw new Error(result?.error || "records_response_invalid");
    return result.value;
  }
  const snapshot = () => invoke({op: "snapshot"});
  const own = (object, key) => Object.prototype.hasOwnProperty.call(object, key) ? object[key] : undefined;
  const newRequestID = () => {
    if (typeof window.crypto?.getRandomValues !== "function") throw new Error("records_randomness_unavailable");
    return Array.from(window.crypto.getRandomValues(new Uint8Array(16)), byte => byte.toString(16).padStart(2, "0")).join("");
  };
  const transaction = (operations, expectedRevision, requestID = newRequestID()) =>
    invoke({op: "transaction", request_id: requestID, expected_revision: expectedRevision, operations});
  async function write(operation) {
    const before = await snapshot();
    return transaction([operation], before.revision);
  }
  const records = Object.freeze({
    snapshot, transaction, newRequestID,
    async get(collection, key) { const state = await snapshot(); return own(own(state.collections, collection) || {}, key) ?? null; },
    async list(collection) { const state = await snapshot(); return Object.entries(own(state.collections, collection) || {}).map(([key, value]) => ({key, value})); },
    put: (collection, key, value) => write({op: "put", collection, key, value}),
    delete: (collection, key) => write({op: "delete", collection, key})
  });
  Object.defineProperty(window, "lmx", {value: Object.freeze({records}), writable: false, configurable: false});
})();
'''
    exports = ['records']
    if notifications:
        source = source.replace('  const transaction = (operations, expectedRevision, requestID = newRequestID()) =>\n    invoke({op: "transaction", request_id: requestID, expected_revision: expectedRevision, operations});', r'''
  const listeners = new Set();
  let notifying = false;
  let lastNotified = -1;
  function subscribe(listener) {
    if (typeof listener !== "function") throw new TypeError("records_listener_required");
    if (listeners.size >= 64) throw new Error("records_listener_limit");
    listeners.add(listener);
    return () => listeners.delete(listener);
  }
  async function transaction(operations, expectedRevision, requestID = newRequestID()) {
    if (notifying) throw new Error("records_notification_write_reentrant");
    const result = await invoke({op: "transaction", request_id: requestID, expected_revision: expectedRevision, operations});
    const revision = result.revision;
    if (Number.isSafeInteger(revision) && revision > lastNotified) {
      lastNotified = revision;
      const notice = Object.freeze({revision});
      notifying = true;
      try {
        for (const listener of [...listeners]) {
          if (!listeners.has(listener)) continue;
          try { Promise.resolve(listener(notice)).catch(error => console.error("records_listener_failed", error)); }
          catch (error) { console.error("records_listener_failed", error); }
        }
      } finally { notifying = false; }
    }
    return result;
  }''')
        source = source.replace('    snapshot, transaction, newRequestID,', '    snapshot, transaction, newRequestID, subscribe,')
    if clipboard:
        exports.append('clipboard: window.lmxClipboard')
    if csv_export:
        exports.append('export: window.lmxExport')
    source = source.replace("Object.freeze({records})", "Object.freeze({" + ', '.join(exports) + "})")
    return source
