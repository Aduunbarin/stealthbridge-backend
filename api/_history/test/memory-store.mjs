// In-memory stand-in for store-neon.mjs, with the same semantics.
export function memoryStore({ events = [], state = null } = {}) {
  const byId = new Map(events.map((e) => [e.id, e]));
  let st = state;
  const sorted = () => [...byId.values()].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return {
    byId,
    get current() { return st; },
    async state() { return st; },
    async pageFromLedger(ids, start, cutoff, limit) {
      return sorted().filter((e) => ids.includes(e.contractId) && e.ledger >= start && e.ledger < cutoff).slice(0, limit);
    },
    async pageAfterCursor(ids, cursor, cutoff, limit) {
      const c = byId.get(cursor);
      if (!c) return { cursorLedger: null, events: [] };
      return { cursorLedger: c.ledger, events: sorted().filter((e) => ids.includes(e.contractId) && e.id > cursor && e.ledger < cutoff).slice(0, limit) };
    },
    async init(startLedger) {
      st ??= { startLedger, archivedThrough: startLedger - 1, ready: false, rpcOldest: null, rpcLatest: null, updatedAt: 0 };
      return st;
    },
    async insertEvents(evs) {
      let n = 0;
      for (const e of evs) if (!byId.has(e.id)) { byId.set(e.id, e); n++; }
      return n;
    },
    async advance({ archivedThrough, rpcOldest, rpcLatest, ready }) {
      st = { ...st, archivedThrough: Math.max(st.archivedThrough, archivedThrough), rpcOldest, rpcLatest, ready: st.ready || ready, updatedAt: Date.now() };
    },
  };
}
