import { createHash } from 'node:crypto';

// The questions to an MCP server and what its answers mean. The Rust server does the same in engine/bot/src/mcp_tools.rs.
// First the version of 2026, where one request is enough. A server that does not know it gets the older greeting.
const newest = '2026-07-28', older = '2025-06-18', mostTools = 500, mostPages = 20;
const me = { name: 'cState Monitor', version: '1' };

// JSON where the order of the keys says nothing, so the same tool always has the same print.
const canonical = value => Array.isArray(value) ? `[${value.map(canonical).join(',')}]`
  : value && typeof value === 'object' ? `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}` : JSON.stringify(value);
const said = ['title', 'description', 'inputSchema', 'outputSchema', 'annotations'];
export const printOf = tool => createHash('sha256').update(canonical(Object.fromEntries(said.filter(key => tool[key] !== undefined && tool[key] !== null).map(key => [key, tool[key]])))).digest('hex').slice(0, 16);
// The name comes from the server and goes into alerts. Only plain characters stay.
const plain = name => String(name).replace(/[^\w./:-]/g, '?').slice(0, 64);

// An answer is JSON, or a stream of events where one of them is the answer.
function message(body, id) {
  const read = text => { try { return JSON.parse(text); } catch { return null; } };
  const all = [read(body), ...String(body).split(/\r?\n\r?\n/).map(event => read(event.split(/\r?\n/).filter(line => line.startsWith('data:')).map(line => line.slice(5).trimStart()).join('\n')))];
  return all.find(one => one && typeof one === 'object' && one.id === id && (one.result || one.error)) || null;
}

export class McpTalk {
  constructor(signed) { Object.assign(this, { signed, step: 'new', id: 1, pages: 0, cursor: null, session: null, version: older, tools: {} }); }
  next() {
    const listing = this.step === 'new' || this.step === 'list', method = listing ? 'tools/list' : this.step === 'hello' ? 'initialize' : 'notifications/initialized';
    const params = listing ? { ...(this.cursor ? { cursor: this.cursor } : {}), ...(this.step === 'new' ? { _meta: { 'io.modelcontextprotocol/protocolVersion': newest, 'io.modelcontextprotocol/clientInfo': me, 'io.modelcontextprotocol/clientCapabilities': {} } } : {}) }
      : this.step === 'hello' ? { protocolVersion: older, capabilities: {}, clientInfo: me } : undefined;
    return { headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream',
      ...(this.step === 'new' ? { 'MCP-Protocol-Version': newest, 'Mcp-Method': method } : this.step === 'hello' ? {} : { 'MCP-Protocol-Version': this.version }),
      ...(this.session ? { 'Mcp-Session-Id': this.session } : {}) },
    body: JSON.stringify({ jsonrpc: '2.0', ...(this.step === 'ready' ? {} : { id: this.id }), method, ...(params ? { params } : {}) }) };
  }
  // Answers `{ tools }` when the talk is over. `tools` is null when the server only shows them after a sign-in.
  take({ status, headers = {}, body }) {
    if (status === 401 && !this.signed) return { tools: null };
    if (status === 401 || status === 403 && this.signed) throw new Error(`The server refused the sign-in (status ${status})`);
    const ok = status >= 200 && status < 300;
    if (this.step === 'ready') { if (!ok) throw new Error(`Status ${status}`); this.step = 'list'; return null; }
    const answer = message(body, this.id); this.id++;
    if (this.step === 'hello') {
      if (typeof answer?.result?.protocolVersion !== 'string') throw new Error(ok ? 'This address does not answer as an MCP server' : `Status ${status}`);
      const session = headers['mcp-session-id'];
      this.version = answer.result.protocolVersion.slice(0, 40); this.session = typeof session === 'string' ? session.slice(0, 1000) : null; this.step = 'ready'; return null;
    }
    if (!Array.isArray(answer?.result?.tools)) {
      if (this.step === 'new' && !this.pages) { this.step = 'hello'; return null; }
      if (answer?.error?.code === -32601) return { tools: {} };
      throw new Error(ok ? 'The server did not give its list of tools' : `Status ${status}`);
    }
    for (const tool of answer.result.tools) if (typeof tool?.name === 'string') this.tools[plain(tool.name)] = printOf(tool);
    const { nextCursor } = answer.result;
    if (typeof nextCursor === 'string' && nextCursor && ++this.pages < mostPages && Object.keys(this.tools).length < mostTools) { this.cursor = nextCursor; return null; }
    return { tools: Object.fromEntries(Object.entries(this.tools).slice(0, mostTools)) };
  }
}
// A list as a worker sends it.
export const isToolList = value => !!value && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).length <= mostTools
  && Object.entries(value).every(([name, print]) => /^[\w./:?-]{1,64}$/.test(name) && /^[0-9a-f]{16}$/.test(print));
// What is different between two lists, in words. Empty when they are the same.
export function toolChanges(before, after) {
  const names = keys => keys.sort().slice(0, 15).join(', ') + (keys.length > 15 ? ` and ${keys.length - 15} more` : '');
  const added = Object.keys(after).filter(name => !Object.hasOwn(before, name)), gone = Object.keys(before).filter(name => !Object.hasOwn(after, name));
  const changed = Object.keys(after).filter(name => Object.hasOwn(before, name) && before[name] !== after[name]);
  const parts = [added.length && `New: ${names(added)}.`, gone.length && `Removed: ${names(gone)}.`, changed.length && `Changed description or input: ${names(changed)}.`].filter(Boolean);
  return parts.length ? parts.join(' ') + ' The text of a tool tells an AI app what to do, so read it before you use this server again.' : '';
}
