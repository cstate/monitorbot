import { publishProbe } from './probe.js';
import { requestOnce } from './httpMonitor.js';
import { McpTalk } from './mcpTools.js';

// Does the server answer as an MCP server, and which tools does it give? The runtime compares them with the last list.
export async function inspectMcp(site, dependencies = {}) {
  const limit = site.timeout || 15000, end = performance.now() + limit, talk = new McpTalk(!!site.auth || !!Object.keys(site.headers || {}).length);
  for (;;) {
    const { headers, body } = talk.next(), left = end - performance.now();
    if (left <= 0) throw new Error(`No complete response within ${limit} ms`);
    const response = await requestOnce({ ...site, method: 'POST', headers: { ...site.headers, ...headers }, body, timeout: left }, dependencies);
    const done = talk.take({ status: response.status, headers: response.headers, body: response.data });
    if (done) return done.tools ? { mcpTools: done.tools } : undefined;
  }
}
export default function mcpMonitor(site, dependencies = {}) {
  return publishProbe(site, 'mcp-server', () => inspectMcp(site, dependencies), dependencies);
}
