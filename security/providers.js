import { readFileSync } from 'node:fs';
import { cents, SecurityError } from './util.js';

const priceTable = JSON.parse(readFileSync(new URL('./prices.json', import.meta.url), 'utf8'));

export const kinds = {
  anthropic: { name: 'Claude', wire: 'anthropic', base_url: 'https://api.anthropic.com', triage: 'claude-haiku-5-5', review: 'claude-sonnet-5-5',
    retention_note: 'Retention follows your Anthropic agreement. Check it before you scan private code.' },
  openai: { name: 'OpenAI', wire: 'openai', base_url: 'https://api.openai.com/v1', triage: 'gpt-6-luna', review: 'gpt-6.2-sol',
    retention_note: 'Retention follows your OpenAI agreement. Check it before you scan private code.' },
  gemini: { name: 'Gemini', wire: 'openai', base_url: 'https://generativelanguage.googleapis.com/v1beta/openai', triage: 'gemini-3.1-pro-preview', review: 'gemini-3.1-pro-preview',
    retention_note: 'Retention depends on your Google plan. Paid API use and free API use differ. Check it before you scan private code.' },
  deepseek: { name: 'DeepSeek', wire: 'openai', base_url: 'https://api.deepseek.com', triage: 'deepseek-v4-pro', review: 'deepseek-v4-pro',
    retention_note: 'cState has not verified DeepSeek retention terms. Check them before you scan private code.' },
  openrouter: { name: 'OpenRouter', wire: 'openai', base_url: 'https://openrouter.ai/api/v1', triage: 'anthropic/claude-haiku-5-5', review: 'anthropic/claude-sonnet-5-5',
    retention_note: 'Retention depends on the model provider. Turn on zero data retention to route only to providers that keep nothing.' },
};
// Batch APIs: half price, results within 24 hours. OpenRouter and DeepSeek do not offer one.
export const batchKinds = new Set(['anthropic', 'openai', 'gemini']);
export const canBatch = kind => batchKinds.has(kind);
export const kindList = () => Object.entries(kinds).map(([kind, entry]) => ({ kind, name: entry.name, base_url: entry.base_url, retention_note: entry.retention_note,
  default_triage_model: entry.triage, default_review_model: entry.review, batch: canBatch(kind) }));

export function priceFor(model, overrides = {}) {
  const bare = String(model).replace(/^[\w-]+\//, '');
  return overrides[model] || overrides[bare] || priceTable.models[model] || priceTable.models[bare] || { ...priceTable.fallback, unknown: true };
}
// Cost in US cents from token counts. cached tokens bill at the cache-read price.
export function costCents(model, usage, overrides, { batch = false } = {}) {
  const price = priceFor(model, overrides), cached = Math.min(usage.cached || 0, usage.in || 0);
  return cents((((usage.in - cached) * price.in + cached * (price.cache_read ?? price.in * 0.1) + usage.out * price.out) / 1e6) * 100 * (batch ? 0.5 : 1));
}

const jsonHeaders = { 'Content-Type': 'application/json' };

// One call surface for every provider. Structured answers come back through a "report" tool whose
// input schema is the answer schema. Models may also call read-only tools first.
export class Llm {
  constructor({ provider, key, fetchImpl = fetch, timeout = 120000 }) { Object.assign(this, { provider, key, fetchImpl, timeout }); this.spec = kinds[provider.kind]; }

  async call(method, url, { headers = {}, json, form, expect = 'json' } = {}) {
    let response;
    try { response = await this.fetchImpl(url, { method, headers: { ...(json ? jsonHeaders : {}), ...headers }, body: json ? JSON.stringify(json) : form, signal: AbortSignal.timeout(this.timeout) }); }
    catch (error) { throw new SecurityError(502, `${this.spec.name} could not be reached: ${error.name === 'TimeoutError' ? 'timed out' : error.message}`); }
    const text = await response.text();
    if (!response.ok) {
      let detail = ''; try { detail = JSON.parse(text).error?.message || JSON.parse(text).error || ''; } catch { detail = text.slice(0, 160); }
      throw new SecurityError(response.status === 401 || response.status === 403 ? 401 : 502, `${this.spec.name} answered ${response.status}: ${String(detail).slice(0, 200)}`);
    }
    if (expect === 'text') return text;
    try { return JSON.parse(text); } catch { throw new SecurityError(502, `${this.spec.name} sent an answer that is not JSON.`); }
  }
  post(url, body, headers) { return this.call('POST', url, { json: body, headers }); }

  async models() {
    const base = this.provider.base_url || this.spec.base_url;
    const response = await this.fetchImpl(this.spec.wire === 'anthropic' ? `${base}/v1/models?limit=100` : `${base}/models`, {
      headers: this.spec.wire === 'anthropic' ? { 'x-api-key': this.key, 'anthropic-version': '2023-06-01' } : { Authorization: 'Bearer ' + this.key }, signal: AbortSignal.timeout(20000) });
    if (!response.ok) throw new SecurityError(response.status === 401 ? 401 : 502, `${this.spec.name} answered ${response.status} for the model list.`);
    const data = await response.json();
    return (data.data || data.models || []).map(entry => String(entry.id || entry.name).replace(/^models\//, '')).sort();
  }

  // Returns { json, usage: { in, out, cached }, tool_calls }. tools: [{ name, description, input_schema }].
  // run(name, input) executes a read-only tool and returns a string. maxToolCalls bounds the loop.
  async ask({ model, system, user, schema, reportName = 'report', reportDescription = 'Report the result.', tools = [], run, maxToolCalls = 0, maxTokens = 4096 }) {
    const usage = { in: 0, out: 0, cached: 0 };
    const report = { name: reportName, description: reportDescription, input_schema: schema };
    const wire = this.spec.wire, base = this.provider.base_url || this.spec.base_url;
    const history = [{ role: 'user', content: user }];
    let calls = 0;
    for (let turn = 0; turn <= maxToolCalls + 1; turn++) {
      const mustReport = calls >= maxToolCalls;
      const available = mustReport ? [report] : [...tools, report];
      let calledTools = [], reported = null;
      if (wire === 'anthropic') {
        const data = await this.post(`${base}/v1/messages`, { model, max_tokens: maxTokens, system: [{ type: 'text', text: system, cache_control: { type: 'ephemeral' } }],
          messages: history, tools: available, tool_choice: mustReport ? { type: 'tool', name: reportName } : { type: 'any' } },
        { 'x-api-key': this.key, 'anthropic-version': '2023-06-01' });
        usage.in += (data.usage?.input_tokens || 0) + (data.usage?.cache_read_input_tokens || 0) + (data.usage?.cache_creation_input_tokens || 0);
        usage.out += data.usage?.output_tokens || 0; usage.cached += data.usage?.cache_read_input_tokens || 0;
        const blocks = (data.content || []).filter(block => block.type === 'tool_use');
        reported = blocks.find(block => block.name === reportName)?.input || null;
        calledTools = blocks.filter(block => block.name !== reportName);
        if (!reported && !calledTools.length) throw Object.assign(new SecurityError(502, 'The model did not call the report tool.'), { usage });
        if (reported) return { json: reported, usage, tool_calls: calls };
        history.push({ role: 'assistant', content: data.content });
        const results = [];
        for (const block of calledTools) { calls++; results.push({ type: 'tool_result', tool_use_id: block.id, content: await run(block.name, block.input) }); }
        history.push({ role: 'user', content: results });
      } else {
        const body = { model, max_tokens: maxTokens, messages: [{ role: 'system', content: system }, ...history],
          tools: available.map(tool => ({ type: 'function', function: { name: tool.name, description: tool.description, parameters: tool.input_schema } })),
          tool_choice: mustReport ? { type: 'function', function: { name: reportName } } : 'required' };
        if (this.provider.kind === 'openrouter' && this.provider.zdr) body.provider = { zdr: true };
        const data = await this.post(`${base}/chat/completions`, body, { Authorization: 'Bearer ' + this.key });
        const cached = data.usage?.prompt_tokens_details?.cached_tokens ?? data.usage?.prompt_cache_hit_tokens ?? 0;
        usage.in += data.usage?.prompt_tokens || 0; usage.out += data.usage?.completion_tokens || 0; usage.cached += cached;
        const message = data.choices?.[0]?.message || {};
        const parsed = (message.tool_calls || []).map(call => { let input = {}; try { input = JSON.parse(call.function?.arguments || '{}'); } catch { /* bad arguments are reported below */ } return { id: call.id, name: call.function?.name, input }; });
        reported = parsed.find(call => call.name === reportName)?.input || null;
        calledTools = parsed.filter(call => call.name !== reportName);
        if (!reported && !calledTools.length) throw Object.assign(new SecurityError(502, 'The model did not call the report tool.'), { usage });
        if (reported) return { json: reported, usage, tool_calls: calls };
        history.push({ role: 'assistant', content: message.content || null, tool_calls: message.tool_calls });
        for (const call of calledTools) { calls++; history.push({ role: 'tool', tool_call_id: call.id, content: await run(call.name, call.input) }); }
      }
    }
    throw Object.assign(new SecurityError(502, 'The model did not finish within the tool limit.'), { usage });
  }

  // ---------- batch mode ----------
  // One job for a list of independent requests: [{ id, model, system, user, schema, reportName, reportDescription, maxTokens }].
  // No tools: the model must answer through the report tool in one turn. The handle is plain data, so a scan can wait for it across a restart.
  get canBatch() { return canBatch(this.provider.kind); }
  get base() { return this.provider.base_url || this.spec.base_url; }

  async submitBatch(requests) {
    if (!this.canBatch) throw new SecurityError(400, `${this.spec.name} has no batch API.`);
    if (!requests.length) throw new SecurityError(400, 'Nothing to send.');
    const kind = this.provider.kind, base = this.base;
    const map = {}, names = {}, rows = requests.map((request, index) => { const custom = 'c' + index; map[custom] = request.id; names[request.id] = request.reportName; return { custom, request }; });
    const tool = request => ({ name: request.reportName, description: request.reportDescription || 'Report the result.', input_schema: request.schema });
    if (kind === 'anthropic') {
      const data = await this.call('POST', `${base}/v1/messages/batches`, { headers: { 'x-api-key': this.key, 'anthropic-version': '2023-06-01' }, json: { requests: rows.map(({ custom, request }) => ({ custom_id: custom,
        params: { model: request.model, max_tokens: request.maxTokens || 4096, system: [{ type: 'text', text: request.system, cache_control: { type: 'ephemeral' } }], messages: [{ role: 'user', content: request.user }],
          tools: [tool(request)], tool_choice: { type: 'tool', name: request.reportName } } })) } });
      return { kind, id: data.id, map, names };
    }
    if (kind === 'openai') {
      const lines = rows.map(({ custom, request }) => JSON.stringify({ custom_id: custom, method: 'POST', url: '/v1/chat/completions', body: { model: request.model, max_tokens: request.maxTokens || 4096,
        messages: [{ role: 'system', content: request.system }, { role: 'user', content: request.user }], tools: [{ type: 'function', function: { name: request.reportName, description: tool(request).description, parameters: request.schema } }],
        tool_choice: { type: 'function', function: { name: request.reportName } } } }));
      const form = new FormData(); form.append('purpose', 'batch'); form.append('file', new Blob([lines.join('\n')], { type: 'application/jsonl' }), 'scan.jsonl');
      const file = await this.call('POST', `${base}/files`, { headers: { Authorization: 'Bearer ' + this.key }, form });
      const data = await this.call('POST', `${base}/batches`, { headers: { Authorization: 'Bearer ' + this.key }, json: { input_file_id: file.id, endpoint: '/v1/chat/completions', completion_window: '24h' } });
      return { kind, id: data.id, map, names };
    }
    const models = new Set(requests.map(request => request.model));
    if (models.size !== 1) throw new SecurityError(500, 'A Gemini batch uses one model.');
    const native = base.replace(/\/openai\/?$/, '');
    const entries = rows.map(({ custom, request }) => ({ metadata: { key: custom }, request: {
      systemInstruction: { parts: [{ text: request.system }] }, contents: [{ role: 'user', parts: [{ text: request.user }] }],
      tools: [{ functionDeclarations: [{ name: request.reportName, description: tool(request).description, parametersJsonSchema: request.schema }] }],
      toolConfig: { functionCallingConfig: { mode: 'ANY', allowedFunctionNames: [request.reportName] } }, generationConfig: { maxOutputTokens: request.maxTokens || 4096 } } }));
    const body = { batch: { display_name: 'cstate-security-scan', input_config: { requests: { requests: entries } } } };
    const data = await this.call('POST', `${native}/models/${encodeURIComponent([...models][0])}:batchGenerateContent`, { headers: { 'x-goog-api-key': this.key }, json: body });
    return { kind, name: data.name, map, names };
  }

  async cancelBatch(handle) {
    const base = this.base, kind = this.provider.kind;
    if (kind === 'anthropic') return this.call('POST', `${base}/v1/messages/batches/${encodeURIComponent(handle.id)}/cancel`, { headers: { 'x-api-key': this.key, 'anthropic-version': '2023-06-01' }, json: {} });
    if (kind === 'openai') return this.call('POST', `${base}/batches/${encodeURIComponent(handle.id)}/cancel`, { headers: { Authorization: 'Bearer ' + this.key }, json: {} });
    return this.call('POST', `${base.replace(/\/openai\/?$/, '')}/${handle.name}:cancel`, { headers: { 'x-goog-api-key': this.key }, json: {} });
  }

  // { state: 'running' } | { state: 'failed', detail } | { state: 'ended', results: Map(id -> { json, usage } | { error, usage? }) }
  async checkBatch(handle) {
    const kind = this.provider.kind, base = this.base, results = new Map();
    const ended = () => { for (const id of Object.values(handle.map)) if (!results.has(id)) results.set(id, { error: 'The provider sent no result for this request.' }); return { state: 'ended', results }; };
    if (kind === 'anthropic') {
      const headers = { 'x-api-key': this.key, 'anthropic-version': '2023-06-01' };
      const info = await this.call('GET', `${base}/v1/messages/batches/${encodeURIComponent(handle.id)}`, { headers });
      if (info.processing_status !== 'ended') return { state: 'running' };
      const text = await this.call('GET', `${base}/v1/messages/batches/${encodeURIComponent(handle.id)}/results`, { headers, expect: 'text' });
      for (const line of text.split('\n').filter(Boolean)) {
        let row; try { row = JSON.parse(line); } catch { continue; }
        const id = handle.map[row.custom_id]; if (!id) continue;
        if (row.result?.type !== 'succeeded') { results.set(id, { error: `The request ${row.result?.type || 'failed'}.` }); continue; }
        const message = row.result.message, usage = message.usage || {}, counted = { in: (usage.input_tokens || 0) + (usage.cache_read_input_tokens || 0) + (usage.cache_creation_input_tokens || 0), out: usage.output_tokens || 0, cached: usage.cache_read_input_tokens || 0 };
        const block = (message.content || []).find(entry => entry.type === 'tool_use' && entry.name === handle.names[id]);
        results.set(id, block ? { json: block.input, usage: counted } : { error: 'The model did not call the report tool.', usage: counted });
      }
      return ended();
    }
    if (kind === 'openai') {
      const headers = { Authorization: 'Bearer ' + this.key };
      const info = await this.call('GET', `${base}/batches/${encodeURIComponent(handle.id)}`, { headers });
      if (['validating', 'in_progress', 'finalizing', 'cancelling'].includes(info.status)) return { state: 'running' };
      if (info.status === 'failed') return { state: 'failed', detail: String(info.errors?.data?.[0]?.message || 'The batch failed.').slice(0, 200) };
      if (!info.output_file_id) return info.status === 'completed' ? ended() : { state: 'failed', detail: `The batch ${info.status} before it produced a result.` };
      const text = await this.call('GET', `${base}/files/${encodeURIComponent(info.output_file_id)}/content`, { headers, expect: 'text' });
      for (const line of text.split('\n').filter(Boolean)) {
        let row; try { row = JSON.parse(line); } catch { continue; }
        const id = handle.map[row.custom_id]; if (!id) continue;
        const body = row.response?.body;
        if (row.error || row.response?.status_code !== 200 || !body) { results.set(id, { error: String(row.error?.message || body?.error?.message || 'The request failed.').slice(0, 200) }); continue; }
        const counted = { in: body.usage?.prompt_tokens || 0, out: body.usage?.completion_tokens || 0, cached: body.usage?.prompt_tokens_details?.cached_tokens || 0 };
        const call = (body.choices?.[0]?.message?.tool_calls || []).find(entry => entry.function?.name === handle.names[id]);
        let json = null; try { json = call ? JSON.parse(call.function.arguments || '{}') : null; } catch { /* reported below */ }
        results.set(id, json ? { json, usage: counted } : { error: 'The model did not call the report tool.', usage: counted });
      }
      return ended();
    }
    const native = base.replace(/\/openai\/?$/, '');
    const info = await this.call('GET', `${native}/${handle.name}`, { headers: { 'x-goog-api-key': this.key } });
    const state = String(info.state || info.metadata?.state || '');
    if (/FAILED|CANCELLED|EXPIRED/.test(state)) return { state: 'failed', detail: `The batch ${state.replace(/^(?:JOB|BATCH)_STATE_/, '').toLowerCase()}.` };
    if (!/SUCCEEDED/.test(state) && !info.done) return { state: 'running' };
    const items = info.dest?.inlinedResponses ?? info.response?.inlinedResponses?.inlinedResponses ?? info.response?.inlinedResponses ?? info.inlinedResponses ?? [];
    for (const row of Array.isArray(items) ? items : []) {
      const id = handle.map[row.metadata?.key]; if (!id) continue;
      if (row.error || !row.response) { results.set(id, { error: String(row.error?.message || 'The request failed.').slice(0, 200) }); continue; }
      const meta = row.response.usageMetadata || {}, counted = { in: meta.promptTokenCount || 0, out: meta.candidatesTokenCount || 0, cached: meta.cachedContentTokenCount || 0 };
      const part = (row.response.candidates?.[0]?.content?.parts || []).find(entry => entry.functionCall?.name === handle.names[id]);
      results.set(id, part ? { json: part.functionCall.args || {}, usage: counted } : { error: 'The model did not call the report tool.', usage: counted });
    }
    return ended();
  }
}
