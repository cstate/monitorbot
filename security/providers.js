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
export const kindList = () => Object.entries(kinds).map(([kind, entry]) => ({ kind, name: entry.name, base_url: entry.base_url, retention_note: entry.retention_note,
  default_triage_model: entry.triage, default_review_model: entry.review }));

export function priceFor(model, overrides = {}) {
  const bare = String(model).replace(/^[\w-]+\//, '');
  return overrides[model] || overrides[bare] || priceTable.models[model] || priceTable.models[bare] || { ...priceTable.fallback, unknown: true };
}
// Cost in US cents from token counts. cached tokens bill at the cache-read price.
export function costCents(model, usage, overrides) {
  const price = priceFor(model, overrides), cached = Math.min(usage.cached || 0, usage.in || 0);
  return cents((((usage.in - cached) * price.in + cached * (price.cache_read ?? price.in * 0.1) + usage.out * price.out) / 1e6) * 100);
}

const jsonHeaders = { 'Content-Type': 'application/json' };

// One call surface for every provider. Structured answers come back through a "report" tool whose
// input schema is the answer schema. Models may also call read-only tools first.
export class Llm {
  constructor({ provider, key, fetchImpl = fetch, timeout = 120000 }) { Object.assign(this, { provider, key, fetchImpl, timeout }); this.spec = kinds[provider.kind]; }

  async post(url, body, headers) {
    let response;
    try { response = await this.fetchImpl(url, { method: 'POST', headers: { ...jsonHeaders, ...headers }, body: JSON.stringify(body), signal: AbortSignal.timeout(this.timeout) }); }
    catch (error) { throw new SecurityError(502, `${this.spec.name} could not be reached: ${error.name === 'TimeoutError' ? 'timed out' : error.message}`); }
    const text = await response.text();
    if (!response.ok) {
      let detail = ''; try { detail = JSON.parse(text).error?.message || JSON.parse(text).error || ''; } catch { detail = text.slice(0, 160); }
      throw new SecurityError(response.status === 401 || response.status === 403 ? 401 : 502, `${this.spec.name} answered ${response.status}: ${String(detail).slice(0, 200)}`);
    }
    try { return JSON.parse(text); } catch { throw new SecurityError(502, `${this.spec.name} sent an answer that is not JSON.`); }
  }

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
        if (!reported && !calledTools.length) throw new SecurityError(502, 'The model did not call the report tool.');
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
        if (!reported && !calledTools.length) throw new SecurityError(502, 'The model did not call the report tool.');
        if (reported) return { json: reported, usage, tool_calls: calls };
        history.push({ role: 'assistant', content: message.content || null, tool_calls: message.tool_calls });
        for (const call of calledTools) { calls++; history.push({ role: 'tool', tool_call_id: call.id, content: await run(call.name, call.input) }); }
      }
    }
    throw new SecurityError(502, 'The model did not finish within the tool limit.');
  }
}
