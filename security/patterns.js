import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { rules } from './rules.js';
import { breather } from './util.js';

const run = promisify(execFile);
const rulesFile = fileURLToPath(new URL('./rules/cstate.yaml', import.meta.url));
const maxHits = 500;
const levels = { error: 'high', warning: 'medium', note: 'low' };

// Pattern step. The built-in matcher always runs. Opengrep, when installed, adds its hits.
// A hit is a hot spot for the AI hunt. A hit from a high-confidence rule is also a finding.
export class Patterns {
  constructor({ binary = process.env.MONITORBOT_OPENGREP || '', timeout = 180000 } = {}) { Object.assign(this, { binary, timeout }); }
  get installed() { return !!this.binary && fs.existsSync(this.binary); }

  async scan(directory, inv) {
    const hits = [], breathe = breather();
    for (const file of inv.files) {
      await breathe();
      const language = file.language || (file.path.endsWith('.env') ? 'env' : null);
      if (!language) continue;
      const applicable = rules.filter(rule => rule.languages.includes(language));
      if (!applicable.length) continue;
      const lines = inv.text(file.path).split('\n'), before = hits.length;
      for (let index = 0; index < lines.length; index++) {
        // A file made of hits only (generated code, or made to slow a scan down) says no more after this many.
        if (hits.length - before >= maxHits) { inv.cut.add(file.path); break; }
        const line = lines[index];
        if (line.length > 1200) continue;
        for (const rule of applicable) if (rule.regex.test(line)) hits.push({ rule: rule.id, source: 'builtin', file: file.path, line: index + 1, text: line.trim().slice(0, 200) });
      }
    }
    let note = `${rules.length} built-in rules`, failed = false;
    const place = hit => `${hit.file}\0${hit.line}\0${hit.rule}`, seen = new Set(hits.map(place));
    if (this.installed) {
      const output = path.join(os.tmpdir(), `opengrep-${process.pid}-${Date.now()}.sarif`);
      try {
        await run(this.binary, ['scan', '--config', rulesFile, '--sarif-output', output, '--quiet', '--no-git-ignore', directory], { timeout: this.timeout, maxBuffer: 16 * 1024 * 1024 }).catch(error => { if (error.code !== 1) throw error; });
        const sarif = JSON.parse(fs.readFileSync(output, 'utf8'));
        for (const result of sarif.runs?.[0]?.results || []) {
          const location = result.locations?.[0]?.physicalLocation, rule = String(result.ruleId || '').replace(/^.*cstate\./, '');
          if (!location) continue;
          const file = location.artifactLocation.uri.replace(/^file:\/\//, '').replace(directory + '/', '');
          const line = location.region?.startLine || 1;
          if (!seen.has(place({ file, line, rule }))) hits.push({ rule, source: 'opengrep', file, line, text: (location.region?.snippet?.text || '').trim().slice(0, 200) });
        }
        note += ' and Opengrep';
      } catch (error) { failed = true; note += `; Opengrep failed: ${String(error.message).slice(0, 100)}`; }
      finally { fs.rmSync(output, { force: true }); }
    } else note += '; opengrep not installed';
    return { hits, note, failed };
  }
}
export const ruleById = id => rules.find(rule => rule.id === id);
export const levelToSeverity = level => levels[level] || 'medium';
