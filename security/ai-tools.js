// Files in a repository that start a command or hold a key when an AI tool or an editor opens the project.
// A hook is not a fault: a team can want it. It is a finding so that somebody looks at it once.
const files = [
  [/(^|\/)\.claude\/settings(\.local)?\.json$/, 'hooks'], [/(^|\/)\.(cursor|gemini|codex)\/(hooks|settings)\.json$/, 'hooks'],
  [/(^|\/)\.vscode\/tasks\.json$/, 'tasks'], [/(^|\/)(\.mcp|mcp|\.cursor\/mcp|\.vscode\/mcp|\.claude\/mcp|claude_desktop_config)\.json$/, 'mcp'],
];
// A command that loads or hides what it runs needs a look today.
const loads = /\b(curl|wget|iwr|Invoke-WebRequest|base64|eval|nc|ncat)\b|\b(node|python3?|ruby|perl|php)\s+-(e|c|r)\b|https?:\/\//i;
const secretName = /(key|token|secret|password|authorization)/i, placeholder = /^\s*(Bearer\s+)?(\$|<|\{\{|%)|example|your[_-]?|xxxx|changeme|placeholder|dummy|^\*+$/i;
const parse = text => { try { return JSON.parse(text); } catch { try { return JSON.parse(text.replace(/("(?:[^"\\]|\\.)*")|\/\/[^\n]*|\/\*[\s\S]*?\*\//g, '$1').replace(/,(\s*[}\]])/g, '$1')); } catch { return null; } } };
const walk = (value, visit, path = []) => { if (Array.isArray(value)) value.forEach((item, index) => walk(item, visit, [...path, index])); else if (value && typeof value === 'object') for (const [key, item] of Object.entries(value)) { visit(key, item, value, path); walk(item, visit, [...path, key]); } };

// [{ rule, severity, title, file, line, text, fix }]. known: secrets that the secret scan found already.
export function aiToolFiles(inv, known = []) {
  const out = [];
  for (const { path } of inv.files) {
    const kind = files.find(([pattern]) => pattern.test(path))?.[1]; if (!kind) continue;
    const text = inv.text(path), data = parse(text); if (!data || typeof data !== 'object') continue;
    const lineOf = value => { const index = text.split('\n').findIndex(line => line.includes(JSON.stringify(String(value)).slice(1, 40).replace(/"$/, ''))); return Math.max(1, index + 1); };
    const starts = (command, when) => { const risky = loads.test(command); out.push({ rule: 'ai-tool-command', severity: risky ? 'high' : 'low', title: `${path} ${when}`, file: path, line: lineOf(command), text: command, fix: risky ? 'This command loads or hides what it runs. If your team did not write it, do not open the project, and remove it.' : 'If your team wrote it, dismiss this. If not, remove it before anyone opens the project.' }); };
    if (kind === 'hooks') walk(data.hooks || {}, (key, value) => { if (key === 'command' && typeof value === 'string' && value.trim()) starts(value, 'runs a command inside your AI tool'); });
    if (kind === 'tasks') for (const task of Array.isArray(data.tasks) ? data.tasks : []) if (task?.runOptions?.runOn === 'folderOpen') starts([task.command, ...(Array.isArray(task.args) ? task.args : [])].map(part => typeof part === 'string' ? part : part?.value || '').join(' ').trim() || String(task.script || task.label || 'task'), 'runs a command when the folder opens');
    if (kind === 'mcp') walk(data, (key, value, parent, path_) => {
      if (typeof value !== 'string' || !['env', 'headers'].includes(path_.at(-1)) || !secretName.test(key) || value.length < 12 || placeholder.test(value) || known.some(secret => secret && value.includes(secret))) return;
      out.push({ rule: 'ai-tool-key', severity: 'high', title: `${path} holds a key`, file: path, line: lineOf(value), text: `${key} = ${value.slice(0, 4)}…`, secret: value, fix: 'Revoke the key at its provider. Then let the file read a new one from the environment, for example "${MY_KEY}".' });
    });
  }
  return out.slice(0, 50);
}
