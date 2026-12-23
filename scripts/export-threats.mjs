// Writes the threat catalogue for the public page on cstate.app. Run it after each change of security/threat-guide.js:
//   node scripts/export-threats.mjs ../cstate-web/src/data/ai-threats.json
// The page is for people without cState. A sentence that needs cState stays out, and a step that only works in cState has `web: false`.
import { writeFile } from 'node:fs/promises';
import { deviceKinds, groups, proofs, reviewed, threats } from '../security/threat-guide.js';

const target = process.argv[2];
if (!target) { console.error('Name the file to write, for example ../cstate-web/src/data/ai-threats.json'); process.exit(1); }

// Sentences end with a full stop, a question mark or an exclamation mark before a space and a capital letter.
const own = /cState|\bfindings?\b|\bdismiss\b/i;
const plain = text => String(text || '').split(/(?<=[.?!])\s+(?=[A-Z“]|cState)/).filter(sentence => !own.test(sentence)).join(' ');
const step = s => ({ id: s.id, title: s.web?.title || s.title, minutes: s.minutes, stops: s.web?.stops || plain(s.stops), how: s.web?.how || plain(s.how), ...(s.commands?.length ? { commands: s.commands } : {}), ...(s.after ? { after: true } : {}) });

const out = {
  reviewed,
  groups,
  threats: threats.map(t => ({ id: t.id, group: t.group, icon: t.icon, title: t.title, happens: plain(t.happens), proof: proofs[t.proof], steps: t.steps.filter(s => s.web !== false).map(step), avoid: t.avoid.map(plain).filter(Boolean), sources: t.sources })),
  devices: deviceKinds.filter(d => d.id !== 'other').map(({ id, name, lane, advice, stops, leave }) => ({ id, name, lane, advice, stops, leave: !!leave })),
};

const problems = [];
for (const t of out.threats) {
  if (!t.steps.some(s => !s.after)) problems.push(`${t.id}: no step is left`);
  if (!t.sources.length) problems.push(`${t.id}: no source`);
  for (const s of t.steps) { if (own.test(s.title)) problems.push(`${t.id}/${s.id}: the title needs cState: ${s.title}`); if (!s.how) problems.push(`${t.id}/${s.id}: no text is left`); }
}
if (problems.length) { console.error(problems.join('\n')); process.exit(1); }
await writeFile(target, JSON.stringify(out, null, 2) + '\n');
console.log(`Wrote ${out.threats.length} threats and ${out.devices.length} kinds of devices to ${target}`);
