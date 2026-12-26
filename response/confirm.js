// What the checks see becomes public only as the owner wants it: at once with the words "not confirmed", or after a yes.
// A person answers with the same approval requests that agents use, so the question also reaches the phone.
import { withIncidents } from '../monitors/probe.js';

const open = (name, detail) => [`Is ${name} really broken?`, `The status page says that our checks see a problem, and that nobody has confirmed it.\n\n${detail}\n\nApprove: the page says that you confirmed it. Deny: it becomes a false alarm, and does not count.`];
const hidden = (name, detail) => [`Tell people that ${name} is broken?`, `Our checks see a problem. The status page does not show it yet.\n\n${detail}\n\nApprove: the page shows an incident. Deny: it stays private until the checks pass again.`];

export class Confirm {
  constructor({ store, asks, records, runtime, now = Date.now }) {
    Object.assign(this, { store, asks, records, runtime, now }); this.running = false; this.last = 0;
    store.data.postAsks ||= {}; store.data.postAnswers ||= {};
  }
  // Everything that waits for a person now, by its key.
  async questions() {
    const made = new Map(), add = (key, [title, detail]) => made.set(key, { title: title.slice(0, 200), detail });
    const local = await withIncidents(manager => manager.questions());
    for (const [key, one] of Object.entries(local)) add('local:' + key, (one.waiting ? hidden : open)(one.name, one.detail));
    for (const record of this.records.list()) {
      if (record.recordType !== 'incident' || record.state !== 'active') continue;
      if (record.unconfirmed) add('record:' + record.id, open((record.affected || []).join(', '), record.title));
      if (record.nextUpdate && Date.parse(record.nextUpdate) <= this.now()) add(`late:${record.id}:${record.nextUpdate}`, [`An update is late: ${record.title}`, 'The status page promised news by now. Write the news in the note and approve. The page then shows it. Deny: do nothing.']);
    }
    for (const [id, state] of Object.entries(this.store.data.workerState?.monitors || {})) {
      if (!state.waiting || this.store.data.postAnswers[id]) continue;
      add('worker:' + id, hidden(this.runtime.monitors.find(m => m.id === id)?.site.name || id, state.placesText || ''));
    }
    return made;
  }
  remember(key, value) {
    return this.store.exclusive(() => { if (value === undefined) delete this.store.data.postAsks[key]; else this.store.data.postAsks[key] = value; this.store.save(); });
  }
  async tick() {
    if (this.running || this.now() - this.last < 2000) return;
    this.running = true; this.last = this.now();
    try {
      const questions = await this.questions();
      for (const [key, question] of questions) {
        const known = this.store.data.postAsks[key];
        if (!known) {
          const ask = await this.asks.create({ ...question, agent: 'Status page', kind: 'approval', expiresIn: 86400 }, { id: 'cstate-posts', scopes: ['agent'] });
          await this.remember(key, ask.id); continue;
        }
        const ask = this.asks.data.find(entry => entry.id === known);
        if (['approved', 'denied'].includes(ask?.state)) {
          // A failure here leaves the answer as it is, so the next look tries again.
          await this.act(key, ask.state === 'approved', ask); await this.remember(key, 'done');
        // Nobody answered in time, and the question is still open. The next look asks again.
        } else if (known !== 'done' && (!ask || ['expired', 'withdrawn'].includes(ask.state))) await this.remember(key, undefined);
      }
      for (const [key, id] of Object.entries(this.store.data.postAsks)) if (!questions.has(key)) { await this.asks.withdraw([id]); await this.remember(key, undefined); }
    } finally { this.running = false; }
  }
  async act(key, yes, ask) {
    const at = key.indexOf(':'), kind = key.slice(0, at), rest = key.slice(at + 1), now = new Date(this.now()).toISOString();
    if (kind === 'local') return withIncidents(manager => manager.decide(rest, yes));
    if (kind === 'worker') return this.store.exclusive(() => {
      this.store.data.postAnswers[rest] = yes ? 'yes' : 'no';
      // A new check at once. The page gets the post when that check fails too.
      const state = this.store.data.workerState?.monitors[rest]; if (yes && state) state.soon = true;
      this.store.save();
    });
    if (kind === 'record') return this.write(rest, yes ? { unconfirmed: false, confirmedAt: now } : { unconfirmed: false, falseAlarm: true, state: 'completed' }, ask);
    const id = rest.split(':')[0], note = (ask.note || '').trim();
    if (yes && note) return this.write(id, { nextUpdate: null, body: `${note}\n\n{{< track "${now}" >}}\n\n${this.records.get(id).body}` }, ask);
  }
  write(id, change, ask) { return this.records.write(change, { id, expectedRevision: this.records.get(id).revision, requestKey: 'ask:' + ask.id, fingerprint: ask.id }); }
}
