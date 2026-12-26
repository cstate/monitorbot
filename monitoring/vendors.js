// The large services that software depends on. Our own check stands next to the page of the vendor: we saw it at 14:02, they posted at 14:41.
import { randomUUID } from 'node:crypto';
import { ApiError, requireValue } from '../api/errors.js';
import { parseUpstream } from './upstreams.js';

// Id, name, status page, the address of our check, and the answer that means "it works". 401 is right for an API that wants a key.
const vendors = [
  ['atlassian', 'Atlassian', 'https://status.atlassian.com', 'https://www.atlassian.com/robots.txt', 200],
  ['bitbucket', 'Bitbucket', 'https://bitbucket.status.atlassian.com', 'https://bitbucket.org/robots.txt', 200],
  ['bunny', 'bunny.net', 'https://status.bunny.net', 'https://bunny.net/robots.txt', 200],
  ['circleci', 'CircleCI', 'https://status.circleci.com', 'https://circleci.com/robots.txt', 200],
  ['claude', 'Claude', 'https://status.claude.com', 'https://api.anthropic.com/v1/models', 401],
  ['cloudflare', 'Cloudflare', 'https://www.cloudflarestatus.com', 'https://www.cloudflare.com/cdn-cgi/trace', 200],
  ['digitalocean', 'DigitalOcean', 'https://status.digitalocean.com', 'https://api.digitalocean.com/v2/account', 401],
  ['discord', 'Discord', 'https://discordstatus.com', 'https://discord.com/api/v10/gateway', 200],
  ['dropbox', 'Dropbox', 'https://status.dropbox.com', 'https://www.dropbox.com/robots.txt', 200],
  ['figma', 'Figma', 'https://status.figma.com', 'https://www.figma.com/robots.txt', 200],
  ['fly', 'Fly.io', 'https://status.flyio.net', 'https://fly.io/robots.txt', 200],
  ['github', 'GitHub', 'https://www.githubstatus.com', 'https://github.com/robots.txt', 200],
  ['linear', 'Linear', 'https://linearstatus.com', 'https://linear.app/robots.txt', 200],
  ['mailgun', 'Mailgun', 'https://status.mailgun.com', 'https://api.mailgun.net/v3/domains', 401],
  ['mongodb', 'MongoDB', 'https://status.mongodb.com', 'https://www.mongodb.com/robots.txt', 200],
  ['netlify', 'Netlify', 'https://www.netlifystatus.com', 'https://www.netlify.com/robots.txt', 200],
  ['notion', 'Notion', 'https://www.notion-status.com', 'https://www.notion.so/robots.txt', 200],
  ['npm', 'npm', 'https://status.npmjs.org', 'https://registry.npmjs.org/-/ping', 200],
  ['openai', 'OpenAI', 'https://status.openai.com', 'https://api.openai.com/v1/models', 401],
  ['render', 'Render', 'https://status.render.com', 'https://render.com/robots.txt', 200],
  ['resend', 'Resend', 'https://resend-status.com', 'https://api.resend.com/domains', 401],
  ['sentry', 'Sentry', 'https://status.sentry.io', 'https://sentry.io/robots.txt', 200],
  ['shopify', 'Shopify', 'https://www.shopifystatus.com', 'https://www.shopify.com/robots.txt', 200],
  ['supabase', 'Supabase', 'https://status.supabase.com', 'https://supabase.com/robots.txt', 200],
  ['twilio', 'Twilio', 'https://status.twilio.com', 'https://api.twilio.com/', 200],
  ['vercel', 'Vercel', 'https://www.vercel-status.com', 'https://vercel.com/robots.txt', 200],
  ['zoom', 'Zoom', 'https://www.zoomstatus.com', 'https://zoom.us/robots.txt', 200],
];
const POLL = 120000, HOUR = 3600000, KEEP = 2000;
const checkId = id => 'vendor-' + id, clock = at => String(at).slice(11, 16) + ' UTC';

export class Vendors {
  constructor({ store, upstreams, runtime, now = Date.now }) {
    Object.assign(this, { store, upstreams, runtime, now }); this.running = false; this.nextPoll = 0; this.nextLook = 0;
    store.data.vendors ||= {}; store.data.vendorOutages ||= [];
  }
  get mine() { return this.store.data.vendors; }
  at() { return new Date(this.now()).toISOString(); }
  save(change) {
    return this.store.exclusive(() => {
      const before = structuredClone({ vendors: this.store.data.vendors, vendorOutages: this.store.data.vendorOutages, upstreams: this.store.data.upstreams });
      try { const made = change(); this.store.save(); return made; } catch (error) { Object.assign(this.store.data, before); throw error; }
    });
  }
  list() {
    return { ready: vendors.map(([id, name, page, check]) => ({ id, name, page, check })),
      watched: Object.values(this.mine).map(one => ({ ...one, status: this.store.data.upstreams[one.id]?.status || 'unknown', ok: this.last(one.id)?.ok ?? null, outage: this.open(one.id) || null })) };
  }
  // The newest word of our own check, and since when it says so.
  last(id) {
    const samples = this.store.data.samples[checkId(id)] || [], ok = samples.at(-1)?.ok; if (ok === undefined) return null;
    let first = samples.length - 1; while (first > 0 && samples[first - 1].ok === ok) first--;
    // One bad answer is not an outage.
    return { ok: ok || first === samples.length - 1, at: samples[first].at };
  }
  open(id) { return this.store.data.vendorOutages.find(one => one.vendor === id && !one.endedAt); }
  async add(input, principal) {
    const id = String(input.id ?? ''), ready = vendors.find(vendor => vendor[0] === id); let [, name, page, check, expect] = ready || [];
    if (!ready) {
      // Another vendor works too when its page speaks the same language as Statuspage.
      requireValue(typeof input.name === 'string' && input.page, `There is no ready source "${id}". Give its name and its status page.`, 404);
      requireValue(/^[a-z0-9][a-z0-9-]{0,60}$/.test(id), 'The id is a slug.');
      name = input.name.trim().slice(0, 100); page = String(input.page).replace(/\/+$/, ''); check = null; expect = 200;
    }
    requireValue(!this.upstreams.sources.some(source => source.id === id), `The server reads "${id}" as an upstream source already.`, 409);
    const short = (key, max) => { const one = input[key]; requireValue(!one || typeof one === 'string' && one.length <= max, `${key} is a text of up to ${max} characters.`); return one || null; };
    const affected = input.affected ?? [], own = input.check ?? check;
    requireValue(Array.isArray(affected) && affected.length <= 100 && affected.every(entry => typeof entry === 'string'), 'affected is a list of your components.');
    const one = { id, name, page, component: short('component', 200), affected, works: short('works', 1000), broken: short('broken', 1000), public: input.public === true, check: own || null, addedAt: this.at() };
    // Reads the page first, so a wrong name of a component shows now.
    const { seen } = await this.read(one);
    if (own) {
      const monitor = { id: checkId(id), type: 'http', name: `${name} (our check)`, url: own, method: 'GET', interval: 120000, timeout: 10000, publish: 'never', expectStatus: own === check ? expect : input.expectStatus || 200 };
      if (this.store.data.monitorArchives?.[monitor.id]) { await this.runtime.restore(monitor.id); await this.runtime.setEnabled(monitor.id, true); }
      else await this.runtime.addMonitors([monitor], principal);
    }
    await this.save(() => { requireValue(Object.keys(this.mine).length < 100, 'A server watches up to 100 vendors.'); this.mine[id] = one; });
    await this.upstreams.ingest(seen);
    return one;
  }
  async remove(id) {
    requireValue(Object.hasOwn(this.mine, id), 'You do not watch this vendor.', 404);
    if (this.runtime.monitors.some(monitor => monitor.id === checkId(id))) await this.runtime.archive(checkId(id));
    const shown = this.mine[id].public;
    await this.save(() => { delete this.mine[id]; delete this.store.data.upstreams[id]; const open = this.open(id); if (open) open.endedAt = this.at(); });
    if (shown) await this.upstreams.publish();
    return { id, removed: true };
  }
  // The state on the page of the vendor, and its open incidents: { at, posted, title }.
  async read(one) {
    const { component } = one, source = { id: one.id, name: one.name, url: one.page + '/api/v2/summary.json', publicURL: one.page, kind: 'statuspage', label: 'vendor', component, whole: !component, public: one.public, maxAgeSeconds: 172800 };
    const body = await this.upstreams.readSource(source), data = JSON.parse(body), named = part => part.name === component;
    if (component && !data.components?.some(named)) throw new ApiError(400, `${one.name} has no component "${component}". Some of them: ${(data.components || []).map(part => part.name).slice(0, 20).join(', ')}`);
    const posts = (data.incidents || []).filter(post => !['resolved', 'postmortem'].includes(post.status) && (!component || (post.components || []).some(named)))
      .map(post => ({ at: post.started_at || post.created_at, posted: post.created_at, title: String(post.name).slice(0, 300) }));
    return { seen: parseUpstream(source, body, { now: this.now() }), posts };
  }
  // Puts the two views next to each other. Answers if the public page changes.
  compare(one, theirs, posts) {
    const ours = this.last(one.id), down = ours?.ok === false;
    // The page of a large vendor almost always reports something. Without a component, only a big problem counts.
    const bad = one.component ? ['disrupted', 'down'].includes(theirs) : theirs === 'down';
    let open = this.open(one.id);
    if (!open) {
      if (!down && !bad) return false;
      open = { id: randomUUID(), vendor: one.id, name: one.name, seenAt: null, postedAt: null, title: null, endedAt: null };
      this.store.data.vendorOutages = [...this.store.data.vendorOutages, open].slice(-KEEP);
    }
    const before = JSON.stringify(open);
    if (down) open.seenAt ||= new Date(ours.at).toISOString();
    if (!open.postedAt) {
      // A post that is hours older than the problem is about something else.
      const from = open.seenAt ? Date.parse(open.seenAt) - 2 * HOUR : this.now() - 24 * HOUR;
      // Their newest post is first. When we saw it before them, the first post since then is the one.
      const post = posts?.filter(entry => Date.parse(entry.posted) >= from).at(open.seenAt ? -1 : 0);
      if (post && (bad || down)) Object.assign(open, { postedAt: post.posted, title: post.title }); else if (bad) open.postedAt = this.at();
    }
    if (!down && !bad) open.endedAt = this.at();
    return before !== JSON.stringify(open);
  }
  async tick() {
    if (this.running || this.now() < this.nextLook || !Object.keys(this.mine).length) return;
    this.running = true; this.nextLook = this.now() + 5000;
    try {
      const poll = this.now() >= this.nextPoll; if (poll) this.nextPoll = this.now() + POLL;
      let publish = false;
      for (const one of Object.values(this.mine)) {
        const old = this.store.data.upstreams[one.id]?.status; let read = null;
        // The page of the vendor can be down with the vendor. The last word stays, with its time.
        if (poll) read = await this.read(one).catch(error => { console.error(`The status page of ${one.name} did not answer: ${error.message}`); return null; });
        // A person can remove the vendor while its page loads.
        if (!Object.hasOwn(this.mine, one.id)) continue;
        if (read) await this.upstreams.ingest(read.seen);
        const theirs = read ? read.seen.status : old, before = JSON.stringify(this.store.data.vendorOutages), changed = this.compare(one, theirs, read?.posts);
        if (before !== JSON.stringify(this.store.data.vendorOutages)) await this.save(() => {});
        const stale = this.now() - (this.store.data.vendorsPublishedAt || 0) > 24 * HOUR;
        publish ||= one.public && (changed || theirs !== old || stale && poll);
      }
      if (publish) { await this.upstreams.publish(); await this.save(() => { this.store.data.vendorsPublishedAt = this.now(); }); }
    } finally { this.running = false; }
  }
  // The text of an incident, ready to look at. It publishes nothing.
  draft(id) {
    requireValue(Object.hasOwn(this.mine, id), 'You do not watch this vendor.', 404);
    const { name, page, affected, works, broken } = this.mine[id], { seenAt, postedAt } = this.open(id) || {};
    const times = seenAt ? `We saw it at ${clock(seenAt)}. ${postedAt ? `They posted at ${clock(postedAt)}.` : 'They have not posted about it yet.'}` : postedAt ? `They posted about it at ${clock(postedAt)}.` : null;
    return { title: affected.length ? `${affected.join(', ')}: our provider ${name} has a problem` : `Our provider ${name} has a problem`,
      body: [`Our provider ${name} has a problem.`, times, `Their status page: ${page}`].filter(Boolean).join('\n\n'), severity: 'disrupted', affected, works, broken, ...(seenAt ? { impactStart: seenAt } : {}) };
  }
  // The outages that began in one month, 2026-12, also as a table for a spreadsheet.
  outages(month) {
    requireValue(!month || /^\d{4}-(0[1-9]|1[0-2])$/.test(month), 'month is a year and a month, such as 2026-12.');
    const first = one => !one.seenAt || one.postedAt && Date.parse(one.postedAt) < Date.parse(one.seenAt) ? String(one.postedAt) : one.seenAt;
    const outages = this.store.data.vendorOutages.filter(one => first(one).startsWith(month)).map(one => ({ ...one, minutes: Math.round(((one.endedAt ? Date.parse(one.endedAt) : this.now()) - Date.parse(first(one))) / 60000) }));
    // A name that starts like a formula must not run in a spreadsheet.
    const cell = value => { const text = String(value ?? ''); return `"${(/^[=+@-]/.test(text) ? "'" + text : text).replaceAll('"', '""')}"`; };
    const rows = outages.map(one => ['name', 'seenAt', 'postedAt', 'endedAt', 'minutes', 'title'].map(key => cell(one[key])).join(',') + '\n');
    return { month, outages, csv: 'Vendor,We saw it (UTC),They posted (UTC),Ended (UTC),Minutes,What they wrote\n' + rows.join('') };
  }
}
