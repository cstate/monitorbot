import { ApiError, requireValue } from './errors.js';
import { groups, validateMonitor, metadataTarget, targetOf } from '../monitoring/catalog.js';
import { MonitorMetrics } from '../monitoring/metrics.js';
import { Heartbeats } from '../monitoring/heartbeats.js';
import { randomBytes, randomUUID } from 'node:crypto';
import { redactDefinition, preserveRedactions, dropSecrets } from '../monitoring/diagnostics.js';
import { assertMonitorEnv, envNames } from '../monitoring/env-names.js';
import { allowed } from './access.js';
import { mapLimit } from '../security/util.js';
import { toolChanges } from '../monitors/mcpTools.js';

// A check whose result could not be published runs again after this time, also when its interval is longer.
const publishRetry = 5 * 60000;

export class MonitorRuntime {
  constructor({ config, checks, store, events, oncall, alerts, hasOpenLocalCycle = () => false, checkEnv = [] }) {
    Object.assign(this, { config, checks, store, events, oncall, alerts, hasOpenLocalCycle, checkEnv });
    this.running = false;
    this.lastRun = null;
    this.monitors = [];
    this.metrics = new MonitorMetrics({ store, maxGap: id => this.maxGap(id) });
    this.heartbeats = new Heartbeats({ store });
    this.lastChecked = new Map();
    for (const [type, group, key] of groups) {
      (config[group]?.[key] || []).forEach((site, index) => {
        const id = site.id || `${type}-${index + 1}`;
        requireValue(typeof id === 'string' && /^[a-z0-9][a-z0-9-]{0,79}$/.test(id) && !this.monitors.some(m => m.id === id), 'Monitor ids must be unique slugs.');
        if (!(store.data.excludedMonitorIds || []).includes(id)) this.monitors.push({ id, type, site: { ...site, id, ...(store.data.monitorOverrides?.[id] || {}) } });
      });
    }
    for (const input of [...(config.monitors || []), ...(store.data.managedMonitors || [])]) {
      const site = validateMonitor(input);
      requireValue(!this.monitors.some(m => m.id === site.id), 'Monitor ids must be unique slugs.');
      if (!(store.data.excludedMonitorIds || []).includes(site.id)) this.monitors.push({ id: site.id, type: site.type, site: { ...site, ...(store.data.monitorOverrides?.[site.id] || {}) } });
    }
  }
  find(id) { const monitor = this.monitors.find(m => m.id === id); requireValue(monitor, 'Monitor not found.', 404); return monitor; }
  definition(id, { includeSecrets = false } = {}) {
    const monitor = this.find(id), site = { ...monitor.site, id, type: monitor.type === 'port' ? 'tcp' : monitor.type };
    return includeSecrets ? structuredClone(site) : redactDefinition(site);
  }
  export({ includeSecrets = false } = {}) { return { schemaVersion: 1, monitors: this.monitors.map(m => this.definition(m.id, { includeSecrets })),
    archived: Object.values(this.store.data.monitorArchives || {}).map(m => ({ id: m.id, name: m.site.name, type: m.type, archivedAt: m.archivedAt })) }; }
  async registryChange(action) {
    return this.store.exclusive(() => {
      requireValue(!this.running, 'Wait for the current monitor run before editing or archiving a monitor.', 409);
      const before = this.store.data, monitors = this.monitors;
      this.store.data = { ...before, managedMonitors: structuredClone(before.managedMonitors || []), monitorOverrides: structuredClone(before.monitorOverrides || {}),
        monitorArchives: structuredClone(before.monitorArchives || {}), excludedMonitorIds: [...(before.excludedMonitorIds || [])], paused: [...before.paused] };
      this.monitors = monitors.map(m => ({ ...m, site: structuredClone(m.site) }));
      try { const result = action(); this.store.save(); return result; } catch (error) { this.store.data = before; this.monitors = monitors; throw error; }
    });
  }
  // Without a principal the caller is MonitorBot itself. An admin may do anything.
  // Any other principal uses only what it can see. A stored secret stays only while the target and the method stay,
  // and the request names no link-local or metadata address and turns on no body capture. Returns the paths of the secrets left out.
  guard(site, principal, { previous, given } = {}) {
    if (!principal || typeof principal !== 'object' || allowed(principal, 'admin')) return [];
    const method = value => (value?.method || 'GET').toUpperCase(), moved = !previous || targetOf(site) !== targetOf(previous) || method(site) !== method(previous);
    const dropped = previous && moved ? dropSecrets(site, given, previous) : [];
    if (moved) requireValue(!metadataTarget(site), 'Only an owner account can check a link-local or cloud metadata address.', 403);
    requireValue(site.diagnostics?.body !== true || previous?.diagnostics?.body === true && !moved, 'Only an owner account can keep response bodies. Turn body capture off, or ask an owner.', 403);
    const kept = previous && !moved ? envNames(previous) : [], stored = [...this.monitors, ...Object.values(this.store.data.monitorArchives || {})];
    assertMonitorEnv(envNames(site).filter(name => !kept.includes(name)), { method: method(site), list: this.checkEnv, inUse: new Set(stored.flatMap(m => envNames(m.site))) });
    return dropped;
  }
  async update(id, changes, principal) {
    requireValue(changes && typeof changes === 'object' && !Array.isArray(changes), 'Supply monitor changes.');
    return this.registryChange(() => {
      const monitor = this.find(id), type = monitor.type === 'port' ? 'tcp' : monitor.type;
      this.assertNoPreparedWorkerResult(id);
      requireValue(!changes.id || changes.id === id, 'Monitor id cannot change; clone it instead.');
      requireValue(!changes.type || changes.type === type, 'Monitor type cannot change; clone it instead.');
      const next = validateMonitor({ ...monitor.site, ...preserveRedactions(changes, monitor.site), id, type });this.validateWorkers?.(next);
      const dropped = this.guard(next, principal, { previous: monitor.site, given: changes });
      if (!!monitor.site.workers?.length !== !!next.workers?.length) {
        const remote = this.store.data.workerState?.monitors[id];
        requireValue(!remote?.recordId || this.store.data.records[remote.recordId]?.state !== 'active',
          'Finish the current remote incident before switching between worker and local checks. Recover the monitor or resolve its incident, then retry.', 409);
        requireValue(!this.hasOpenLocalCycle(monitor),
          'Recover the current local monitoring cycle before switching to workers, then retry.', 409);
        if (remote) {
          const workerState = this.store.data.workerState;
          this.store.data.workerState = { ...workerState, monitors: { ...workerState.monitors } };
          delete this.store.data.workerState.monitors[id];
        }
      }
      monitor.site = next;
      const managed = this.store.data.managedMonitors.findIndex(m => m.id === id);
      if (managed >= 0) this.store.data.managedMonitors[managed] = next;
      else this.store.data.monitorOverrides[id] = next;
      if (changes.enabled !== undefined) { this.store.data.paused = this.store.data.paused.filter(value => value !== id); if (!next.enabled) this.store.data.paused.push(id); }
      return { monitor: this.definition(id), ...(dropped.length ? { dropped } : {}) };
    });
  }
  // A clone keeps the target and the method, so it keeps the secrets as well. Moving it later drops them (see guard).
  async clone(id, input) {
    requireValue(input && input.id && !this.monitors.some(m => m.id === input.id) && !this.store.data.monitorArchives?.[input.id], 'Choose an unused clone id.');
    const site = this.definition(id, { includeSecrets: true });
    const clone = { ...site, id: input.id, name: input.name || site.name + ' copy', enabled: false };
    if (site.type === 'heartbeat') clone.secret = randomBytes(32).toString('base64url');
    return this.addMonitors([clone]);
  }
  async archive(id) {
    return this.registryChange(() => {
      const monitor = this.find(id);
      this.assertNoPreparedWorkerResult(id);
      this.store.data.monitorArchives[id] = { ...monitor, archivedAt: new Date().toISOString() };
      this.store.data.excludedMonitorIds = [...new Set([...this.store.data.excludedMonitorIds, id])];
      this.store.data.managedMonitors = this.store.data.managedMonitors.filter(m => m.id !== id);
      this.store.data.paused = this.store.data.paused.filter(value => value !== id);
      this.monitors = this.monitors.filter(m => m.id !== id);
      return { id, archived: true, historyRetained: true, incidentsUnchanged: true };
    });
  }
  assertNoPreparedWorkerResult(id) {
    requireValue(!Object.values(this.store.data.workerState?.jobs || {}).some(job => job.monitorId === id && job.status === 'prepared'),
      'Wait for the prepared worker result to finish publishing before editing or archiving this monitor.', 409);
  }
  async restore(id) {
    return this.registryChange(() => {
      const monitor = this.store.data.monitorArchives[id]; requireValue(monitor && !this.monitors.some(m => m.id === id), 'Archived monitor not found.', 404);
      const site = validateMonitor({ ...monitor.site, id, type: monitor.type === 'port' ? 'tcp' : monitor.type, enabled: false });
      this.store.data.excludedMonitorIds = this.store.data.excludedMonitorIds.filter(value => value !== id);
      this.store.data.monitorOverrides[id] = site;
      // Persist a managed definition as well when the original came from an import.
      const configured = groups.some(([type, group, key]) => (this.config[group]?.[key] || []).some((m,index) => (m.id || `${type}-${index+1}`) === id)) || (this.config.monitors || []).some(m => m.id === id);
      if (!configured) this.store.data.managedMonitors.push(site);
      this.monitors.push({ id, type: site.type, site }); delete this.store.data.monitorArchives[id];
      if (!this.store.data.paused.includes(id)) this.store.data.paused.push(id);
      return { monitor: this.definition(id), restored: true, paused: true };
    });
  }
  async addMonitors(inputs, principal) {
    requireValue(Array.isArray(inputs) && inputs.length > 0 && inputs.length <= 1000, 'Supply 1–1000 monitors.');
    const sites = inputs.map(validateMonitor);for(const site of sites){
      // A new monitor asks before it tells the world. The owner can choose another way.
      site.publish ??= 'ask';this.validateWorkers?.(site);if(!this.monitors.some(m=>m.id===site.id)&&!this.store.data.monitorArchives?.[site.id])this.guard(site,principal);}
    requireValue(new Set(sites.map(s=>s.id)).size === sites.length, 'Duplicate monitor ids.');
    const added=sites.filter(s=>!this.monitors.some(m=>m.id===s.id) && !this.store.data.monitorArchives?.[s.id]);
    await this.store.exclusive(() => {
      const previous=this.store.data.managedMonitors;
      this.store.data.managedMonitors = [...(previous || []),...added];
      try{this.store.save();}catch(error){this.store.data.managedMonitors=previous;throw error;}
      this.monitors.push(...added.map(site=>({id:site.id,type:site.type,site})));
    });
    return {added:added.map(s=>s.id),skipped:sites.filter(s=>!added.includes(s)).map(s=>s.id)};
  }
  async setEnabled(id, enabled) {
    const monitor=this.monitors.find(m=>m.id===id);
    requireValue(monitor,'Monitor not found.',404);
    return this.store.exclusive(()=>{
      const previous=structuredClone({site:monitor.site,managed:this.store.data.managedMonitors,paused:this.store.data.paused,overrides:this.store.data.monitorOverrides});
      monitor.site.enabled=enabled;
      const managed=(this.store.data.managedMonitors || []).find(m=>m.id===id);
      if (managed) managed.enabled=enabled;
      else this.store.data.monitorOverrides={...(this.store.data.monitorOverrides || {}),[id]:{...monitor.site}};
      this.store.data.paused=this.store.data.paused.filter(value=>value!==id);
      if (!enabled) this.store.data.paused.push(id);
      try{this.store.save();}catch(error){monitor.site=previous.site;this.store.data.managedMonitors=previous.managed;this.store.data.paused=previous.paused;this.store.data.monitorOverrides=previous.overrides;throw error;}return {id,enabled};
    });
  }
  list() { return this.monitors.map(({ id, type, site }) => ({ id, type, name: site.name,
    interval: site.interval || this.config.checkInterval,workers:site.workers || [],unknown:!!site.workers?.length&&(!this.store.data.samples[id]?.length||Date.now()-this.store.data.samples[id].at(-1).at>Math.max(60000,2*(site.interval || this.config.checkInterval || 30000))), publish: site.publish || this.config.publish || 'auto', paused: site.enabled===false || this.store.data.paused.includes(id),
    last: this.store.data.samples[id]?.at(-1) || null })); }
  async pause(id, paused) {
    requireValue(this.monitors.some(m => m.id === id), 'Monitor not found.', 404);
    return this.store.exclusive(() => {
      const previous = this.store.data.paused;
      this.store.data.paused = previous.filter(value => value !== id);
      if (paused) this.store.data.paused.push(id);
      try { this.store.save(); }
      catch (error) { this.store.data.paused = previous; throw error; }
      return { id, paused };
    });
  }
  interval(monitor) { return monitor?.site.interval || this.config.checkInterval || 0; }
  // Two results further apart than this say nothing about the time between them.
  maxGap(id) { return Math.max(3600000, 2 * this.interval(this.monitors.find(m => m.id === id))); }
  async acceptResult(monitor,value,{remote=false,recordEvents=true}={}){
    const id=monitor.id;if(typeof value?.ok!=='boolean')return;
    if(remote&&(this.store.data.samples[id] || []).some(s=>s.assignmentId===value.assignmentId)){await this.oncall?.result(monitor,value);return;}
    await this.store.exclusive(async()=>{
              const previousSamples=this.store.data.samples[id],previousEvents=this.store.data.events,previousMessages=this.store.data.subscriberMessages,previousTokens=this.store.data.subscriberTokens;let queued=false;
              const previous=previousSamples?.at(-1);this.store.data.events=[...previousEvents];
              try{
                this.metrics.append(id, value, monitor.site.diagnostics,remote?{at:value.at,workerId:value.workerId,location:value.location,assignmentId:value.assignmentId,maxGapMs:Math.max(60000,2*(monitor.site.interval || this.config.checkInterval || 30000))}:{});
                if(previous?.ok!==value.ok && (previous || !value.ok)&&(queued=true))await this.events?.enqueue('monitor.state.changed',{
                  id,name:monitor.site.name,ok:value.ok,title:`${monitor.site.name}: ${value.ok?'recovered':'check failed'}`});
                for(const publication of recordEvents?value.publications || []:[]) {queued=true;await this.events?.enqueue('record.published',{...publication,automated:true});}
                if(queued)this.store.save();else this.store.saveSamples();
              }catch(error){
                if(previousSamples)this.store.data.samples[id]=previousSamples;else delete this.store.data.samples[id];
                this.store.data.events=previousEvents;this.store.data.subscriberMessages=previousMessages;this.store.data.subscriberTokens=previousTokens;throw error;
              }
            });
    if(value.ok&&value.tools)await this.watchTools(monitor,value.tools).catch(error=>console.error(`[${id}] The change of the tools was not sent: ${error.message}`));
    if(!value.ok&&this.quiet(monitor))return;
    await this.oncall?.result(monitor,value);
  }
  // An MCP server that suddenly gives other tools can be an attack. It still works, so people get an alert and no incident.
  async watchTools(monitor,tools){
    const {id,site}=monitor,known=this.store.data.mcpTools?.[id],same=known?.url===site.url,changes=same?toolChanges(known.tools,tools):'';
    if(same&&!changes)return;
    // Without a stored list there is nothing to compare: the first list counts as good.
    if(changes)await this.alerts?.send({title:`${site.name.slice(0,150)}: the tools changed`,message:changes.slice(0,2000),level:'normal',source:'cState Monitor',key:`mcp-tools:${id}:${Date.now()}`});
    await this.store.exclusive(()=>{const before=this.store.data.mcpTools;this.store.data.mcpTools={...before,[id]:{url:site.url,tools}};try{this.store.save();}catch(error){this.store.data.mcpTools=before;throw error;}});
  }
  // Planned work, or a script that said "I work on this now". While it lasts, a failed check wakes nobody and writes no post.
  quiet(monitor) {
    const now = Date.now(), covers = one => !one.monitors.length || one.monitors.includes(monitor.id);
    return (this.store.data.quiet || []).find(one => one.until > now && covers(one)) || Object.values(this.store.data.records).find(record => record.kind === 'maintenance' && record.affected?.includes(monitor.site.name)
      && Date.parse(record.scheduledStart) <= now && now < Date.parse(record.scheduledEnd)
      // Work that ended early is over.
      && !(Date.parse(record.resolvedAt) >= Date.parse(record.scheduledStart)));
  }
  saveQuiet(change) {
    return this.store.exclusive(() => { const before = this.store.data.quiet; this.store.data.quiet = change(before || []); try { this.store.save(); } catch (error) { this.store.data.quiet = before; throw error; } });
  }
  // The monitors of a call: ids or names. An empty list means all of them.
  async beQuiet(input, principal) {
    const minutes = input.minutes ?? 30, names = input.monitors ?? [], reason = input.reason || '';
    requireValue(Number.isFinite(minutes) && minutes >= 1 && minutes <= 1440, 'minutes is 1 to 1440.');
    requireValue(Array.isArray(names) && names.length <= 1000 && typeof reason === 'string' && reason.length <= 200, 'Name the monitors in a list. The reason has up to 200 characters.');
    const monitors = names.map(name => { const wanted = String(name).toLowerCase(), found = this.monitors.find(m => m.id === wanted || m.site.name.toLowerCase() === wanted); requireValue(found, `There is no monitor "${name}".`, 404); return found.id; });
    const now = Date.now(), one = { id: randomUUID(), monitors, until: now + minutes * 60000, reason, createdAt: now, by: principal?.name || principal?.id || 'local-service' };
    await this.saveQuiet(all => [...all.filter(entry => entry.until > now), one]);
    return one;
  }
  // The work is over. Each monitor is checked now, so the answer says what is still down.
  async endQuiet(id) {
    const one = (this.store.data.quiet || []).find(entry => entry.id === id); requireValue(one, 'This quiet time is over already.', 404);
    await this.saveQuiet(all => all.filter(entry => entry.id !== id));
    const stillDown = [];
    for (const monitor of [...this.monitors]) {
      if (one.monitors.length && !one.monitors.includes(monitor.id) || monitor.site.enabled === false || this.store.data.paused.includes(monitor.id)) continue;
      await this.check(monitor, false);
      if (this.store.data.samples[monitor.id]?.at(-1)?.ok === false) stillDown.push(monitor.site.name);
    }
    return { id, stillDown };
  }
  // Runs one check. Returns 'checked', 'failed' or 'skipped'.
  async check(monitor, scheduled) {
    // A person can archive a monitor while a run is busy.
    if (!monitor) return 'skipped';
    const { id } = monitor, site = this.quiet(monitor) ? { ...monitor.site, publish: 'never' } : monitor.site, checkedAt = Date.now(), interval = this.interval(monitor);
    if (site.workers?.length || site.enabled === false || this.store.data.paused.includes(id) || scheduled && checkedAt - (this.lastChecked.get(id) || 0) < interval) return 'skipped';
    this.lastChecked.set(id, checkedAt);
    try {
      await this.acceptResult(monitor, monitor.type === 'heartbeat' ? await this.heartbeats.inspect(site) : await this.checks[monitor.type](site));
      return 'checked';
    } catch (error) {
      console.error(`[${id}] Monitor execution/publication failed: ${error.message}`);
      this.lastChecked.set(id, checkedAt - Math.max(0, interval - publishRetry));
      // The status site could not be reached, but the check has an answer. Keep it and tell the people on call.
      if (error.checkResult) await this.acceptResult(monitor, error.checkResult).catch(failure => console.error(`[${id}] The result was not saved: ${failure.message}`));
      return 'failed';
    }
  }
  async run(id, lifecycle = {}, { scheduled = false } = {}) {
    if (this.running) throw new ApiError(409, 'A monitor run is already in progress.');
    const ids = Array.isArray(id) ? id : id ? [id] : this.monitors.map(m => m.id);
    requireValue(ids.every(value => this.monitors.some(m => m.id === value)), 'Monitor not found.', 404);
    // Hold one reservation for the entire webhook batch, including its journal
    // checkpoints. A busy rejection happens before beforeStart can reserve it.
    this.running = true;
    const result = { startedAt: new Date().toISOString(), checked: [], failed: [], skipped: [] };
    try {
      await lifecycle.beforeStart?.();
      // Several checks run at the same time, so one slow site does not hold up the others.
      // A webhook batch saves its progress after each check, so it runs them one by one.
      const parallel = lifecycle.beforeEach || lifecycle.afterEach ? 1 : Math.min(50, Math.max(1, Math.floor(this.config.parallelChecks) || 10));
      const entries = await mapLimit([...new Set(ids)], parallel, async id => {
        await lifecycle.beforeEach?.(id);
        const outcome = await this.check(this.monitors.find(m => m.id === id), scheduled);
        const entry = { id, checked: [], failed: [], skipped: [], [outcome]: [id] };
        await lifecycle.afterEach?.(entry);
        return entry;
      });
      for (const entry of entries) for (const outcome of ['checked', 'failed', 'skipped']) result[outcome].push(...entry[outcome]);
      result.finishedAt = new Date().toISOString();
      this.lastRun = result;
      if(!scheduled || result.checked.length || result.failed.length)await this.store.exclusive(async () => {
        const previous = this.store.data.events;
        this.store.data.events = [...previous];
        try {
          await this.events?.enqueue('monitor.run.completed', result);
          // Without a receiver for this event nothing changed, and the samples are saved already.
          if (this.store.data.events.length !== previous.length || this.store.data.events.at(-1) !== previous.at(-1)) this.store.save();
        }
        catch (error) { this.store.data.events = previous; throw error; }
      });
      return result;
    } finally { this.running = false; }
  }
}
