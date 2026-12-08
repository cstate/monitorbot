import { Resolver } from 'node:dns/promises';
import { publishProbe } from './probe.js';

export async function inspectDns(site, dependencies = {}) {
  const options = site.dnsConfig;
  const resolver = dependencies.resolver || new Resolver({ timeout: site.timeout || 5000, tries: 2 });
  if (options.servers) resolver.setServers(options.servers);
  const answers = await resolver.resolve(options.host, options.recordType);
  if (!answers.length && !Object.keys(answers).length) throw new Error('No DNS answers');
  const values = (Array.isArray(answers) ? answers : [answers]).map(answer => Array.isArray(answer) ? answer.join('')
    : typeof answer === 'object' ? answer.exchange || answer.value || answer.name || JSON.stringify(answer) : answer);
  const expected = options.expectedValue;
  if (expected !== undefined && !(Array.isArray(expected) ? expected : [expected]).every(v => values.includes(v))) throw new Error('Unexpected DNS result');
}
export default function dnsMonitor(site, dependencies = {}) {
  return publishProbe(site, 'dns-resolution', () => inspectDns(site, dependencies), dependencies);
}
