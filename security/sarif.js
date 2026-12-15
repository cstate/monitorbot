import { SecurityError, sha } from './util.js';

const levelOf = severity => severity === 'critical' || severity === 'high' ? 'error' : severity === 'medium' ? 'warning' : 'note';

function severityOf(result, rule) {
  const score = Number(result.properties?.['security-severity'] ?? rule?.properties?.['security-severity']);
  if (Number.isFinite(score)) return score >= 9 ? 'critical' : score >= 7 ? 'high' : score >= 4 ? 'medium' : 'low';
  return { error: 'high', warning: 'medium', note: 'low', none: 'info' }[result.level || rule?.defaultConfiguration?.level || 'warning'] || 'medium';
}

// SARIF 2.1.0 in. One result becomes one finding of kind "import".
export function importSarif(document) {
  if (!document || typeof document !== 'object' || !Array.isArray(document.runs)) throw new SecurityError(400, 'This is not a SARIF document (no runs).');
  if (document.version && !String(document.version).startsWith('2.1')) throw new SecurityError(400, 'Only SARIF 2.1.0 is supported.');
  const findings = [];
  for (const run of document.runs) {
    const tool = run.tool?.driver?.name || 'SARIF';
    const rules = new Map((run.tool?.driver?.rules || []).map(rule => [rule.id, rule]));
    for (const result of (run.results || []).slice(0, 5000)) {
      const rule = rules.get(result.ruleId), location = result.locations?.[0]?.physicalLocation;
      const file = location?.artifactLocation?.uri?.replace(/^file:\/\//, '') || '';
      const start = location?.region?.startLine ?? null, end = location?.region?.endLine ?? start;
      const text = result.message?.text || rule?.shortDescription?.text || result.ruleId || 'Finding';
      const cwe = (rule?.properties?.tags || []).find(tag => /^(?:external\/cwe\/)?cwe-\d+/i.test(tag))?.match(/cwe-\d+/i)?.[0].toUpperCase() || null;
      findings.push({ kind: 'import', rule: `${tool}:${result.ruleId || 'result'}`, severity: severityOf(result, rule), title: String(text).split('\n')[0].slice(0, 200), cwe,
        file, start_line: start, end_line: end, excerpt_text: location?.region?.snippet?.text || '', fix: rule?.help?.text || null,
        fingerprint: sha('import', tool, result.ruleId, file, result.partialFingerprints ? JSON.stringify(result.partialFingerprints) : (location?.region?.snippet?.text || text)) });
    }
  }
  return findings;
}

export function exportSarif(repo, findings) {
  const rules = new Map();
  const results = findings.map(finding => {
    const id = finding.advisory?.id || finding.rule || `${finding.kind}/${finding.cwe || 'finding'}`;
    if (!rules.has(id)) rules.set(id, { id, name: id, shortDescription: { text: finding.title }, properties: { tags: finding.cwe ? [`external/cwe/${finding.cwe.toLowerCase()}`] : [] } });
    return { ruleId: id, level: levelOf(finding.severity), message: { text: finding.title },
      locations: [{ physicalLocation: { artifactLocation: { uri: finding.file || '' }, ...(finding.start_line ? { region: { startLine: finding.start_line, endLine: finding.end_line || finding.start_line } } : {}) } }],
      partialFingerprints: { cstate: finding.fingerprint }, properties: { severity: finding.severity, state: finding.state, kind: finding.kind } };
  });
  return { $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0',
    runs: [{ tool: { driver: { name: 'cState Security', informationUri: 'https://cstate.app/monitor/security/', rules: [...rules.values()] } }, automationDetails: { id: repo.id }, results }] };
}

export function exportCycloneDx(repo, components, vulnerabilities = []) {
  const purl = component => {
    const type = { npm: 'npm', PyPI: 'pypi', Packagist: 'composer', Go: 'golang', 'crates.io': 'cargo', RubyGems: 'gem', SwiftURL: 'swift' }[component.ecosystem] || 'generic';
    const name = component.name.startsWith('@') ? '%40' + component.name.slice(1) : component.name;
    return `pkg:${type}/${name}@${component.version}`;
  };
  return { bomFormat: 'CycloneDX', specVersion: '1.5', version: 1, metadata: { component: { type: 'application', name: repo.name }, tools: { components: [{ type: 'application', name: 'cState MonitorBot' }] } },
    components: components.map(component => ({ type: 'library', 'bom-ref': purl(component), name: component.name, version: component.version, purl: purl(component) })),
    vulnerabilities: vulnerabilities.map(entry => ({ id: entry.advisory.id, source: { name: 'OSV', url: 'https://osv.dev/vulnerability/' + entry.advisory.id },
      ratings: [{ severity: entry.severity }], affects: [{ ref: purl(entry.component) }] })) };
}
