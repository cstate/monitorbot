// What stands still or is set up badly on a server: services, the programs of Supervisor, PHP and memory. These findings are not about attackers.
export const healthRules = ['service', 'program', 'php', 'memory'];
export const topicOf = rule => /^new-/.test(rule) ? 'intrusion' : rule === 'software' ? 'software' : healthRules.includes(rule) ? 'health' : 'exposure';
export const scriptVersion = 2;

const names = { nginx: 'nginx', apache2: 'Apache', httpd: 'Apache', caddy: 'Caddy', frankenphp: 'FrankenPHP', mysql: 'MySQL', mysqld: 'MySQL', mariadb: 'MariaDB', postgresql: 'PostgreSQL', redis: 'Redis', 'redis-server': 'Redis', valkey: 'Valkey', 'valkey-server': 'Valkey', docker: 'Docker', haproxy: 'HAProxy', traefik: 'Traefik', crond: 'cron' };
const nameOf = unit => names[unit] || unit.replace(/^php([\d.]*)-fpm$/, (_, version) => `PHP-FPM${version ? ' ' + version : ''}`);
// Two programs of one family can be there while only one works: an old Apache next to nginx, or an old PHP next to the new one.
const family = unit => /^(nginx|apache2|httpd|caddy|frankenphp|traefik)$/.test(unit) ? 'web' : /^php/.test(unit) ? 'php' : unit;
const effect = { web: 'Websites on this server do not answer.', php: 'PHP websites on this server do not answer.', cron: 'Scheduled tasks do not start.', crond: 'Scheduled tasks do not start.' };
const down = state => ['inactive', 'failed', 'failing'].includes(state);
const how = { failed: 'It ended with an error.', failing: 'It stops soon after each start.', inactive: 'It starts with the server, but it does not run now.' };
const on = value => !['', 'off', '0', 'no value', 'none', 'stderr'].includes(String(value || '').toLowerCase());
const many = (count, word) => `${count} ${word}${count === 1 ? '' : 's'}`;

// The rows of the report. An older script sends none of them.
export function parseHealth(of) {
  const count = value => value === undefined || value === '' ? null : Number(value) || 0, [sup] = of('sup'), [mem] = of('mem');
  return { script: Number(of('script')[0]?.[1]) || 1, services: of('svc').filter(row => row[1]).map(row => ({ name: row[1], state: row[2] || '' })), failed: of('failed').map(row => row[1]).filter(Boolean),
    supervisor: sup ? { state: sup[1] || '', enabled: sup[2] === 'enabled', configured: count(sup[3]), listed: count(sup[4]), running: count(sup[5]), bad: of('supbad').map(row => ({ name: row[1], state: row[2] || '' })) } : null,
    php: of('php').map(row => ({ version: row[1], opcache: on(row[2]), display_errors: on(row[3]), xdebug: on(row[4]) })), memory: mem ? { total_kb: Number(mem[1]) || 0, swap_kb: Number(mem[2]) || 0 } : null };
}
// The rules that this report can answer. Without the right to ask Supervisor, the state of its programs stays as it was.
export const healthCovers = report => healthRules.filter(rule => rule !== 'program' || report.supervisor?.state !== 'active' || report.supervisor.listed !== null);

export function health(report, source) {
  const out = [], add = (rule, key, severity, title, detail, fix) => out.push({ rule, key, severity, title, detail, fix }), services = report.services || [], supervisor = report.supervisor, unit = ['ubuntu', 'debian'].includes(report.os?.name) ? 'supervisor' : 'supervisord';
  for (const { name: service, state } of services) {
    if (!down(state)) continue;
    const name = nameOf(service), kind = family(service), other = services.find(row => row.name !== service && family(row.name) === kind && !down(row.state));
    add('service', name, other ? 'low' : 'high', `${name} is not running`, `${how[state]} ${other ? `${nameOf(other.name)} runs, so this one may be left over.` : effect[kind] || ''}`.trim(),
      `Run "journalctl -u ${service}" to see why, then "systemctl start ${service}". If you do not need it, run "systemctl disable ${service}" and this finding closes by itself.`);
  }
  for (const name of report.failed || []) if (!services.some(row => row.name === name) && !/^supervisord?$/.test(name)) add('service', `failed ${name}`, 'medium', `The service ${name} failed`, 'It ended with an error and does not run.', `Run "journalctl -u ${name}" to see why. After the repair, run "systemctl restart ${name}".`);
  if (supervisor && down(supervisor.state)) {
    const idle = supervisor.configured === 0;
    if (!idle || supervisor.enabled) add('service', 'Supervisor', idle ? 'low' : 'high', 'Supervisor is not running', idle ? 'Its settings name no program, so nothing is missing now.' : `${supervisor.configured ? `Its settings name ${many(supervisor.configured, 'program')}. ` : ''}Queue workers and other programs that it starts do not run.`,
      idle ? 'If you do not need Supervisor, remove it. If you do, run "systemctl start ' + unit + '".' : `Run "journalctl -u ${unit}" to see why, then "systemctl start ${unit}".`);
  } else if (supervisor?.state === 'active') {
    for (const { name, state } of supervisor.bad) add('program', name, 'high', `${name} does not run in Supervisor`, state === 'FATAL' ? 'It stopped too often after a start, so Supervisor does not try again.' : 'It stops soon after each start. Supervisor tries again.', 'Read the log of this program. "supervisorctl status" shows its full name. After the repair, run "supervisorctl start" with that name.');
    if (supervisor.listed === 0 && supervisor.configured) add('service', 'Supervisor idle', 'medium', 'Supervisor did not load its programs', `Its settings name ${many(supervisor.configured, 'program')}, and it runs none.`, 'Run "supervisorctl reread", then "supervisorctl update".');
    else if (supervisor.listed === 0) add('service', 'Supervisor idle', 'low', 'Supervisor runs, but nothing uses it', 'Its settings name no program.', 'Add your queue workers to its settings. If you do not need Supervisor, remove it.');
    else if (supervisor.listed && !supervisor.running && !supervisor.bad.length) add('service', 'Supervisor idle', 'medium', 'Supervisor runs, but all its programs are stopped', `It knows ${many(supervisor.listed, 'program')}.`, 'Run "supervisorctl status", then "supervisorctl start all" for the ones that you need.');
  }
  for (const { version, opcache, display_errors: errors, xdebug } of report.php || []) {
    const line = version.split('.').slice(0, 2).join('.');
    if (!opcache) add('php', `opcache ${line}`, 'low', `OPcache is off in PHP ${line}`, 'PHP reads and compiles each file again for every request. OPcache makes PHP websites much faster.', 'Install the OPcache extension if it is missing, set "opcache.enable=1" in php.ini, then restart PHP-FPM.');
    if (errors) add('php', `errors ${line}`, 'medium', `PHP ${line} shows errors to visitors`, 'An error page can show file paths, queries and passwords.', 'Set "display_errors=Off" and "log_errors=On" in php.ini, then restart PHP-FPM.');
    if (xdebug) add('php', `xdebug ${line}`, 'low', `Xdebug is on in PHP ${line}`, 'It makes every request slower. It is a tool for development.', 'Remove the Xdebug extension from this server, or set "xdebug.mode=off", then restart PHP-FPM.');
  }
  const memory = report.memory;
  if (memory?.total_kb && memory.total_kb < 4 * 1048576 && !memory.swap_kb) add('memory', 'swap', 'low', 'There is no swap space', `This server has ${(memory.total_kb / 1048576).toFixed(1)} GB of memory. When it is full, Linux ends a program, and that is often the database.`, 'Add a swap file of 1 to 2 GB.');
  if ((report.script || 1) < scriptVersion) add('coverage', 'script', 'low', 'The report script of this server is old', 'It does not look at services, Supervisor and PHP settings.', source === 'ssh' ? 'Update the cstate command on the computer with the runner.' : 'Save the new script over the old one on the server. "cstate security servers collector" prints it, and so does "Set up reports" in the web console.');
  return out;
}
