// The 26 threats of the Threats tab: texts, steps and the rules that belong to them. Plan: cstate-pages/plans/030-ai-threats.md.
// guide.js adds the state. The public page on cstate.app is made from this file as well (scripts/export-threats.mjs), so a text never names a customer.
//
// A step with `check` is ticked by cState and never by a person. A step without it is for a person.
// `web` replaces the text on the public page, for a step that needs cState. `web: false` leaves the step out there.
// `after: true` marks a step that helps only after a break-in. It has no tick and does not count as open work.
// `stops` says what stops working. `how` says how to do it by hand. `commands` can be copied.

export const reviewed = '2026-12-23';

export const groups = [
  { id: 'servers', title: 'Servers and websites' }, { id: 'code', title: 'Code and AI tools' }, { id: 'people', title: 'People and accounts' },
  { id: 'apple', title: 'Macs and iPhones' }, { id: 'devices', title: 'Other devices at work and at home' }, { id: 'net', title: 'Safety net' },
];

// cState asks only what it cannot see. "Not sure" counts as yes.
export const questions = [
  { id: 'team', text: 'Do other people work with you?' },
  { id: 'ai_tools', text: 'Does anyone use AI tools that can run commands or change files?' },
  { id: 'ai_models', text: 'Do you run AI models or AI tools on your own machines?' },
  { id: 'ai_built', text: 'Did an AI tool build an app that holds other people’s data?' },
  { id: 'apple', text: 'Do you or your team use Macs or iPhones?' },
  { id: 'devices', text: 'Are there cameras, TV boxes or smart kitchen devices at work?' },
  { id: 'supplier_access', text: 'Do suppliers or apps have access to your Microsoft, Google or GitHub account?' },
  { id: 'invoices', text: 'Do you pay invoices by bank transfer?' },
  { id: 'backups', text: 'Do you have backups?' },
];

// How sure are we that this happens? The words stand beside the source.
export const proofs = { real: 'Seen in real attacks', accident: 'Accidents seen, theft shown in tests', survey: 'Seen in surveys', expected: 'Expected, and the work starts now' };

const src = (name, date, url) => ({ name, date, url });
const reach = { kind: 'reach', label: 'Choose who gets in' }, needed = { kind: 'reach', label: 'Check who needs it' }, fix = { kind: 'fix', label: 'Fix this' };
const open = (tab, label, extra) => ({ kind: 'open', tab, label, ...extra });
const test = checks => ({ kind: 'test', label: 'Test this', checks });
// One order for every machine that someone took. Several threats point to it.
const taken = 'Use this order. 1. Cut the network and keep the power on. 2. Save evidence: a disk copy, logs, a list of running programs. 3. Remove scheduled jobs, services and start-up items that nobody knows. They bring the intruder back. 4. Replace every key from a clean machine. 5. Rebuild the machine. 6. Test it again from outside. You reach the server only over the network? Cut it off in the console of your provider, not from inside.';

export const threats = [
  // ---------- Servers and websites ----------
  { id: 'open-door', group: 'servers', icon: 'globe', title: 'Admin pages and ports open to everyone', proof: 'real',
    happens: 'AI tools try every address and every port. New decoy servers got their first AI-targeted attack after a median of 107 minutes in 2026.',
    rules: ['surface:port', 'surface:admin', 'surface:listing', 'surface:file', 'surface:origin', 'server:listener', 'server:firewall', 'server:ssh'],
    steps: [
      { id: 'off', title: 'Turn it off if nobody uses it', minutes: 10, stops: 'The page or the service, for your team too.', check: ['surface:admin', 'surface:listing', 'surface:file'], action: needed,
        how: 'Find the program in the list, stop it, and stop it from starting again. Then delete its name at your DNS provider. cState looks again and marks this step done.', commands: ['systemctl list-units --type=service --state=running', 'sudo systemctl disable --now SERVICE', 'docker compose rm --stop SERVICE'] },
      { id: 'only-us', title: 'Let only your addresses in', minutes: 5, stops: 'Access from new places, until you add them.', check: ['surface:port', 'surface:origin', 'server:listener', 'server:firewall'], action: reach,
        how: 'A website behind Cloudflare: cState can do it. A database or another port: let it listen on 127.0.0.1 or on a private network. Reach it through a VPN such as WireGuard or Tailscale. Docker goes around ufw, so publish the port as 127.0.0.1:6379:6379. With ufw: allow your own address first, then delete the rule for everyone. The last command lists what still answers others.', commands: ['sudo ufw status numbered', 'sudo ufw allow from YOUR_ADDRESS to any port 22 proto tcp', 'sudo ufw delete NUMBER', 'sudo ss -tulpn | grep -v 127.0.0.1'] },
      { id: 'ssh-keys', title: 'Let SSH accept keys only', minutes: 10, stops: 'Sign-in with a password.', check: ['server:ssh'],
        how: 'First sign in with a key and see that it works. Keep that window open. Turn passwords off, then sign in from a second window. It fails? Delete the new file in the first window and reload SSH.', commands: ['echo "PasswordAuthentication no" | sudo tee /etc/ssh/sshd_config.d/10-keys-only.conf', 'sudo sshd -t && sudo systemctl reload ssh'] },
      { id: 'look', title: 'Look for someone who is already inside', minutes: 20, stops: 'Nothing.', after: true, action: open('servers', 'Open servers'),
        how: 'It was open for a while? Look for new keys, users, scheduled jobs and programs since that day. cState lists them on each server that sends reports.' }],
    avoid: ['Do not only change the port number. Tools try every port.', 'Do not close SSH from your only session. Keep it open and test from a second one.'],
    sources: [src('AWS', '2026-12-03', 'https://www.aboutamazon.com/news/aws/aws-madpot-ai-threat-intelligence'), src('CISA', '2025', 'https://www.cisa.gov/resources-tools/resources/exposure-reduction'), src('Docker', '2026', 'https://docs.docker.com/engine/network/packet-filtering-firewalls/')] },

  { id: 'late-updates', group: 'servers', icon: 'arrows-clockwise', title: 'Updates that come too late', proof: 'real',
    happens: 'Tools read a new fix and build the attack from it. Switzerland asks for critical fixes on internet-facing systems within 24 hours.',
    rules: ['advisory:bug', 'surface:version', 'server:software', 'server:updates', 'server:restart'],
    steps: [
      { id: 'install', title: 'Install the fixes that are missing', minutes: 20, stops: 'The service, for the time of a restart.', check: ['advisory:bug', 'surface:version', 'server:software', 'server:restart'], action: fix,
        how: 'Start with what faces the internet and with holes that attackers use now. Install those within 24 hours. Ordinary updates can wait a few days.' },
      { id: 'automatic', title: 'Turn on automatic security updates', minutes: 10, stops: 'Nothing. Some services restart at night.', check: ['server:updates'], action: open('servers', 'Open servers'),
        how: 'Debian and Ubuntu: install unattended-upgrades. Add the other package sources of this server too, for example Docker or PHP.', commands: ['sudo apt install unattended-upgrades', 'sudo dpkg-reconfigure -plow unattended-upgrades'] },
      { id: 'offline', title: 'No fix yet? Take it offline until there is one', minutes: 10, stops: 'The service, until the fix is in.', after: true, action: needed,
        how: 'Turn it off, or let only your addresses in. Open it again after the update.' },
      { id: 'keys-after', title: 'Attackers used this hole? Replace its keys', minutes: 60, stops: 'Everything that uses the old keys and sessions.', after: true,
        how: 'Do it after the update. Change the passwords, tokens and signing keys that the program could read, and end all sessions. Stolen keys still work after an update.' }],
    avoid: ['Do not stop at the update when attackers used the hole. Stolen keys still work.', 'Do not rush ordinary updates on the first day.'],
    sources: [src('BACS Switzerland', '2026-12-16', 'https://www.admin.ch/de/newnsb/e49tO-t4z6Nk'), src('Microsoft', '2026-12-11', 'https://www.microsoft.com/en-us/security/blog/2026/12/11/beyond-patching-protecting-your-business-against-ai-enabled-attacks-like-artex/')] },

  { id: 'agent-attack', group: 'servers', icon: 'robot', title: 'Break-ins that run by themselves', proof: 'real', intrusion: true,
    happens: 'An AI agent plans, tries, fails and tries another way. Some reached admin rights in under three hours. It can lose its access and return through a second hole.',
    rules: ['server:new-key', 'server:new-user', 'server:new-job', 'server:new-program', 'server:silent', 'decoy:hit'],
    steps: [
      { id: 'signs', title: 'Check the signs that cState found', web: { title: 'Look for changes that nobody knows', how: 'Look for new SSH keys, users, scheduled jobs and programs on each server. If nobody knows one, treat the server as taken.' }, minutes: 15, stops: 'Nothing.', check: ['server:new-key', 'server:new-user', 'server:new-job', 'server:new-program', 'server:silent', 'decoy:hit'], action: open('responses', 'Open responses'),
        how: 'Do you know the new key, user, job or program? Dismiss the finding. If nobody knows it, treat the server as taken.' },
      { id: 'decide', title: 'Decide what cState may do without you', web: { title: 'Decide now who may act at night', how: 'An attack at night does not wait for an answer. Write down who may turn off a site or an account without asking.' }, minutes: 5, stops: 'Nothing.', action: open('setup', 'Open automation', { part: 'automation' }),
        how: 'An attack at night does not wait for an answer. Choose now which steps cState may start alone, and which ones must ask.' },
      { id: 'logs', title: 'Send logs to another machine', minutes: 30, stops: 'Nothing.',
        how: 'An intruder deletes the logs on the server. Send them to a log service or a second server that this server can write to but not delete from.' },
      { id: 'decoy', title: 'Leave a decoy where only an intruder looks', web: false, minutes: 5, stops: 'Nothing.', done: 'decoy', action: { kind: 'decoy', label: 'Create a decoy' },
        how: 'cState gives you a text with a secret address. Put it into a private file that nobody opens. When someone opens the address, you get an alert. Never put it in a web folder, because every passing bot would find it there.' },
      { id: 'taken', title: 'A server is taken? Follow one order', minutes: 240, stops: 'The server, until you rebuild it.', after: true, how: taken }],
    avoid: ['Do not wipe the machine first. You lose the evidence.', 'Do not remove one bad file and call it clean.'],
    sources: [src('Cloud Security Alliance', '2026-12', 'https://cloudsecurityalliance.org/artifacts/aof'), src('FBI', '2026-11-13', 'https://www.ic3.gov/CSA/2026/261113.pdf'), src('CISA', '2025', 'https://www.cisa.gov/stopransomware/ransomware-guide')] },

  { id: 'forgotten', group: 'servers', icon: 'clock', title: 'Forgotten sites and old systems', proof: 'real',
    happens: 'Attack agents test an old demo site as carefully as your main one.',
    rules: ['surface:dangling', 'surface:tls', 'server:software-end'],
    steps: [
      { id: 'names', title: 'Delete DNS names that point nowhere', minutes: 5, stops: 'Nothing. The name leads to nothing already.', check: ['surface:dangling'], action: open('surface', 'Open surface'),
        how: 'Remove the record at your DNS provider. Someone else can register the old target and answer in your name.' },
      { id: 'certificates', title: 'Renew the certificate, or turn the site off', minutes: 15, stops: 'Nothing, when you renew it.', check: ['surface:tls'], action: needed,
        how: 'A certificate that ended often means that nobody looks after the site. Ask who owns it. No owner: turn it off.' },
      { id: 'old', title: 'Move away from versions without updates', minutes: 120, stops: 'The service, during the move.', check: ['server:software-end'], action: open('servers', 'Open servers'),
        how: 'No newer version runs on this system? Take the system off every network, keep no important data on it and sign in to nothing from it.' },
      { id: 'list', title: 'Turn off staging, demo and old campaign sites', web: { how: 'Go through your DNS names. Give each test site an owner and an end date. Turn the others off.' }, minutes: 20, stops: 'Old links. Leave a redirect.', action: open('surface', 'Open surface'),
        how: 'Go through the list of hosts under Surface. Give each test site an owner and an end date. Turn the others off.' }],
    avoid: ['Do not keep a system “for now” without an owner.'],
    sources: [src('Sophos', '2026-12', 'https://www.sophos.com/en-us/blog/backstage-at-an-artex-financial-campaign'), src('NCSC UK', '2025', 'https://www.ncsc.gov.uk/collection/device-security-guidance/managing-deployed-devices/obsolete-products')] },

  { id: 'own-app', group: 'servers', icon: 'bug', title: 'Weak doors in your own app', proof: 'real',
    happens: 'Agents try each reset form, each record number and each API address, and join small faults into one way in.',
    rules: ['ai:code', 'pattern:code', 'import:code', 'surface:api', 'surface:cors', ...['access', 'idor', 'roles', 'tenant', 'injection', 'ssrf', 'template', 'upload', 'xss', 'session', 'money', 'webhook', 'config', 'other'].map(id => 'pentest:' + id)],
    steps: [
      { id: 'faults', title: 'Fix the faults that cState found', web: { title: 'Fix the small faults too', how: 'Attack tools join several small faults into one path.' }, minutes: 60, stops: 'Nothing.', check: ['ai:code', 'pattern:code', 'import:code', 'surface:api', 'surface:cors', ...['access', 'idor', 'roles', 'tenant', 'injection', 'ssrf', 'template', 'upload', 'xss', 'session', 'money', 'webhook', 'config', 'other'].map(id => 'pentest:' + id)], action: fix,
        how: 'Small faults count here too. Attack tools join several small faults into one path.' },
      { id: 'test', title: 'Let cState test the app', web: { title: 'Test sign-in, records and rights', stops: 'Nothing. Use test accounts.', how: 'Try to open a record of another person, to get admin rights and to use an old session. Each one must fail. Test only your own app.' }, minutes: 45, stops: 'Nothing. A test never deletes data.', tested: ['access', 'idor', 'session'], action: test(['access', 'idor', 'roles', 'injection', 'session']),
        how: 'The test tries sign-in, records of other people, rights, injection and sessions. It needs a runner with an AI agent.' },
      { id: 'entries', title: 'List every way into your most important app', minutes: 30, stops: 'Nothing.',
        how: 'Write down sign-in, sign-up, reset, upload, API and admin. For each one, check in the code that a record belongs to the person who asks.' },
      { id: 'limits', title: 'Limit requests for each account and token', minutes: 60, stops: 'Scripts that ask too often.',
        how: 'A limit for each address is not enough. One attack agent used about 290 addresses and more than 40 accounts.' }],
    avoid: ['Do not limit by address only.'],
    sources: [src('FBI', '2026-12-05', 'https://www.ic3.gov/PSA/2026/PSA261205'), src('BleepingComputer', '2026-12', 'https://www.bleepingcomputer.com/news/security/autonomous-ai-attack-targeted-perplexity-to-steal-cloud-credentials/')] },

  { id: 'edge', group: 'servers', icon: 'shield-warning', title: 'Old firewalls, routers and VPN boxes', proof: 'real',
    happens: 'These boxes face the internet all day, and many get no more updates.',
    rules: ['surface:admin:edge'],
    steps: [
      { id: 'management', title: 'Close the management page to the internet', minutes: 10, stops: 'Management from outside. Use your own network or a VPN.', check: ['surface:admin:edge'], action: open('surface', 'Open surface'),
        how: 'Look for “remote management” or “WAN access” in the settings of the box. Do it from inside your own network, so you do not lock yourself out.' },
      { id: 'updates', title: 'Turn on automatic updates on each box', minutes: 10, stops: 'The internet, for a few minutes during an update.', how: 'Routers, firewalls and VPN boxes. Install the newest version today and then let the box update itself.' },
      { id: 'replace', title: 'Replace each box that gets no more updates', minutes: 120, stops: 'The internet, during the change.', how: 'Look for the model on the support page of the vendor. The FBI asks owners to replace old routers, because the holes in them stay open.' }],
    avoid: ['Do not unplug or reset your only router before you have the sign-in details of your provider.'],
    sources: [src('FBI', '2025-05-07', 'https://www.ic3.gov/PSA/2025/PSA250507'), src('FBI', '2026-04-07', 'https://www.ic3.gov/PSA/2026/PSA260407')] },

  // ---------- Code and AI tools ----------
  { id: 'keys', group: 'code', icon: 'key', title: 'Keys left in code and files', proof: 'real',
    happens: 'Tools read public code and its history. Microsoft saw an attacker go from a GitHub search to data in a cloud vault in five minutes.',
    rules: ['secret:any', 'surface:script-secret', 'surface:file:keys', 'pentest:secrets'],
    steps: [
      { id: 'revoke', title: 'Revoke each key that was visible', minutes: 15, stops: 'Everything that uses the old key.', check: ['secret:any', 'surface:script-secret', 'surface:file:keys', 'pentest:secrets'], action: fix,
        how: 'A machine was taken too? Follow the order under “Break-ins that run by themselves” first. Treat a visible key as stolen. Make the new key, put it in place, then revoke the old one at its provider. Dismiss the finding after that.' },
      { id: 'small', title: 'Give the new key fewer rights and an end date', minutes: 10, stops: 'Nothing, when the rights fit the task.', how: 'Ask what this key must do. Remove every other right. Set an end date of 90 days or less when the provider allows it.' },
      { id: 'push', title: 'Turn on push protection in GitHub or GitLab', minutes: 5, stops: 'A push that holds a key.', how: 'GitHub: Settings, Advanced Security, Push protection. It refuses a commit with a known key format before it is public.' },
      { id: 'used', title: 'Read where the old key was used', minutes: 30, stops: 'Nothing.', after: true, how: 'Open the log of the provider. Look for addresses, regions and hours that are not yours.' }],
    avoid: ['Do not only delete the line. The key stays in the history.'],
    sources: [src('Microsoft', '2026-11-05', 'https://www.microsoft.com/en-us/security/blog/2026/11/05/threat-actors-use-agentic-ai-tooling-to-find-and-abuse-exposed-secrets/'), src('GitGuardian', '2026', 'https://www.gitguardian.com/state-of-secrets-sprawl-report-2026')] },

  { id: 'packages', group: 'code', icon: 'package', title: 'Poisoned packages', proof: 'real',
    happens: 'One worm published 2,212 bad versions of 444 npm packages in under four hours.',
    rules: ['advisory:malicious'],
    steps: [
      { id: 'bad', title: 'Remove each bad version that cState found', web: { title: 'Look for bad versions in your lock files', how: 'Compare your lock files with the list in the security notice, and go back to the last good version. Every machine that installed the bad version counts as taken.' }, minutes: 60, stops: 'The build, until a good version is in.', check: ['advisory:malicious'], action: fix,
        how: 'Go back to the last good version in the lock file. Every machine that installed the bad version counts as taken.' },
      { id: 'wait', title: 'Use a lock file and wait before ordinary updates', minutes: 15, stops: 'The newest features, for a few days.', how: 'Most bad versions are found within days. A security fix does not wait: the last command installs one at once.', commands: ['npm config set min-release-age 3', 'pnpm config set minimumReleaseAge 4320', 'npm install NAME@VERSION --min-release-age=0'] },
      { id: 'scripts', title: 'Block install scripts', minutes: 15, stops: 'Packages that build something at install, and the pre and post scripts of the project.', how: 'A bad package runs its code during the install, before you use it. The second command builds one package that you trust.', commands: ['npm config set ignore-scripts true --location=project', 'npm rebuild NAME --ignore-scripts=false'] },
      { id: 'jobs', title: 'Keep long-lived keys out of build jobs', minutes: 60, stops: 'Jobs that use the old keys, until they change.', how: 'Let the job get a short-lived key from the provider. GitHub Actions calls this OpenID Connect.' },
      { id: 'installed', title: 'Installed a bad version? Follow one order', minutes: 240, stops: 'The machine, until you rebuild it.', after: true, how: taken + ' Replace the GitHub token last. One worm watches it and deletes the home folder when it stops working.' }],
    avoid: ['Do not revoke the stolen GitHub token first. Save evidence and remove the watcher before you do.'],
    sources: [src('StepSecurity', '2026-12', 'https://www.stepsecurity.io/blog/chaindrop-npm-worm'), src('Unit 42', '2026-12', 'https://unit42.paloaltonetworks.com/monitoring-npm-supply-chain-attacks/'), src('SANS', '2026-12', 'https://isc.sans.edu/diary/33218')] },

  { id: 'ai-addons', group: 'code', icon: 'plugs-connected', title: 'Poisoned AI add-ons', proof: 'real', needs: ['ai_tools'],
    happens: 'Skills, MCP servers and project files run with all the rights of your AI tool. An MCP server is a tool that an AI app can call. Snyk found a critical problem in 534 of 3,984 skills.',
    rules: ['pattern:ai-tool'],
    steps: [
      { id: 'files', title: 'Check the project files that start commands', web: { how: 'They can hold a command that runs by itself, or a key. Did your team write it? If not, do not open the project.' }, minutes: 10, stops: 'Nothing.', check: ['pattern:ai-tool'], action: fix,
        how: 'cState found a command that runs by itself, or a key in an MCP file. Did your team write it? Dismiss the finding. If not, do not open the project.' },
      { id: 'known', title: 'Install add-ons from people you know, with a fixed version', minutes: 15, stops: 'Automatic updates of the add-on.', how: 'Write the exact version into the settings. A new version can do something else than the one that you read.' },
      { id: 'read', title: 'Read three files before you open a stranger’s project', minutes: 5, stops: 'Nothing.', how: 'They can start a command when the project opens. Read them in the browser first.', commands: ['cat .claude/settings.json .mcp.json .vscode/tasks.json'] },
      { id: 'container', title: 'Open unknown projects in a container without keys', minutes: 20, stops: 'Access to your own files and keys from that project.', how: 'Use a dev container or a second user account that has no keys and no sign-ins.' }],
    avoid: ['Do not write keys into an MCP file. Let it read them from the environment.'],
    sources: [src('Snyk', '2026', 'https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/'), src('Check Point', '2026', 'https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/')] },

  { id: 'ai-servers', group: 'code', icon: 'hard-drives', title: 'AI servers without a sign-in', proof: 'real', needs: ['ai_models'],
    happens: 'Ollama, Open WebUI, Langflow and similar tools are often open. Of 36,769 that one scan reached, 2% asked for a sign-in.',
    rules: ['surface:port:ai', 'surface:admin:ai', 'server:listener:ai'],
    steps: [
      { id: 'local', title: 'Let it listen on this machine only', minutes: 10, stops: 'Direct use from other devices.', check: ['surface:port:ai', 'surface:admin:ai', 'server:listener:ai'], action: reach,
        how: 'Use the address 127.0.0.1 and not 0.0.0.0. Reach it from other devices through a VPN, or through a tunnel with a sign-in.', commands: ['OLLAMA_HOST=127.0.0.1 ollama serve', 'docker run -p 127.0.0.1:3000:8080 …'] },
      { id: 'update', title: 'Update Langflow, Flowise, LiteLLM and n8n first', minutes: 20, stops: 'The tool, for the time of a restart.', how: 'Attackers used holes in these four. Turn on their sign-in too.' },
      { id: 'was-open', title: 'It was open? Treat it as taken', minutes: 240, stops: 'The tool, until you rebuild it.', after: true, how: taken }],
    avoid: ['Do not trust an address that is hard to guess.'],
    sources: [src('Cloud Security Alliance', '2026-09-15', 'https://labs.cloudsecurityalliance.org/research/csa-research-note-exposed-ai-endpoints-20260915-csa-styled/'), src('Wiz', '2026', 'https://www.wiz.io/blog/ai-infrastructure-honeypot'), src('Sysdig', '2026', 'https://www.sysdig.com/blog/jadepuffer-agentic-ransomware-for-automated-database-extortion')] },

  { id: 'ai-bills', group: 'code', icon: 'coins', title: 'Stolen AI keys and surprise bills', proof: 'real', needs: ['ai_tools', 'ai_models'],
    happens: 'Thieves sell access to your AI account. One case cost over $100,000 in a day.',
    rules: [],
    steps: [
      { id: 'limit', title: 'Set a spending limit at each AI provider', minutes: 10, stops: 'AI features, when the limit is reached.', how: 'Set a limit and an alert at half of it. Do it for every provider and every cloud account that sells models.' },
      { id: 'one-key', title: 'Use one key for each app', minutes: 20, stops: 'Nothing.', how: 'Give each key only the models that the app needs. Then one stolen key does not stop everything.' },
      { id: 'unused', title: 'Revoke keys that nobody uses', minutes: 10, stops: 'Nothing, when nobody uses them.', how: 'The provider shows when a key was last used. No use in 30 days: revoke it.' }],
    avoid: ['Do not share one key across the team.'],
    sources: [src('Google', '2026', 'https://cloud.google.com/blog/topics/threat-intelligence/llmjacking-monetizing-compromised-cloud-models')] },

  { id: 'agent-access', group: 'code', icon: 'terminal-window', title: 'AI agents with too much access', proof: 'accident', needs: ['ai_tools'],
    happens: 'One coding agent deleted a company’s production database and its backups in nine seconds. There was no attacker. Text on a web page or in a mail can also mislead an agent.',
    rules: ['pentest:agent'],
    steps: [
      { id: 'faults', title: 'Fix the AI features that a test could mislead', web: { title: 'Test if text from outside can start an action', how: 'Put an instruction into a mail or a page that your AI feature reads. If the feature acts on it, ask for a yes from a person before the tool runs.' }, minutes: 60, stops: 'Nothing.', check: ['pentest:agent'], action: fix, how: 'A test found that text from outside can make your AI feature act. Ask for a yes from a person before the tool runs.' },
      { id: 'production', title: 'Keep production keys off machines where agents work', minutes: 30, stops: 'Direct changes to production from that machine.', how: 'Look in .env files, cloud sign-ins and SSH keys on the machine. An agent can use everything that you can use there.' },
      { id: 'account', title: 'Give each agent its own account', minutes: 30, stops: 'What the agent does not need.', how: 'Give it rights for its task only. No admin tokens.' },
      { id: 'ask', title: 'Make agents ask before they delete, pay or publish', minutes: 10, stops: 'Work without a person, for these actions.', how: 'Set it in the permissions of the tool, not in the prompt. Include changes to access rights.' },
      { id: 'reader', title: 'Give no important keys to an agent that reads mail', minutes: 15, stops: 'Actions of that agent that need the key.', how: 'The same holds for an agent that reads web pages or support tickets. A stranger can write text that it follows.' }],
    avoid: ['Do not use a sentence in a prompt as the lock.'],
    sources: [src('The Register', '2026-04-27', 'https://www.theregister.com/software/2026/04/27/cursor-opus-agent-snuffs-out-startups-production-database/5224442'), src('Six agencies', '2026', 'https://www.cyber.gc.ca/en/guidance/careful-adoption-agentic-ai'), src('Unit 42', '2026', 'https://unit42.paloaltonetworks.com/ai-agent-prompt-injection/')] },

  { id: 'ai-built', group: 'code', icon: 'sparkle', title: 'AI-built apps with open data', proof: 'real', needs: ['ai_built'],
    happens: 'The app works, but the database answers everyone. One site showed 1.5 million API tokens this way.',
    rules: ['surface:script-secret:db'],
    steps: [
      { id: 'service-key', title: 'Take the admin key out of the page', minutes: 30, stops: 'The app, until your server makes these calls.', check: ['surface:script-secret:db'], action: open('surface', 'Open surface'), how: 'Make a new key at the provider and revoke the old one. The browser gets only the public key.' },
      { id: 'second-user', title: 'Sign in as a second user and try the first user’s data', minutes: 15, stops: 'Nothing.', how: 'Copy an address or an id from the first account. Open it from the second one. It must refuse.' },
      { id: 'tables', title: 'Turn on access rules for each table', minutes: 60, stops: 'Queries that no rule allows. Test the app after it.', how: 'Supabase calls this row level security. A table without a rule answers everyone who has the public key.' },
      { id: 'test', title: 'Let cState test the app', web: false, minutes: 45, stops: 'Nothing. A test never deletes data.', tested: ['access', 'idor'], action: test(['access', 'idor', 'roles', 'secrets']), how: 'The test asks for data without a sign-in and for the data of another person.' }],
    avoid: ['Do not ask the same chat that built the app if it is safe. Test it.'],
    sources: [src('Wiz', '2026', 'https://www.wiz.io/blog/exposed-moltbook-database-reveals-millions-of-api-keys')] },

  // ---------- People and accounts ----------
  { id: 'sign-ins', group: 'people', icon: 'lock-key', title: 'Stolen sign-ins', proof: 'real',
    happens: 'AI writes good phishing mails. A stolen session or an approved app goes past the second factor.',
    rules: [],
    steps: [
      { id: 'passkeys', title: 'Use passkeys for mail, domain, hosting and GitHub', minutes: 30, stops: 'Sign-in with a password, when you turn it off.', how: 'Start with the mail account, because it can reset the others. Save a second passkey on another device.' },
      { id: 'second-admin', title: 'Keep a second admin account', minutes: 15, stops: 'Nothing.', how: 'One person is ill, or one account is taken: the second admin still gets in. Give it a passkey too, and do not use it every day.' },
      { id: 'apps', title: 'Remove apps that you do not know from your accounts', minutes: 15, stops: 'The apps that you remove.', how: 'Google: Security, Third-party connections. GitHub: Settings, Applications. Microsoft: Enterprise applications. Many entries there belong to Microsoft itself. Turn off the sign-in of an app first, and delete it a week later.' },
      { id: 'device-code', title: 'Block sign-in by a typed code from another device', minutes: 15, stops: 'Sign-in on TVs, meeting screens and some command-line tools.', how: 'Microsoft calls it device code flow. Make a Conditional Access rule for it under Authentication flows. Start it in report-only mode to see who uses it. Then turn it on.' },
      { id: 'taken', title: 'An account is taken? Follow one order', minutes: 60, stops: 'The account, for about an hour.', after: true, how: '1. Block its sign-in from the second admin account. No second admin: change the password from a clean computer. 2. End all sessions. 3. Take pictures of its mail rules, devices and apps, then remove those that nobody knows. 4. Set up a new passkey and allow sign-in again. 5. Read what the account did since then.' }],
    avoid: ['Do not stop at a new password. It does not remove an app’s access.', 'Do not block your only admin account.'],
    sources: [src('Microsoft', '2026-04-06', 'https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/'), src('FBI', '2026-09-01', 'https://www.ic3.gov/PSA/2026/PSA260901')] },

  { id: 'suppliers', group: 'people', icon: 'buildings', title: 'Suppliers with a key to your account', proof: 'real', needs: ['supplier_access'],
    happens: 'Attackers took stored sign-ins from an Ivanti cloud service. They entered customers’ Microsoft accounts as the Ivanti app.',
    rules: ['supplier:breach'],
    steps: [
      { id: 'breach', title: 'Remove the access of a supplier with a breach', minutes: 20, stops: 'What the supplier does for you.', check: ['supplier:breach'], action: open('surface', 'Open suppliers', { part: 'suppliers' }), how: 'Do it yourself, today. Change every key and token that you share, then check that the old ones fail.' },
      { id: 'list', title: 'List the apps and suppliers that can enter your accounts', minutes: 30, stops: 'Nothing.', how: 'Look in Microsoft, Google and GitHub, in your hosting account and at your domain provider.' },
      { id: 'remove', title: 'Remove those that you do not use', minutes: 15, stops: 'The apps that you remove.', how: 'Give the others fewer rights. An app that sends mail does not need to read all mail.' }],
    avoid: ['Do not wait for the supplier’s mail.'],
    sources: [src('Microsoft', '2026-12-22', 'https://www.microsoft.com/en-us/security/blog/2026/12/22/storm-3429-aofs-targets-ivanti-integration-credentials-microsoft-graph-reconnaissance-mailbox-access/')] },

  { id: 'fakes', group: 'people', icon: 'users', title: 'Fake voices, faces and invoices', proof: 'real', needs: ['invoices'],
    happens: 'A few seconds of audio make a voice that you know. The caller wants a payment or a new bank number.',
    rules: ['surface:mail'],
    steps: [
      { id: 'mail', title: 'Stop forged mail from your own domain', minutes: 15, stops: 'Mail from services that you forgot to list.', check: ['surface:mail'], action: open('surface', 'Open surface'), how: 'Add SPF and DMARC records at your DNS provider. Start DMARC with p=none and read the reports. Then change it to p=quarantine.' },
      { id: 'call-back', title: 'Call back on a number that you already have', minutes: 5, stops: 'Payments in a hurry.', how: 'Make it a rule for each new bank account and each urgent payment, also when the boss calls.' },
      { id: 'two', title: 'Let two people approve each new bank account', minutes: 10, stops: 'New payees that one person adds alone.', how: 'Many banks have a setting for it. If yours does not, write the rule down.' },
      { id: 'word', title: 'Agree on a secret word', minutes: 5, stops: 'Nothing.', how: 'Tell it to the team and the family in person, never in a chat.' },
      { id: 'paid', title: 'Paid already? Call the bank first', minutes: 10, stops: 'Nothing.', after: true, how: 'Ask the bank to call the money back. Then report it to the police. The first hours count.' }],
    avoid: ['Do not use the phone number in the message.'],
    sources: [src('FBI', '2025-12-19', 'https://www.ic3.gov/PSA/2025/PSA251219'), src('FBI yearly report', '2026', 'https://www.ic3.gov/AnnualReport/Reports/2025_IC3Report.pdf')] },

  { id: 'fake-support', group: 'people', icon: 'warning-circle', title: 'Fake support and pasted commands', proof: 'real', needs: ['team'],
    happens: 'A page or a caller gives you a command to paste, or asks for a sign-in reset.',
    rules: [],
    steps: [
      { id: 'tell', title: 'Tell the team: no real website asks you to paste a command', minutes: 5, stops: 'Nothing.', how: 'Say it in the next meeting. Show one picture of a fake “I am not a robot” page.' },
      { id: 'reset', title: 'Reset a sign-in only after a call back', minutes: 5, stops: 'Fast resets by chat or mail.', how: 'Call the person on the number that you have. A voice on an incoming call proves nothing.' },
      { id: 'pasted', title: 'Pasted one? Disconnect the computer', minutes: 60, stops: 'Work on that computer.', after: true, how: 'Turn off Wi-Fi and keep the power on. Change passwords from another device. Then follow the order under “Break-ins that run by themselves”.' }],
    avoid: ['Do not blame the person. You want the next report fast.'],
    sources: [src('Microsoft', '2026-12-08', 'https://www.microsoft.com/en-us/security/blog/2026/12/08/clickfix-campaign-targets-crypto-users-with-ai-coding-agent/'), src('CISA', '2025', 'https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a')] },

  { id: 'private-ai', group: 'people', icon: 'eye-slash', title: 'Company data in private AI accounts', proof: 'survey', needs: ['team'],
    happens: '67% of people who use AI at work do it with an account that the company does not control.',
    rules: [],
    steps: [
      { id: 'tool', title: 'Give the team one approved AI tool', minutes: 30, stops: 'Nothing.', how: 'Use company accounts, so you can end access when a person leaves.' },
      { id: 'rule', title: 'Write one rule for company data', minutes: 10, stops: 'Customer data, keys and contracts in private accounts.', how: 'For example: “Customer data, keys and contracts go only into our approved tool.”' },
      { id: 'training', title: 'Check the setting for training on your data', minutes: 5, stops: 'Nothing.', how: 'Look under data or privacy settings of the tool. Turn training off for company accounts.' }],
    avoid: ['Do not forbid AI without a replacement. People then hide it.'],
    sources: [src('Verizon', '2026', 'https://www.verizon.com/business/resources/executivebriefs/2026-dbir-executive-summary.pdf')] },

  { id: 'bots', group: 'people', icon: 'funnel', title: 'Bots that wear your site down', proof: 'real',
    happens: 'AI crawlers, fake accounts and floods of requests cost money and time. AI is not the cause of most floods.',
    rules: [],
    steps: [
      { id: 'cache', title: 'Cache the pages that cost the most', minutes: 60, stops: 'Nothing. Changes show a little later.', how: 'Search, filters and exports cost the most. Let your CDN or web server keep the answer for a few minutes.' },
      { id: 'costly', title: 'Limit costly actions for each account', minutes: 60, stops: 'Accounts that ask too often.', how: 'Uploads, exports, AI features and mail. Ask for a confirmed email address before the first one.' },
      { id: 'attack', title: 'Under a flood? Turn on Under Attack mode', web: { how: 'It works for sites behind Cloudflare. Turn it off again when the flood ends.' }, minutes: 5, stops: 'Fast first visits. Each visitor sees a short check.', after: true, action: { kind: 'shield', label: 'Turn on for an hour', shield: 'under_attack', minutes: 60 }, how: 'It works for sites behind Cloudflare. It ends by itself after an hour.' }],
    avoid: ['Do not block all bots. Search engines and uptime checks are bots.'],
    sources: [src('Wikimedia', '2025-04-01', 'https://diff.wikimedia.org/2025/04/01/how-crawlers-impact-the-operations-of-the-wikimedia-projects/'), src('Cloudflare', '2026', 'https://blog.cloudflare.com/ddos-threat-report-2026-q3/')] },

  // ---------- Macs and iPhones ----------
  { id: 'apple-updates', group: 'apple', icon: 'download-simple', title: 'iPhones and Macs that miss updates', proof: 'real', needs: ['apple'],
    happens: 'Criminals can break into an old iPhone when it only opens a web page. The two attack kits that Google described in 2026 fail on the newest iOS.',
    rules: [],
    steps: [
      { id: 'install', title: 'Install the newest update on each iPhone, iPad and Mac', minutes: 30, stops: 'The device, during the update.',
        how: 'Back up the device first. iPhone and iPad: open Settings, General, Software Update. Mac: open System Settings, General, Software Update. In December 2026 Apple fixed a hole in iPhones that attackers may already have used.' },
      { id: 'automatic', title: 'Let updates install by themselves', minutes: 5, stops: 'Nothing. A device can restart at night.',
        how: 'On the Software Update page, open Automatic Updates and turn on each switch. Then open Privacy & Security, Background Security Improvements, and turn on Automatically Install. It brings small security fixes between the updates.' },
      { id: 'replace', title: 'Replace devices that cannot get the newest system', minutes: 120, stops: 'The old device. Copy your data first.',
        how: 'iOS 27 needs an iPhone 11 or newer. macOS 27 needs a Mac with an Apple chip. Older systems get some fixes, but not all of them. Start with a device that gets no updates at all. Keep work and banking off it until then.' },
      { id: 'notice', title: 'Did Apple warn you about spyware? Check the warning first', minutes: 30, stops: 'With Lockdown Mode: most attachments in Messages and parts of some websites.', after: true,
        how: '1. Do not open a link in the message. Type account.apple.com yourself and sign in. A true warning shows at the top of the page. No warning there? The message is fake. 2. Update the device. 3. Open Settings, Privacy & Security, and turn on Lockdown Mode. Do it on each device. It blocks many ways in. 4. Get help from a security expert. Journalists and activists can ask Access Now, a group that helps them day and night.' }],
    avoid: ['Do not install an update from a web page, a mail or a pop-up. Apple’s updates come only through the settings of the device.'],
    sources: [src('Apple', '2026-12-21', 'https://support.apple.com/en-us/150281'), src('Google', '2026-03-04', 'https://cloud.google.com/blog/topics/threat-intelligence/coruna-powerful-ios-exploit-kit'), src('Google', '2026-03-18', 'https://cloud.google.com/blog/topics/threat-intelligence/darksword-ios-exploit-chain'), src('Apple on spyware warnings', '2026-08-13', 'https://support.apple.com/en-us/102174')] },

  { id: 'mac-fakes', group: 'apple', icon: 'laptop', title: 'Fake apps and other ways into a Mac', proof: 'real', needs: ['apple'],
    happens: 'A fake app or a pasted command copies your passwords, your files and your open sign-ins. Attackers copied the pages of ChatGPT and Claude Code for this.',
    rules: [],
    steps: [
      { id: 'sources', title: 'Get apps from the App Store or the maker’s own site', minutes: 5, stops: 'Nothing.',
        how: 'Type the address yourself. An ad above the search results can lead to a copy of the site. Paste a command into Terminal only from the maker’s own instructions. Do not wait for a warning from macOS. Often none appears.' },
      { id: 'start', title: 'Turn off start-up items that you do not know', minutes: 10, stops: 'The programs that you turn off.',
        how: 'Open System Settings, General, Login Items. Look up each unknown name on the web before you turn it off. Keep your VPN and your remote access. Then open Device Management, also under General. A profile there can change the settings of the Mac. You do not know a profile? Ask who looks after your computers before you remove it.' },
      { id: 'extensions', title: 'Remove browser extensions that you do not use', minutes: 10, stops: 'The extensions that you remove.',
        how: 'Many extensions can read each page that you open, your mail too. Safari: open Settings, Extensions. Chrome: type chrome://extensions in the address bar. Look in each browser that you use.' },
      { id: 'sharing', title: 'Turn on the firewall and turn off sharing', minutes: 5, stops: 'Shared files and remote access that you turn off.',
        how: 'Do this while you sit at the Mac, so you cannot lock yourself out. Open System Settings, Network, Firewall, and turn it on. Then open General, Sharing, and turn off what you do not use. Do you reach this Mac from other places? Leave Screen Sharing or Remote Login on, and test it before you go.' },
      { id: 'ssh-keys', title: 'Do you use SSH keys? Give each one a passphrase', minutes: 10, stops: 'Scripts that use the key without a person.',
        how: 'SSH keys are files that open your servers. A long passphrase protects a stolen copy of the file. Save the passphrase in your password manager first. Then run the commands in Terminal, with the name of your own key file. Did someone copy the key already? Make a new key and test it. Then delete the old one from each server.', commands: ['ls ~/.ssh', 'ssh-keygen -p -f ~/.ssh/id_ed25519'] },
      { id: 'taken', title: 'Someone got into your Mac? Follow one order', minutes: 240, stops: 'The Mac, until you set it up again.', after: true,
        how: '1. Turn off Wi-Fi and unplug the network cable. Is the Mac far away? Ask a person there to do it. 2. Is money at risk? Call the bank. 3. Do the police or an insurer need evidence? Ask them now, before you change anything on the Mac. 4. Take another device. Change the password of your mail account first, then each password that was saved on the Mac. In each account, sign out all other devices. 5. Do you use SSH keys or access tokens? Make new ones on the other device and test them. Then delete the old ones on each server and service. 6. Copy documents, photos, mail, notes and code to an empty disk. Check that they open. 7. Erasing deletes everything on the Mac, saved passwords too. Check that you have them somewhere else. Then erase it and install macOS again. 8. Copy your files back and download each app again from its maker. Keep the disk for some months.' }],
    avoid: ['Do not type your Mac password into a window that you did not expect. That password also opens your saved passwords.'],
    sources: [src('Microsoft', '2026-05-06', 'https://www.microsoft.com/en-us/security/blog/2026/05/06/clickfix-campaign-uses-fake-macos-utilities-lures-deliver-infostealers/'), src('Cloud Security Alliance', '2026-03-16', 'https://labs.cloudsecurityalliance.org/research/csa-research-note-macsync-clickfix-macos-ai-tool-infostealer/'), src('Apple on pasted commands', '2026', 'https://support.apple.com/guide/security/sece3b202c4b/web')] },

  { id: 'apple-lost', group: 'apple', icon: 'device-mobile', title: 'A lost or stolen iPhone or Mac', proof: 'real', needs: ['apple'],
    happens: 'A thief who saw your passcode can open the phone, change your Apple Account and lock you out. AI is not the cause.',
    rules: [],
    steps: [
      { id: 'delay', title: 'Turn on Stolen Device Protection on each iPhone', minutes: 5, stops: 'The passcode for saved passwords: only Face ID or Touch ID opens them. Some account changes take an hour.',
        how: 'Open Settings, Face ID & Passcode, Stolen Device Protection. Choose Always, so that it also works at home and in the office. Is the switch missing? Turn on two-factor sign-in and Find My first. Then open Privacy & Security, Location Services, System Services, and turn on Significant Locations. Before you sell the phone, turn this protection off.' },
      { id: 'find', title: 'Check that Find My is on', minutes: 5, stops: 'Nothing.',
        how: 'iPhone: open Settings, tap your name, then Find My. Mac: open System Settings, click your name, then iCloud, and look for Find My Mac. You can lock or erase a lost device from afar only if this was on before.' },
      { id: 'backup', title: 'Back up each iPhone and Mac', minutes: 30, stops: 'Nothing.',
        how: 'iPhone: open Settings, tap your name, then iCloud, iCloud Backup. Mac: connect an empty disk, because the Mac may erase it. Open System Settings, General, Time Machine. Choose an encrypted backup and save its password in another place. Unplug the disk afterwards, so an attacker cannot erase it. Restore one file to see that it works.' },
      { id: 'passcode', title: 'Use a longer passcode', minutes: 5, stops: 'Nothing.',
        how: 'Open Settings, Face ID & Passcode, Change Passcode. Take more than six digits, or a word with numbers. Write it down in a place that you can reach without the phone. If you forget it, you must erase the phone. In public, use Face ID or Touch ID, so nobody sees the passcode.' },
      { id: 'filevault', title: 'Turn on FileVault and a fast screen lock on each Mac', minutes: 10, stops: 'Automatic sign-in. After each restart, also after an update at night, the Mac waits for your password.',
        how: 'Does this Mac work as a server? Then a person must be able to reach it after each restart. Open System Settings, Privacy & Security, FileVault. It keeps the files closed without your password. Keep the recovery key away from the Mac. If you lose the password and the key, the files are gone. Then open Lock Screen. Let the display turn off after five minutes and ask for the password immediately.' },
      { id: 'manage', title: 'Manage the company’s devices in one place', minutes: 240, stops: 'Settings that the company locks. Some used devices must be erased before you can add them.', only: { team: ['yes', 'unsure'] },
        how: 'A device manager can lock or erase a lost device and turn on FileVault. Apple has one: sign up your company at business.apple.com. Back up each device before you add it. Do it before one is lost, and test the lock on a device that is empty.' },
      { id: 'lost', title: 'Is it gone? Mark it as lost now', minutes: 15, stops: 'The device.', after: true,
        how: '1. Open iCloud.com/find on another device. You need no code from the lost phone to sign in. Choose the device, then Mark as Lost. Did someone steal it? Leave your phone number out of the message. 2. Could someone know the passcode? Change the password of your Apple Account now. Was Stolen Device Protection off too? Then erase the phone at once. You cannot undo that, and you lose what has no backup. 3. Ask your mobile provider to block the SIM. 4. Report a theft to the police. Do not go after the thief. 5. Open your mail and work accounts and sign this device out. 6. If you will not get it back, erase it and leave it in Find My.' }],
    avoid: ['Do not remove a stolen device from Find My. That also removes the lock that stops the thief from selling it.', 'Do not open a link in a message that says Apple found your phone. Apple never sends one. Look at iCloud.com/find yourself.'],
    sources: [src('Apple on Stolen Device Protection', '2026-12-01', 'https://support.apple.com/en-us/120340'), src('Apple on a stolen iPhone', '2026-06-24', 'https://support.apple.com/en-us/120837'), src('Apple on FileVault', '2026', 'https://support.apple.com/guide/mac-help/protect-data-on-your-mac-with-filevault-mh11785/mac')] },

  { id: 'apple-account', group: 'apple', icon: 'user-circle', title: 'A stolen Apple Account', proof: 'real', needs: ['apple'],
    happens: 'A caller says they are from Apple and asks for the code that just arrived. The code opens your account, with your photos and backups.',
    rules: [],
    steps: [
      { id: 'code', title: 'Never give a code or a password to a caller', minutes: 5, stops: 'Nothing.',
        how: 'Apple never asks for them on the phone, in a message or on a web page that it sends you. Someone asks? Hang up. Then open support.apple.com yourself and contact Apple there. Tell the people around you too.' },
      { id: 'devices', title: 'Remove devices and phone numbers that you do not know', minutes: 10, stops: 'iCloud on the devices that you remove.',
        how: 'Sign in at account.apple.com and open Devices. Then check the phone numbers and mail addresses of the account. Whoever has one of them can try to reset your password. Keep at least one number that works, because your codes go there.' },
      { id: 'recovery', title: 'Add a recovery contact', minutes: 5, stops: 'Nothing.',
        how: 'Choose a person whom you trust and who has an Apple device. Open Settings, tap your name, then Sign-In & Security, Recovery Contacts. This person can give you a code when you are locked out. They cannot see your data.' },
      { id: 'encrypt', title: 'Turn on Advanced Data Protection for iCloud', minutes: 10, stops: 'iCloud.com in the browser. Apple also cannot restore this data for you.',
        how: 'With it, only your own devices can read your backups, photos and notes in iCloud. Add the recovery contact first. Update old devices, or remove them from the account. Then open Settings, tap your name, then iCloud, Advanced Data Protection. An account that a company manages cannot use it.' },
      { id: 'security-keys', title: 'Use two security keys for your Apple Account', minutes: 20, stops: 'Sign-in with a code. Apple signs out devices that are too old or that you did not use for 90 days.',
        how: 'A security key is a small stick that you plug in or hold to the phone. A caller cannot get it from you. Open Settings, tap your name, then Sign-In & Security, Two-Factor Authentication, Security Keys. Keep the two in different places. If you lose both and all your devices, you can lose the account for good. An account that a company manages cannot use them.' },
      { id: 'taken', title: 'Someone took your account? Follow one order', minutes: 45, stops: 'Nothing.', after: true,
        how: '1. Take a device that is still signed in. Open Settings, tap your name, then Sign-In & Security, and change the password. 2. That fails? Go to iforgot.apple.com. 3. Sign in at account.apple.com. Remove each device, number and address that is not yours. 4. Remove recovery contacts and security keys that you did not add. Do you have a recovery key? Make a new one, write it down and keep it away from your devices. 5. Check that nobody forwards your mail. Ask your mobile provider the same about calls and messages. 6. Open reportaproblem.apple.com and look for purchases that are not yours.' }],
    avoid: ['Do not turn off Stolen Device Protection or two-factor sign-in because a caller asks for it.'],
    sources: [src('Apple on fake calls', '2026-06-15', 'https://support.apple.com/en-us/102568'), src('Apple on a taken account', '2025-12-05', 'https://support.apple.com/en-us/102560'), src('Malwarebytes', '2026-02-06', 'https://www.malwarebytes.com/blog/news/2026/02/apple-pay-phish-uses-fake-support-calls-to-steal-payment-details'), src('Apple on security keys', '2026-11-04', 'https://support.apple.com/en-us/102637')] },

  // ---------- Devices ----------
  { id: 'gadgets', group: 'devices', icon: 'television', title: 'Cameras, TV boxes, fridges and other gadgets', proof: 'real', needs: ['devices'],
    happens: 'Old devices join botnets or give a way into the office network. Some cheap TV boxes come infected. AI is not the cause.',
    rules: [],
    steps: [
      { id: 'list', title: 'List the devices and choose where each one belongs', web: { how: 'Walk through the rooms once. Choose for each device: off, on a guest network, or with its operator.' }, minutes: 10, stops: 'Nothing.', done: 'devices', action: { kind: 'device', label: 'Add a device' }, how: 'Walk through the rooms once. For each device cState shows the best place: off, on a guest network, or with its operator.' },
      { id: 'off', title: 'Take devices off Wi-Fi that work without it', minutes: 5, stops: 'App control, alerts and updates of the device.', how: 'First ask: does it warn anyone? A fridge for medicine can. If not, delete the Wi-Fi on the device itself. Some devices join a known network again after a power cut.' },
      { id: 'tv-box', title: 'Unplug no-name TV boxes for good', minutes: 5, stops: 'The box.', how: 'Some are infected before you buy them. A reset does not help.' },
      { id: 'guest', title: 'Put the rest on a guest network', minutes: 20, stops: 'Casting and control from the main network. Use the app of the device.', how: 'Turn on the guest network in the router. Move cameras, TVs and speakers there, so they cannot reach your computers. A printer that people print to stays on the main network. Block its internet access in the router.' },
      { id: 'router', title: 'Turn off remote access on the router', minutes: 10, stops: 'Viewing cameras from outside, until you use a VPN.', how: 'Also turn off automatic port opening. Routers call it UPnP.' }],
    avoid: ['Do not disconnect a thing that warns or protects people. Examples are alarms, security cameras, lifts, medical devices, heating and door locks. Ask the person who runs it.', 'Do not bring an old device back online without its updates.'],
    sources: [src('NCSC UK', '2025', 'https://www.ncsc.gov.uk/guidance/smart-devices-in-the-home'), src('Consumer Reports', '2025', 'https://innovation.consumerreports.org/the-last-hurrah-how-to-handle-and-harden-unsupported-iot-devices/'), src('FBI', '2026-03-12', 'https://www.ic3.gov/PSA/2026/PSA260312')] },

  // ---------- Safety net ----------
  { id: 'backups', group: 'net', icon: 'archive', title: 'Backups that an attacker can delete', proof: 'real', ask: 'backups',
    happens: 'Attackers delete the backups first. With the same account, that takes one command.',
    rules: [],
    steps: [
      { id: 'first', title: 'Make a first backup today', minutes: 60, stops: 'Nothing.', only: { backups: ['no'] }, how: 'Start with the database and the files that people uploaded. Copy them to another provider or to a disk that you unplug.' },
      { id: 'separate', title: 'Check that production cannot delete the backups', minutes: 20, stops: 'Nothing.', how: 'Ask one question: can the account that runs production delete the backups? If yes, move them to another account first.' },
      { id: 'offline', title: 'Keep one copy offline or locked', minutes: 30, stops: 'Deleting old copies early.', how: 'Storage providers call it object lock or immutable backup. A disk in a drawer works too.' },
      { id: 'restore', title: 'Restore one file today', minutes: 15, stops: 'Nothing.', how: 'Restore the whole system once a quarter. Until you restore a backup, you do not know that it works.' },
      { id: 'watch', title: 'Watch the backup job', web: { how: 'Let the job send you a message when it ends. No message: look at the job on the same day. This proves that the job ran, not that a restore works.' }, minutes: 5, stops: 'Nothing.', done: 'backup', action: { kind: 'monitor', label: 'Watch a backup job' }, how: 'cState gives you an address. The job calls it when it ends. No call: you get an alert. This proves that the job ran, not that a restore works.' }],
    avoid: ['Do not count a copy on the same disk or in the same account.'],
    sources: [src('CISA', '2025', 'https://www.cisa.gov/stopransomware/ransomware-guide'), src('Sysdig', '2026', 'https://www.sysdig.com/blog/jadepuffer-agentic-ransomware-for-automated-database-extortion')] },

  { id: 'quantum', group: 'net', icon: 'hourglass-medium', title: 'Traffic saved today, read later', proof: 'expected',
    happens: 'An attacker can store your encrypted traffic now and open it later with a quantum computer. AI brings the date closer. In December 2026 OpenAI and Anthropic each found weaknesses in the mathematics behind some cryptography in use today. The new post-quantum standards are not affected.',
    rules: ['surface:quantum', 'server:quantum'],
    steps: [
      { id: 'web', title: 'Turn on the post-quantum exchange for websites', minutes: 30, stops: 'Nothing. Old browsers use the classic exchange.', check: ['surface:quantum'], action: open('surface', 'Open surface'), how: 'Ask your hosting company if X25519MLKEM768 is on. Cloudflare has it on. Your own nginx needs OpenSSL 3.5 or newer and the line below in its server block. Test the settings before you reload.', commands: ['openssl version', 'ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;', 'sudo nginx -t && sudo systemctl reload nginx'] },
      { id: 'ssh', title: 'Use the post-quantum exchange for SSH', minutes: 20, stops: 'Nothing. Old clients use the classic exchange.', check: ['server:quantum'], action: open('servers', 'Open servers'), how: 'OpenSSH 9.0 and newer has it on by default. Update both sides, and remove an old KexAlgorithms line from the settings.', commands: ['sudo sshd -T | grep kexalgorithms', 'ssh -v YOUR_SERVER 2>&1 | grep "kex: algorithm"'] },
      { id: 'vpn', title: 'Ask your VPN vendor, or add a shared key to WireGuard', minutes: 30, stops: 'The VPN, until both sides have the key.', how: 'WireGuard has no post-quantum exchange of its own. Make one key and write it on both sides as PresharedKey. Then a quantum computer does not open the stored traffic.', commands: ['wg genpsk'] },
      { id: 'suppliers', title: 'Ask suppliers what works in production today', minutes: 15, stops: 'Nothing.', how: 'Ask since when it is on. Start with the supplier that holds the data that must stay secret the longest.' }],
    avoid: ['Do not turn off the classic exchange. Use both together. That is what “hybrid” means.'],
    sources: [src('OpenAI and Anthropic', '2026-12', 'https://openai.com/index/joint-statement-recent-advances-cryptography/'), src('NSA', '2026-12-01', 'https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF'), src('Microsoft', '2026-12-18', 'https://www.microsoft.com/en-us/security/blog/2026/12/18/accelerating-the-transition-to-stronger-cryptography/')] },
];

// The device list: what a person can type, where it belongs, and what stops. lane is the advice. leave means: ask who runs it first.
export const deviceKinds = [
  { id: 'kitchen', name: 'Fridge, oven, washing machine or kettle', lane: 'off', advice: 'Take it off Wi-Fi, unless it warns someone about temperature or water.', stops: 'App control, alerts and updates.' },
  { id: 'tv-box', name: 'No-name TV box', lane: 'off', advice: 'Unplug it and do not use it again.', stops: 'The box.' },
  { id: 'camera', name: 'Camera without a security job', lane: 'only_you', advice: 'View it on your own network only, or through a VPN.', stops: 'Viewing from outside, cloud copies and updates.' },
  { id: 'storage', name: 'Network storage', lane: 'only_you', advice: 'Keep it on your own network, and reach it through a VPN.', stops: 'Access from outside.' },
  { id: 'printer', name: 'Printer, meeting screen or office TV', lane: 'only_you', advice: 'Block its internet access in the router.', stops: 'Scan to email and updates.' },
  { id: 'old-computer', name: 'Computer, phone or tablet without updates', lane: 'off', advice: 'Take it off every network, and sign in to nothing on it.', stops: 'Mail and web on it.' },
  { id: 'router', name: 'Router or firewall without updates', lane: 'everyone', advice: 'Turn off remote management today, then replace it.', stops: 'The internet, during the change. Save the old settings first.' },
  { id: 'machine', name: 'Machine or building controller', lane: 'only_you', leave: true, advice: 'Remove its direct internet link together with the operator.', stops: 'Remote service, until a VPN works.' },
  { id: 'safety', name: 'Alarm, security camera, lift, heating, door lock, medical device or card terminal', lane: 'everyone', leave: true, advice: 'Leave it on. Ask the person who runs it.', stops: 'Ask first.' },
  { id: 'other', name: 'Something else', lane: 'only_you', advice: 'Does it work without the internet? Then take it off.', stops: 'Whatever it does online.' },
];

// Which AI products and ports count as an AI server. surface-data.js and servers.js know how to find them.
export const aiProducts = new Set(['Ollama', 'Open WebUI', 'vLLM', 'LocalAI', 'Langflow', 'Flowise', 'Dify', 'ComfyUI', 'LiteLLM', 'Gradio', 'MCP server', 'n8n', 'Jupyter', 'LM Studio']);
export const aiPorts = { 4000: 'LiteLLM', 5678: 'n8n', 7860: 'Gradio or Langflow', 8188: 'ComfyUI', 11434: 'Ollama' };
export const edgeProducts = new Set(['Ivanti Connect Secure', 'Citrix Gateway', 'FortiGate', 'GlobalProtect', 'SonicWall']);

// One key for each finding, for example "surface:admin:ai". The catalogue gives each key one owner.
export function ruleKey(finding, advisory) {
  const { kind, key = '' } = finding, rule = String(finding.rule || '').replace(/^pentest-/, '');
  if (kind === 'advisory') return advisory?.malicious ? 'advisory:malicious' : 'advisory:bug';
  if (kind === 'secret') return 'secret:any';
  if (kind === 'ai' || kind === 'import') return kind + ':code';
  if (kind === 'pattern') return /^ai-tool/.test(rule) ? 'pattern:ai-tool' : 'pattern:code';
  if (kind === 'pentest') return 'pentest:' + (owners.has('pentest:' + rule) ? rule : 'other');
  if (kind === 'surface' && rule === 'admin') return aiProducts.has(key) ? 'surface:admin:ai' : edgeProducts.has(key) ? 'surface:admin:edge' : 'surface:admin';
  if (kind === 'surface' && rule === 'port') return aiPorts[key] ? 'surface:port:ai' : 'surface:port';
  if (kind === 'server' && rule === 'listener') return aiPorts[key] ? 'server:listener:ai' : 'server:listener';
  if (kind === 'surface' && rule === 'file') return finding.severity === 'critical' ? 'surface:file:keys' : 'surface:file';
  if (kind === 'surface' && rule === 'script-secret') return key.startsWith('db:') ? 'surface:script-secret:db' : 'surface:script-secret';
  return `${kind}:${rule}`;
}

// These rules have no threat on purpose. They are of level info or low.
export const loose = new Set(['surface:private', 'surface:source-map', 'surface:version-shown']);
export const owners = new Map();
for (const threat of threats) for (const rule of threat.rules) {
  if (owners.has(rule)) throw new Error(`The rule ${rule} belongs to ${owners.get(rule)} and to ${threat.id}.`);
  owners.set(rule, threat.id);
}
for (const threat of threats) for (const step of threat.steps) for (const rule of step.check || []) if (owners.get(rule) !== threat.id) throw new Error(`The step ${threat.id}/${step.id} checks ${rule}, which is not a rule of this threat.`);
