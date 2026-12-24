#!/usr/bin/env node
// Looks at a folder and says as JSON if it is the repository of a cState page. The app asks this before it adds the page.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { readSite } from '../setup/site.js';

const git = (folder, ...args) => { try { return execFileSync('git', ['-C', folder, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim(); } catch { return ''; } };
const say = value => console.log(JSON.stringify(value));
try {
  const folder = path.resolve(process.argv[2] || '.'), site = readSite(folder), root = git(folder, 'rev-parse', '--show-toplevel');
  if (!fs.existsSync(folder)) say({ problem: 'This folder does not exist.' });
  else if (!root) say({ problem: 'This folder is not a git repository.' });
  else if (!site || !site.systems.length && !fs.existsSync(path.join(folder, 'content', 'issues'))) say({ problem: 'This is not the repository of a cState page. It needs a Hugo config with your systems, or a content/issues folder.' });
  else if (fs.realpathSync(root) !== fs.realpathSync(folder)) say({ problem: `Choose the top folder of the repository: ${root}` });
  else {
    const branch = git(folder, 'symbolic-ref', '--short', 'HEAD'), remote = git(folder, 'remote', 'get-url', 'origin').replace(/(\w:\/\/)[^/@\s]+@/, '$1');
    if (!branch) say({ problem: 'The repository is not on a branch. Check out the branch that your page is built from.' });
    else if (!remote) say({ problem: 'The repository has no remote named origin, so a post cannot reach your page.' });
    else say({ title: site.title, url: site.url && !/\b(?:example\.(?:com|org|net)|localhost)\b/.test(site.url) ? site.url : null, branch, remote, systems: site.systems.length, posts: (() => { try { return fs.readdirSync(path.join(folder, 'content', 'issues')).filter(name => name.endsWith('.md') && !name.startsWith('_')).length; } catch { return 0; } })() });
  }
} catch (error) { say({ problem: error.message }); }
