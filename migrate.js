#!/usr/bin/env node
import {exportSite} from './migrations/site.js';
import {parseArgs} from 'node:util';
const [command,...args]=process.argv.slice(2),{values}=parseArgs({args,options:{directory:{type:'string'}}});
if(command!=='export-site'||!values.directory)throw new Error('Use node migrate.js export-site --directory /path/to/cstate-site > history.json. Preview/apply through the private API/dashboard.');
console.log(JSON.stringify(exportSite(values.directory),null,2));
