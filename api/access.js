import {requireValue} from './errors.js';
// monitors: add, change, run and archive checks. It is a part of control, without on-call, channels and exports with secrets.
export const roles=Object.freeze({owner:['read','write','respond','control','admin','security'],editor:['read','write','monitors','respond'],responder:['read','respond'],viewer:['read'],agent:['agent']});
// A signed-in user of any role can hold the extra "security" permission (set by an admin on the user).
export function capabilities(principal){if(!principal?.role)return principal?.scopes || [];const base=roles[principal.role] || [];return principal.security&&!base.includes('security')?[...base,'security']:base;}
export function allowed(principal,scope){const scopes=capabilities(principal);return scopes.includes(scope)||scope==='respond'&&(scopes.includes('write')||scopes.includes('control'))||scope==='monitors'&&scopes.includes('control')||scope==='agent'&&allowed(principal,'respond');}
export function authorize(principal,scope){requireValue(principal&&allowed(principal,scope),'Principal cannot perform this action.',403);}
// Internal schedulers and local setup call services without an HTTP principal.
export function serviceAccess(principal,scope){if(principal&&typeof principal==='object')authorize(principal,scope);}
