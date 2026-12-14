import {requireValue} from './errors.js';
export const roles=Object.freeze({owner:['read','write','respond','control','admin'],editor:['read','write','respond'],responder:['read','respond'],viewer:['read'],agent:['agent']});
export function capabilities(principal){return principal?.role?roles[principal.role] || []:principal?.scopes || [];}
export function allowed(principal,scope){const scopes=capabilities(principal);return scopes.includes(scope)||scope==='respond'&&(scopes.includes('write')||scopes.includes('control'))||scope==='agent'&&allowed(principal,'respond');}
export function authorize(principal,scope){requireValue(principal&&allowed(principal,scope),'Principal cannot perform this action.',403);}
// Internal schedulers and local setup call services without an HTTP principal.
export function serviceAccess(principal,scope){if(principal&&typeof principal==='object')authorize(principal,scope);}
