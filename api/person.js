import { signatureMatches } from '../security/github.js';

// cState Cloud calls MonitorBot with the token of a role. This header adds who the person is:
// X-CState-Person holds base64url JSON {id, name, email, exp, via?}, and X-CState-Person-Signature signs that text
// with MONITORBOT_CLOUD_WEBHOOK_SECRET. The rights stay those of the token. Only the name and the on-call member change.
// via is the AI app or the script that acts for the person. The log then says "Ada, through Claude".
// api/server.js reads the pass only on a request that also has a valid X-CState-Signature-V2 (security/github.js).
const maxLife = 5 * 60;
export function personFrom(req, secret, now = Date.now()) {
  const pass = req.headers['x-cstate-person'];
  if (!secret || typeof pass !== 'string' || pass.length > 2000 || !signatureMatches(secret, pass, req.headers['x-cstate-person-signature'])) return null;
  let person;
  try { person = JSON.parse(Buffer.from(pass, 'base64url').toString('utf8')); } catch { return null; }
  const seconds = now / 1000;
  if (!person || !/^\d{1,18}$/.test(String(person.id)) || !Number.isFinite(person.exp) || person.exp < seconds || person.exp > seconds + maxLife) return null;
  return { id: `cloud:${person.id}`, name: String(person.name || '').trim().slice(0, 100), email: String(person.email || '').trim().toLowerCase(), via: typeof person.via === 'string' ? person.via.trim().slice(0, 60) : '' };
}
// The person as a principal. The on-call member is the one with the same email address.
export function asPerson(principal, person, members = {}) {
  if (!person || !principal) return principal;
  const member = person.email && Object.values(members).find(m => typeof m.email === 'string' && m.email.trim().toLowerCase() === person.email);
  const name = person.name || member?.name || person.id;
  return { ...principal, id: person.id, name: person.via ? `${name}, through ${person.via}` : name, via: person.via || null, memberId: member?.id || principal.memberId || null, viaCloud: true };
}
