// The monitor on this computer has the channels of the person: the iPhone, Slack and the others. News about security goes through it.
import fs from 'node:fs';

const events = { 'security.finding': 'normal', 'security.scan': 'normal', 'security.response': 'time-sensitive', 'security.digest': 'quiet' };
/** `file` is engine.json of the cstate-monitor program: { port, token }. It is read each time, because a restart can change both. */
export function engineNotifier({ file, fetchImpl = fetch, logger = console, wait = 5000, tries = 6 }) {
  const post = async (body, left) => {
    try {
      const { port, token } = JSON.parse(fs.readFileSync(file, 'utf8'));
      const answer = await fetchImpl(`http://127.0.0.1:${Number(port)}/v1/alerts`, { method: 'POST', headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' }, body, signal: AbortSignal.timeout(10000) });
      if (answer.ok) return true;
      throw new Error('it answered with status ' + answer.status);
    } catch (error) {
      if (left > 1) { setTimeout(() => post(body, left - 1), wait).unref(); return false; }
      logger.error('The monitor on this computer did not take a security alert: ' + error.message); return false;
    }
  };
  return (event, subject) => {
    const level = events[event]; if (!level) return;
    return post(JSON.stringify({ key: `security:${subject.id}`.slice(0, 200), title: String(subject.title || 'Security').slice(0, 200), message: subject.detail || (subject.repo ? `cState Security looked at ${subject.repo}.` : 'cState Security'),
      level: event === 'security.finding' && subject.severity === 'critical' ? 'time-sensitive' : level, source: 'cState Security' }), tries);
  };
}
