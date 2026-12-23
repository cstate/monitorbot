import webpush from 'web-push';
import { createDelivery, sendChat } from './delivery.js';
import { sign } from '../api/events.js';

export function createSubscriberDelivery({ env = process.env, fetchImpl = fetch, mailTransport, pushImpl = webpush, targets = [] } = {}) {
  const direct = createDelivery({ env, fetchImpl, mailTransport });
  return async (message, subscriber) => {
    const text = `${message.body}${message.manageURL ? `\n\nManage or unsubscribe: ${message.manageURL}` : ''}`;
    if (['email', 'sms'].includes(subscriber.channel)) return direct({ ...message, channel: subscriber.channel, body: text }, subscriber);
    if (subscriber.channel === 'web-push') return pushImpl.sendNotification(subscriber.subscription, JSON.stringify({ title: message.title, body: message.body, url: env.MONITORBOT_PUBLIC_SITE_URL }), {
      TTL: 3600, timeout: 15000, vapidDetails: { subject: env.MONITORBOT_VAPID_SUBJECT, publicKey: env.MONITORBOT_VAPID_PUBLIC_KEY, privateKey: env.MONITORBOT_VAPID_PRIVATE_KEY } });
    const target = targets.find(t => t.id === subscriber.targetId);
    if (!target) throw new Error('Subscriber delivery target is no longer configured.');
    if (target.kind !== 'webhook') return sendChat(target, message, fetchImpl, env);
    const raw = JSON.stringify({ id: message.id, type: message.type, data: message.event }), timestamp = String(Math.floor(Date.now() / 1000));
    const response = await fetchImpl(target.url, { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(15000), body: raw,
      headers: { 'Content-Type': 'application/json', 'X-CState-Delivery': message.id, 'X-CState-Timestamp': timestamp, 'X-CState-Signature': sign(target.secret, timestamp, message.id, raw) } });
    await response.body?.cancel(); if (!response.ok) throw new Error('Subscriber webhook delivery failed.');
  };
}
