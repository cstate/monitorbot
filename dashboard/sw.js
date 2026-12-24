// Cache the application shell only. Private API responses and mutations are never cached or queued.
const version='cstate-monitorbot-shell-v8';
const files=['/dashboard/','/dashboard/style.css','/dashboard/app.mjs','/dashboard/operations.mjs','/dashboard/form-tools.mjs','/dashboard/monitor-form.mjs','/dashboard/response-view.mjs','/dashboard/team-view.mjs','/dashboard/inbox-view.mjs','/dashboard/channels-view.mjs','/dashboard/skills-view.mjs','/dashboard/oncall-manage.mjs','/dashboard/ui.mjs','/dashboard/security-view.mjs','/dashboard/security-responses.mjs','/dashboard/security-updates.mjs','/dashboard/security-servers.mjs','/dashboard/security-surface.mjs','/dashboard/security-tests.mjs','/dashboard/security-threats.mjs','/dashboard/security-setup.mjs','/dashboard/icon.svg','/dashboard/manifest.webmanifest'];
self.addEventListener('install',event=>event.waitUntil(caches.open(version).then(cache=>cache.addAll(files))));
self.addEventListener('activate',event=>event.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(k=>k.startsWith('cstate-monitorbot-shell-')&&k!==version).map(k=>caches.delete(k)))).then(()=>self.clients.claim())));
self.addEventListener('fetch',event=>{
 const url=new URL(event.request.url);
 if(event.request.method!=='GET'||url.origin!==self.location.origin||url.search||!files.includes(url.pathname))return;
 event.respondWith(fetch(event.request).then(response=>{if(response.ok){const copy=response.clone();caches.open(version).then(cache=>cache.put(event.request,copy));}return response;}).catch(()=>caches.match(event.request).then(response=>response || Response.error())));
});
