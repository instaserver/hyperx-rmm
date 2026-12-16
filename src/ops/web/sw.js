// Never cache private telemetry or the authenticated HTML shell. Network-only by design.
self.addEventListener('install',()=>self.skipWaiting());
self.addEventListener('activate',event=>event.waitUntil(self.clients.claim()));
self.addEventListener('fetch',event=>{if(event.request.method==='GET'&&new URL(event.request.url).origin===self.location.origin)event.respondWith(fetch(event.request,{cache:'no-store'}));});
// HX RMM PUSH 1.0.0: browser push. The server encrypts each message for this browser; the push service only carries it.
self.addEventListener('push',event=>{
  let d={};try{d=event.data?event.data.json():{};}catch(e){d={body:event.data?event.data.text():''};}
  const approval=d.kind==='approval',opts={body:String(d.body||'').slice(0,1000),tag:String(d.tag||'hx'),renotify:true,icon:'/icon-192.png',badge:'/icon-192.png',
    timestamp:d.time?d.time*1000:Date.now(),data:{url:typeof d.url==='string'&&d.url.startsWith('/')&&!d.url.startsWith('//')?d.url:'/'},
    requireInteraction:approval||d.severity==='critical'};
  // Approving needs a fresh two-factor code, so the notification opens the Approvals page instead of approving itself.
  if(approval)opts.actions=[{action:'review',title:'Review'}];
  event.waitUntil(self.registration.showNotification(String(d.title||'HyperX RMM').slice(0,120),opts));});
self.addEventListener('notificationclick',event=>{
  event.notification.close();
  const url=new URL((event.notification.data&&event.notification.data.url)||'/',self.location.origin);
  if(url.origin!==self.location.origin)return;
  event.waitUntil((async()=>{
    for(const c of await self.clients.matchAll({type:'window',includeUncontrolled:true})){
      if(new URL(c.url).origin!==url.origin)continue;
      await c.focus();if('navigate'in c){try{return await c.navigate(url.href);}catch(e){}}return;}
    return self.clients.openWindow(url.href);})());});
// The push service replaced this browser's subscription: subscribe again with the server's key and report it.
self.addEventListener('pushsubscriptionchange',event=>{
  const H={'X-HX-Update':'1'};
  event.waitUntil((async()=>{
    const d=await (await fetch('/updates/api/push',{headers:H,credentials:'same-origin',cache:'no-store'})).json();
    if(!d.public_key)return;
    const raw=atob(d.public_key.replace(/-/g,'+').replace(/_/g,'/')+'='.repeat((4-d.public_key.length%4)%4));
    const sub=await self.registration.pushManager.subscribe({userVisibleOnly:true,applicationServerKey:Uint8Array.from(raw,c=>c.charCodeAt(0))});
    await fetch('/updates/api/push/subscribe',{method:'POST',headers:{...H,'Content-Type':'application/json'},credentials:'same-origin',body:JSON.stringify({subscription:sub.toJSON()})});
  })().catch(()=>{}));});
