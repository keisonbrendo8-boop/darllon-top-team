const CACHE='darllon-top-team-v17';
const CORE=['./','./index.html','./manifest.webmanifest','./icon-192.png','./icon-512.png'];

self.addEventListener('install',event=>{
 event.waitUntil(
  caches.open(CACHE)
   .then(cache=>cache.addAll(CORE))
   .then(()=>self.skipWaiting())
 );
});

self.addEventListener('activate',event=>{
 event.waitUntil(
  caches.keys()
   .then(keys=>Promise.all(keys.filter(key=>key!==CACHE).map(key=>caches.delete(key))))
   .then(()=>self.clients.claim())
 );
});

self.addEventListener('fetch',event=>{
 if(event.request.method!=='GET')return;
 const url=new URL(event.request.url);
 if(url.origin!==location.origin)return;

 // Sempre busca a página HTML na rede primeiro para evitar manter a interface antiga.
 if(event.request.mode==='navigate'){
  event.respondWith(
   fetch(event.request,{cache:'no-store'})
    .then(response=>{
     if(response.ok){
      const copy=response.clone();
      caches.open(CACHE).then(cache=>cache.put('./index.html',copy));
     }
     return response;
    })
    .catch(()=>caches.match('./index.html'))
  );
  return;
 }

 event.respondWith(
  caches.match(event.request).then(cached=>cached||fetch(event.request).then(response=>{
   if(response.ok){
    const copy=response.clone();
    caches.open(CACHE).then(cache=>cache.put(event.request,copy));
   }
   return response;
  }).catch(()=>caches.match('./index.html')))
 );
});
