/* Garde le jeu sur le téléphone, et pose une nouvelle version entière ou rien. Écrit par outils/sceller.py : ne pas modifier à la main. */
const F=/*LISTE*/{},NOYAU=/*NOYAU*/[],C='bibitoss',cle=f=>new URL(f+'?h='+F[f],registration.scope).href;
const signe=async b=>[...new Uint8Array(await crypto.subtle.digest('SHA-256',b))].map(x=>x.toString(16).padStart(2,'0')).join('').slice(0,16);
/* un fichier n'est gardé que si c'est exactement le bon */
async function prends(f){const r=await fetch(cle(f),{cache:'no-store'});if(!r.ok)throw Error(f+' '+r.status);const b=await r.arrayBuffer();if(await signe(b)!==F[f])throw Error(f+' pas encore à jour');const q=new Response(b,{headers:{'Content-Type':r.headers.get('Content-Type')||'','Content-Length':b.byteLength}});await(await caches.open(C)).put(cle(f),q.clone());return q}
addEventListener('install',e=>e.waitUntil((async()=>{const c=await caches.open(C);for(const f of NOYAU)if(!await c.match(cle(f)))await prends(f)})()));
addEventListener('activate',e=>e.waitUntil((async()=>{const c=await caches.open(C),bon=new Set(Object.keys(F).map(cle));for(const q of await c.keys())if(!bon.has(q.url))await c.delete(q);await clients.claim()})()));
addEventListener('message',e=>{if(e.data==='va')skipWaiting()});
addEventListener('fetch',e=>{const q=e.request;if(q.method!=='GET'||q.headers.has('range'))return;const u=new URL(q.url);if(!u.href.startsWith(registration.scope))return;const f=decodeURIComponent(u.href.slice(registration.scope.length).split(/[?#]/)[0])||'index.html';if(!F[f]||/\.mp4$/.test(f))return;
 e.respondWith((async()=>{const x=await(await caches.open(C)).match(cle(f));return x||prends(f).catch(()=>fetch(q))})())});
