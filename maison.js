/* La maison : la clé, le chiffrement et la liaison entre les deux téléphones.
   Tout est chiffré ICI avant de partir. La base ne reçoit que du texte illisible ; la clé ne la quitte jamais le téléphone,
   sauf enfermée dans un code à scanner valable dix minutes et une seule fois.
   Le jeu, lui, ne connaît que window.claude.use('db') : il n'a pas à savoir ce qu'il y a derrière. */
(()=>{'use strict';
if(window.claude?.use||top!==self)return;
const BASE='https://ixtirtzmcewrurmeplec.supabase.co',PUB='sb_publishable_2M4XHYuVHQCpelYHhfBSAA_qdOjzSnm';
const R=document.documentElement;R.classList.add('attend');
const te=new TextEncoder,td=new TextDecoder,SU=crypto.subtle,dors=ms=>new Promise(r=>setTimeout(r,ms)),err=(code,m)=>Object.assign(Error(m||code),{code});
const b64=u=>{let s='';for(let i=0;i<u.length;i+=32768)s+=String.fromCharCode.apply(0,u.subarray(i,i+32768));return btoa(s)},de64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const url64=u=>b64(u).replace(/\+/g,'-').replace(/\//g,'_').replace(/=/g,''),deurl=s=>de64(s.replace(/-/g,'+').replace(/_/g,'/'));
const hasard=n=>crypto.getRandomValues(new Uint8Array(n));

/* ===== la clé ===== */
const bits=async(g,quoi,n)=>new Uint8Array(await SU.deriveBits({name:'HKDF',hash:'SHA-256',salt:te.encode('bibitoss'),info:te.encode(quoi)},g,n*8));
const graine=s=>SU.importKey('raw',s,'HKDF',false,['deriveBits']),aes=u=>SU.importKey('raw',u,'AES-GCM',false,['encrypt','decrypt']);
async function clef(s){const g=await graine(s);return{s,f:await aes(await bits(g,'fiches',32)),h:await SU.importKey('raw',await bits(g,'noms',32),{name:'HMAC',hash:'SHA-256'},false,['sign']),jeton:url64(await bits(g,'jeton',32)),canal:'m-'+url64(await bits(g,'canal',18)),noms:new Map}}
/* le nom d'une fiche devient une empreinte : la base ne sait même pas de quoi elle parle */
const nomme=async(k,p)=>{let i=k.noms.get(p);if(!i){i=url64(new Uint8Array(await SU.sign('HMAC',k.h,te.encode(p))).slice(0,18));k.noms.set(p,i)}return i};
const enferme=async(f,i,o)=>{let t=te.encode(JSON.stringify(o));const l=Math.ceil((t.length+1)/256)*256,u=new Uint8Array(l).fill(32);u.set(t);const iv=hasard(12),c=new Uint8Array(await SU.encrypt({name:'AES-GCM',iv,additionalData:te.encode(i)},f,u)),r=new Uint8Array(12+c.length);r.set(iv);r.set(c,12);return b64(r)};
const libere=async(f,i,c)=>{const u=de64(c);return JSON.parse(td.decode(await SU.decrypt({name:'AES-GCM',iv:u.subarray(0,12),additionalData:te.encode(i)},f,u.subarray(12))))};
/* le code de secours : la clé elle-même, écrite en 7 groupes de 4, avec de quoi repérer une faute */
const AL='0123456789ABCDEFGHJKMNPQRSTVWXYZ',temoin=async s=>new Uint8Array(await SU.digest('SHA-256',s))[0];
const enCode=async s=>{let n=0n;for(const x of[...s,await temoin(s)])n=n<<8n|BigInt(x);n<<=4n;let r='';for(let i=27;i>=0;i--)r+=AL[Number(n>>BigInt(i*5)&31n)];return r.match(/.{4}/g).join(' ')};
const propre=t=>t.toUpperCase().replace(/[^0-9A-Z]/g,'').replace(/O/g,'0').replace(/[IL]/g,'1');
const deCode=async t=>{t=propre(t);if(t.length!==28||/U/.test(t))return null;let n=0n;for(const c of t)n=n<<5n|BigInt(AL.indexOf(c));if(n&15n)return null;n>>=4n;const u=new Uint8Array(17);for(let i=16;i>=0;i--){u[i]=Number(n&255n);n>>=8n}const s=u.slice(0,16);return await temoin(s)===u[16]?s:null};

/* ===== la mémoire du téléphone ===== */
let mem=null;const memoire=()=>mem??=new Promise((ok,non)=>{const q=indexedDB.open('bibitoss',1);q.onupgradeneeded=()=>{q.result.createObjectStore('x');q.result.createObjectStore('f')};q.onsuccess=()=>{q.result.onversionchange=()=>q.result.close();ok(q.result)};q.onerror=()=>non(q.error);q.onblocked=()=>non(Error('mémoire occupée'))});
const range=async f=>{const d=await memoire();return new Promise((ok,non)=>{const t=d.transaction(['x','f'],'readwrite',{durability:'relaxed'});let r;t.oncomplete=()=>ok(r);t.onabort=t.onerror=()=>non(t.error);r=f(t.objectStore('x'),t.objectStore('f'))})};
const lisX=async k=>{const d=await memoire();return new Promise((ok,non)=>{const q=d.transaction('x').objectStore('x').get(k);q.onsuccess=()=>ok(q.result);q.onerror=()=>non(q.error)})};
const lisF=async()=>{const d=await memoire();return new Promise((ok,non)=>{const s=d.transaction('f').objectStore('f'),a=s.getAllKeys(),b=s.getAll();b.onsuccess=()=>ok(a.result.map((i,k)=>[i,...b.result[k]]));b.onerror=()=>non(b.error)})};
const garde=(k,v)=>{try{v==null?localStorage.removeItem(k):localStorage.setItem(k,v)}catch{}},relit=k=>{try{return localStorage.getItem(k)}catch{return null}};

/* ===== la base ===== */
async function api(f,o){const a=new AbortController,t=setTimeout(()=>a.abort(),15000);let r,j;
 try{r=await fetch(BASE+'/rest/v1/rpc/'+f,{method:'POST',headers:{apikey:PUB,'Content-Type':'application/json'},body:JSON.stringify(o),cache:'no-store',credentials:'omit',referrerPolicy:'no-referrer',signal:a.signal});j=r.status===204?null:await r.json().catch(()=>null)}catch{throw err('unavailable','réseau')}finally{clearTimeout(t)}
 if(r.ok)return j;const m=j?.message||'';if(r.status===403)throw err(m||'refus');if(r.status===404&&m==='lien')throw err('lien');if(r.status===409)throw err('conflit');if(r.status>=500||r.status===429)throw err('unavailable','serveur '+r.status);throw err('invalid_argument',r.status+' '+m)}

let K=null,n=0,app='',frais=false,ferme=false;
let I=new Map,D=new Map;/* I : empreinte → {p,n}   D : nom → {d,n} */
const cols=new Map;/* collection → Map(id → fiche) */
const gele=x=>{if(x&&typeof x==='object'){Object.values(x).forEach(gele);Object.freeze(x)}return x},coupe=p=>{const k=p.lastIndexOf('/');return[p.slice(0,k),p.slice(k+1)]};
function pose(i,p,d,v,bouge){const a=I.get(i);if(a&&a.n>v)return false;p??=a?.p;I.set(i,{p,n:v});if(!p)return true;const[c,id]=coupe(p);let m=cols.get(c);if(!m)cols.set(c,m=new Map);if(d===undefined){D.delete(p);m.delete(id)}else{const o={d:gele(d),n:v};D.set(p,o);m.set(id,o)}bouge.add(c);return true}

/* ce que le jeu écoute */
const T={'==':(a,b)=>a===b,'!=':(a,b)=>a!==undefined&&a!==b,'<':(a,b)=>typeof a===typeof b&&a<b,'<=':(a,b)=>typeof a===typeof b&&a<=b,'>':(a,b)=>typeof a===typeof b&&a>b,'>=':(a,b)=>typeof a===typeof b&&a>=b,in:(a,b)=>b.includes(a)};
const cmp=(a,b)=>a<b?-1:a>b?1:0;
function cherche(q){let L=[...(cols.get(q.c)||[])];for(const[f,o,v]of q.w)L=L.filter(([,x])=>T[o](x.d[f],v));const t=q.o||(q.w.find(w=>/[<>]/.test(w[1]))||[])[0]&&[q.w.find(w=>/[<>]/.test(w[1]))[0],'asc'];if(t)L=L.filter(([,x])=>x.d[t[0]]!==undefined);const s=t?.[1]==='desc'?-1:1;L.sort((a,b)=>s*((t?cmp(a[1].d[t[0]],b[1].d[t[0]]):0)||cmp(a[0],b[0])));return q.l?L.slice(0,q.l):L}
const photo=(L,cache)=>{const docs=L.map(([id,x])=>({id,exists:true,data:()=>x.d,metadata:{fromCache:cache}}));return{docs,size:docs.length,empty:!docs.length,metadata:{fromCache:cache,hors:cache,hasPendingWrites:false},forEach:f=>docs.forEach(f)}};
const E=new Set;
const dit=(e,force)=>{const L=cherche(e.q),k=L.map(([i,x])=>i+':'+x.n).join('|');if(!force&&k===e.k)return;e.k=k;try{e.f(photo(L,!frais))}catch(x){console.error(x);setTimeout(()=>{throw x})}};
const annonce=(bouge,tous)=>{for(const e of[...E])if(tous||(bouge.has(e.q.c)&&e.k!=null))dit(e,tous)};

/* recevoir : on ne demande que ce qui a changé depuis la dernière fois */
async function recoit(r,k){const L=await Promise.all(r.l.map(async([i,c,v])=>{if(c==null)return[i,c,v];try{return[i,c,v,await libere(k.f,i,c)]}catch{console.error('fiche illisible');return null}}));
 if(k!==K)return;const bouge=new Set,F=[];
 if(r.tout){const la=new Set(r.l.map(x=>x[0]));for(const[i,a]of[...I])if(!la.has(i)&&a.n<=r.n){pose(i,a.p,undefined,a.n,bouge);I.delete(i);F.push([i])}}
 for(const x of L)if(x&&pose(x[0],x[3]?.p,x[3]?.d,x[2],bouge))F.push(x);
 n=Math.max(n,r.n);const der=n;if(F.length||r.tout)range((x,f)=>{for(const[i,c,v]of F)c==null?f.delete(i):f.put([c,v],i);x.put(der,'n')}).catch(()=>{});
 const prem=!frais;frais=true;annonce(bouge,prem)}
let tire=null,encore=false;
const tirer=()=>tire?(encore=true,tire):tire=(async()=>{try{do{encore=false;const k=K;await recoit(await api('lire',{p_jeton:k.jeton,p_depuis:n}),k)}while(encore&&!ferme)}catch(e){garde403(e);throw e}finally{tire=null}})();
const garde403=e=>{if(e.code==='change'||e.code==='refus')dehors(e.code)};

/* envoyer : dans l'ordre, et groupé quand ça se bouscule */
const file=[];let part=false;
const envoie=ops=>new Promise((ok,non)=>{file.push({ops,ok,non});vide()});
async function vide(){if(part)return;part=true;while(file.length){const G=[file.shift()];if(!G[0].ops.some(o=>o.b!=null)){let t=JSON.stringify(G[0].ops).length;while(file.length&&G.length<40&&!file[0].ops.some(o=>o.b!=null)&&(t+=JSON.stringify(file[0].ops).length)<6e5)G.push(file.shift())}
  try{const k=K,O=[],F=[],bouge=new Set;for(const g of G)for(const o of g.ops){const i=await nomme(k,o.p),c=o.j===undefined?null:await enferme(k.f,i,{p:o.p,d:JSON.parse(o.j)});O.push({i,c,...(o.b!=null?{b:o.b}:{})});F.push([i,c,o])}
   const r=await api('ecrire',{p_jeton:k.jeton,p_ops:O});if(k!==K)throw err('unavailable');const suite=n===r.n-1;
   const G2=F.filter(([i,,o])=>pose(i,o.p,o.j===undefined?undefined:JSON.parse(o.j),r.n,bouge));if(suite)n=r.n;const der=n;
   range((x,f)=>{for(const[i,c]of G2)c==null?f.delete(i):f.put([c,r.n],i);x.put(der,'n')}).catch(()=>{});
   for(const g of G)g.ok();annonce(bouge);if(!suite)tirer().catch(()=>{})}
  catch(e){garde403(e);for(const g of G)g.non(e)}}part=false}

/* être prévenu quand l'autre téléphone a bougé, et vérifier de temps en temps au cas où */
let ws=null,bat=0,vu=0,ref=0,dernier=0;
function branche(){if(ferme||!K||document.hidden||(ws&&ws.readyState<2))return;clearInterval(bat);const k=K;let w;try{w=ws=new WebSocket(BASE.replace('http','ws')+'/realtime/v1/websocket?apikey='+PUB+'&vsn=1.0.0')}catch{return}
 const dis=(topic,event,payload)=>w.readyState===1&&w.send(JSON.stringify({topic,event,payload,ref:String(++ref),join_ref:'1'}));vu=Date.now();
 w.onopen=()=>{dis('realtime:'+k.canal,'phx_join',{config:{broadcast:{ack:false,self:false},presence:{key:''},postgres_changes:[],private:false}});bat=setInterval(()=>{if(Date.now()-vu>65000)return w.close();dis('phoenix','heartbeat',{})},25000)};
 w.onmessage=e=>{vu=Date.now();let m;try{m=JSON.parse(e.data)}catch{return}if(m.event==='broadcast'&&!(m.payload?.payload?.n<=n))tirer().catch(()=>{});else if(m.event==='phx_reply'&&m.payload?.status==='ok'&&m.ref==='1')w.la=true;else if(m.event==='phx_close'||m.event==='phx_error')w.close()};
 w.onclose=w.onerror=()=>{if(ws===w){ws=null;clearInterval(bat)}}}
function veille(){setInterval(()=>{if(document.hidden||ferme||!K)return;branche();const d=Date.now()-dernier;if(d>(ws?.la?60000:8000)){dernier=Date.now();tirer().catch(()=>{})}},4000);
 const la=()=>{if(document.hidden||ferme||!K)return;if(ws&&Date.now()-vu>30000){const w=ws;ws=null;clearInterval(bat);w.close()}branche();dernier=Date.now();tirer().catch(()=>{})};
 document.addEventListener('visibilitychange',la);addEventListener('online',la);addEventListener('pageshow',e=>e.persisted&&la())}

/* ===== ce que voit le jeu ===== */
const TECH=/^(soucis|mesures)\/(.+)$/;
const fiche=p=>{if(p.split('/').length%2)throw TypeError(p);const[,id]=coupe(p),q=TECH.exec(p),rend=cache=>{const x=D.get(p);return{id,exists:!!x,data:()=>x?.d,metadata:{fromCache:cache}}};
 return{id,path:p,get:async()=>{if(q)return{id,exists:false,data:()=>undefined,metadata:{fromCache:false}};try{await tirer();return rend(false)}catch{return rend(true)}},
 set:async d=>{if(!d||typeof d!=='object'||Array.isArray(d))throw err('invalid_argument');const j=JSON.stringify(d);if(j.length>5e5)throw err('invalid_argument','trop gros');if(q)return api('technique',{p_jeton:K.jeton,p_t:q[1],p_id:q[2],p_v:JSON.parse(j)});return envoie([{p,j}])},
 update:async d=>{for(let e=0;;e++){const x=D.get(p);if(!x)throw err('not_found');try{return await envoie([{p,j:JSON.stringify({...x.d,...d}),b:x.n}])}catch(z){if(z.code!=='conflit'||e>5)throw z;await tirer()}}},
 delete:async()=>q?null:envoie([{p}]),
 acquire:async({holder,ttlMs})=>({acquired:await api('bail',{p_jeton:K.jeton,p_i:await nomme(K,p),p_qui:holder,p_ms:ttlMs})}),
 onSnapshot(f){const[c,i]=coupe(p);return Q({c,w:[]}).onSnapshot(s=>f(s.docs.find(d=>d.id===i)||{id:i,exists:false,data:()=>undefined,metadata:s.metadata}))}}};
const Q=q=>({where:(...a)=>Q({...q,w:[...q.w,a]}),orderBy:(f,s='asc')=>Q({...q,o:[f,s]}),limit:l=>Q({...q,l}),doc:i=>fiche(q.c+'/'+i),
 get:async()=>{if(/^(soucis|mesures)$/.test(q.c))return{...photo([],false)};let c=false;try{await tirer()}catch{c=true}return photo(cherche(q),c)},
 onSnapshot(f){const e={q,f,k:null};E.add(e);if(frais)queueMicrotask(()=>E.has(e)&&e.k==null&&dit(e,true));return()=>E.delete(e)}});
const DB={doc:fiche,collection:c=>Q({c,w:[]})};
let pret;const quand=new Promise(r=>pret=r);let photoJeu=null;

/* ===== les notifications, même jeu fermé : le contenu part chiffré avec la clé de la maison, le serveur ne sait pas de quoi il s'agit ===== */
const AV=BASE+'/functions/v1/avis',avOk=()=>'serviceWorker'in navigator&&'PushManager'in window&&'Notification'in window,avOn=()=>avOk()&&Notification.permission==='granted'&&relit('bib-avis')==='1',avR=()=>Promise.race([navigator.serviceWorker.ready,dors(9000).then(()=>{throw err('unavailable')})]);
const avPoste=async s=>{const j=s?.toJSON();await api('abonner',{p_jeton:K.jeton,p_app:app,p_sub:s?{endpoint:j.endpoint,p256dh:j.keys.p256dh,auth:j.keys.auth}:null})};
async function avInscrit(){const g=await avR();let s=await g.pushManager.getSubscription();const pub=await fetch(AV,{headers:{apikey:PUB},credentials:'omit',referrerPolicy:'no-referrer'}).then(r=>r.ok?r.json():0).then(x=>x?.pub).catch(()=>null);if(!pub)throw err('unavailable');
 if(s&&url64(new Uint8Array(s.options.applicationServerKey||[]))!==pub){await s.unsubscribe();s=null}s??=await g.pushManager.subscribe({userVisibleOnly:true,applicationServerKey:deurl(pub)});await avPoste(s);garde('bib-avis','1')}
async function avActive(){if(!avOk())throw err('non');const p=await Notification.requestPermission();if(p!=='granted')throw err('bloque');await avInscrit();boutons();photoAvis?.()}
async function avCoupe(){garde('bib-avis','0');boutons();try{const s=await(await avR()).pushManager.getSubscription();await avPoste(null);await s?.unsubscribe()}catch{}}
const avVu={};async function avDis(k,pour){pour=pour.filter(Boolean).slice(0,10);if(!K||!pour.length||Date.now()-(avVu[k]||0)<(k==='essai'?2000:45000))return null;avVu[k]=Date.now();const r=await fetch(AV,{method:'POST',headers:{apikey:PUB,'Content-Type':'application/json'},body:JSON.stringify({jeton:K.jeton,pour,c:await enferme(K.f,'avis',{k,t:Date.now()})}),credentials:'omit',referrerPolicy:'no-referrer',keepalive:true});if(!r.ok)throw err('avis',''+r.status);return(await r.json()).r}
const avSoucis={bloque:'Les notifications sont bloquées. Ouvre les réglages du téléphone, puis Applis, bibitoss, Notifications.',non:'Ce navigateur ne sait pas envoyer de notifications. Ouvre le jeu avec Chrome.'};let photoAvis=null;
window.claude={avis:{ok:avOk,on:avOn,non:()=>relit('bib-avis')==='0',plusTard:()=>garde('bib-avis','0'),active:avActive,dis:avDis,souci:e=>avSoucis[e?.code]||'Pas de connexion. Réessaie dans un moment.',change:f=>{photoAvis=f}},use:async q=>{await quand;return q==='db'?DB:q==='user'?{id:async()=>app}:null},
 hot:{snapshot:f=>{photoJeu=f},ready:f=>{let h={};try{const x=JSON.parse(sessionStorage.getItem('bib-suite')||'null');sessionStorage.removeItem('bib-suite');if(x&&Date.now()-x.t<36e5)h=x.h}catch{}f(h)}}};

/* ===== entrer, sortir ===== */
async function entre(k,x){K=k;app=x.app;n=x.n||0;ferme=false;R.classList.remove('attend');cache();
 if(x.f?.length){const b=new Set;(await Promise.all(x.f.map(([i,c,v])=>libere(k.f,i,c).then(o=>[i,o,v],()=>null)))).forEach(z=>z?pose(z[0],z[1].p,z[1].d,z[2],b):n=0)}else n=0
 pret();dernier=Date.now();tirer().catch(()=>{});setTimeout(()=>{if(!frais&&D.size)annonce(new Set,true)},2500);
 if(avOn())setTimeout(()=>avInscrit().catch(()=>{}),6000);
 branche();navigator.storage?.persist?.().catch(()=>{});boutons();
 setTimeout(async()=>{if(await lisX('note')===0&&relit('bib-rappel')!==new Date().toDateString()&&!document.querySelector('dialog[open],#maison'))secours(true)},x.neuf||apres()?400:9000)}
const apres=()=>{try{return sessionStorage.getItem('bib-apres')}catch{}};
/* la clé vient d'une création, d'un code scanné ou du code de secours : on vérifie, on note, on entre */
async function adopte(s,o={}){const k=await clef(s);const r=await api('lire',{p_jeton:k.jeton,p_depuis:0});const a='u'+url64(hasard(12));await range((x,f)=>{f.clear();x.put(s,'cle');x.put(a,'app');x.put(0,'n');x.put(o.note??1,'note');x.delete('attente')});garde('bib-o');garde('bib-l');
 if(K){location.reload();return}await entre(k,{app:a,n:0,neuf:o.neuf});recoit(r,k).catch(()=>{})}
async function dehors(q){if(ferme)return;ferme=true;ws?.close();
 if(q==='change'){const s=await lisX('attente').catch(()=>null);if(s)try{const k=await clef(s);await api('lire',{p_jeton:k.jeton,p_depuis:0});await range((x,f)=>{f.clear();x.put(s,'cle');x.put(0,'n');x.put(0,'note');x.delete('attente')});return location.reload()}catch{}
  await range((x,f)=>{f.clear();x.clear()}).catch(()=>{});garde('mdb-me');return vue('<h1>La clé a été changée</h1><p>Ce téléphone n’a plus accès à la maison, et tout ce qu’il gardait vient d’être effacé.</p><p>Si c’est bien le tien, ouvre le jeu sur l’autre téléphone, va dans Réglages, « Relier un téléphone », puis scanne le code.</p>'+B('scan','Scanner le code')+B('code','J’ai le code de secours',1))}
 vue('<h1>La maison ne reconnaît pas ce téléphone</h1><p>Rien n’est effacé. Réessaie dans un moment, ou relie ce téléphone une nouvelle fois.</p>'+B('relance','Réessayer')+B('scan','Scanner le code',1)+B('code','J’ai le code de secours',1))}

/* ===== les écrans ===== */
const CSS=`.attend body>:not(#maison){visibility:hidden}.attend,.attend body{background:#120f33;overflow:hidden}
#maison{position:fixed;inset:0;z-index:99999;overflow:auto;background:radial-gradient(circle at 50% 18%,#4a3a92,#1d1650 48%,#0d0b2c);color:#fff;font:600 17px/1.45 Nunito,system-ui,sans-serif;display:grid;padding:max(28px,env(safe-area-inset-top)) 22px max(28px,env(safe-area-inset-bottom))}
#maison>div{margin:auto;width:100%;max-width:420px;text-align:center}
#maison h1{font:400 32px/1.1 "Lilita One",Nunito,sans-serif;margin:0 0 12px;color:#ffe08a;text-wrap:balance}#maison p{margin:0 0 12px;text-wrap:pretty}
#maison img.ic0{width:104px;height:104px;border-radius:26px;margin-bottom:18px;box-shadow:0 10px 30px #0007}
#maison button{display:block;width:100%;min-height:54px;margin-top:12px;border:0;border-radius:16px;font:800 18px Nunito,system-ui,sans-serif;background:#ffd31a;color:#10163a;cursor:pointer}
#maison button.s{background:#ffffff1f;color:#fff}#maison button.l{background:none;color:#d5d0ff;text-decoration:underline;font-weight:600;min-height:44px}#maison button:disabled{opacity:.55}
#maison button:focus-visible,#maison input:focus-visible{outline:3px solid #fff;outline-offset:2px}
#maison input{width:100%;min-height:54px;border-radius:14px;border:2px solid #ffffff55;background:#0d0b2c;color:#fff;font:700 19px ui-monospace,monospace;text-align:center;padding:8px;text-transform:uppercase}
#maison .qr{background:#fff;border-radius:20px;padding:16px;margin:16px auto;width:min(100%,290px);aspect-ratio:1}#maison .qr svg{width:100%;height:100%;display:block}
#maison .co{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin:16px 0;font:800 20px ui-monospace,monospace}#maison .co span{background:#ffffff1a;border-radius:10px;padding:9px 0;letter-spacing:1px}
#maison video{width:100%;aspect-ratio:1;object-fit:cover;border-radius:20px;background:#000;margin:8px 0}
#maison ol{text-align:left;padding-left:24px;margin:8px 0 14px}#maison li{margin:8px 0}#maison .no{color:#ffc4b0;min-height:1.4em}
#maison-r{margin-top:22px}#maison-r button{margin:10px 8px 0 0}`;
const st=document.createElement('style');st.textContent=CSS;document.head.append(st);
const page=()=>new Promise(r=>document.body&&document.readyState!=='loading'?r():addEventListener('DOMContentLoaded',()=>r(),{once:true}));
const B=(k,t,s)=>`<button data-m="${k}" class="${s===1?'s':s===2?'l':''}">${t}</button>`;let film=null,garder=0;
const arrete=()=>{film?.getTracks().forEach(t=>t.stop());film=null;clearInterval(garder)};
const cache=()=>{arrete();document.getElementById('maison')?.remove();for(const e of document.body?.children||[])e.inert=false};
async function vue(h){await page();arrete();document.querySelectorAll('dialog[open]').forEach(d=>d.close());let m=document.getElementById('maison');if(!m){m=document.createElement('div');m.id='maison';m.setAttribute('role','dialog');m.setAttribute('aria-modal','true');m.onclick=e=>{const b=e.target.closest('[data-m]');if(b)faire(b.dataset.m,b)};document.body.append(m)}
 for(const e of document.body.children)if(e!==m)e.inert=true;m.innerHTML='<div>'+h+'</div>';m.scrollTop=0;return m}
const $m=s=>document.querySelector('#maison '+s),non=t=>{const e=$m('.no');if(e)e.textContent=t};
const pourquoi=e=>e?.code==='unavailable'?'Pas de connexion. Vérifie ton réseau et réessaie.':e?.code==='lien'?'Ce code a expiré ou a déjà servi. Affiches-en un nouveau.':e?.code==='code'?'Ce code d’ouverture n’est pas bon.':e?.code==='change'||e?.code==='refus'?'Ce code n’ouvre plus aucune maison.':'Ça n’a pas marché. Réessaie.';
const app0=()=>matchMedia('(display-mode:standalone)').matches||matchMedia('(display-mode:fullscreen)').matches||navigator.standalone===true,ios=()=>/iP(hone|ad|od)/.test(navigator.userAgent)||(navigator.platform==='MacIntel'&&navigator.maxTouchPoints>1);
let inst=null;addEventListener('beforeinstallprompt',e=>{e.preventDefault();inst=e;if($m('[data-m=saute]'))accueil();boutons()});addEventListener('appinstalled',()=>{inst=null;if($m('[data-m=saute]'))vue(IC+'<h1>C’est installé</h1><p>Ferme cette page et ouvre le jeu avec sa nouvelle icône, sur ton écran d’accueil.</p>'+B('saute','Continuer ici quand même',2))});
const IC='<img class="ic0" src="icone-192.png" alt="">';
const accueil=saute=>{if(!saute&&!app0()&&(inst||ios()||/Android/.test(navigator.userAgent)))return vue(IC+'<h1>The world of bibitoss</h1><p>D’abord, installe le jeu sur ton écran d’accueil. Il s’ouvrira en plein écran, comme les autres applis.</p>'+(inst?B('installe','Installer le jeu'):ios()?'<ol><li>Ouvre cette page avec Safari.</li><li>Touche le bouton Partager, le carré avec une flèche.</li><li>Choisis « Sur l’écran d’accueil », puis « Ajouter ».</li><li>Ouvre le jeu avec sa nouvelle icône.</li></ol>':'<ol><li>Ouvre le menu du navigateur, les trois points.</li><li>Choisis « Ajouter à l’écran d’accueil », puis « Installer ».</li><li>Ouvre le jeu avec sa nouvelle icône.</li></ol>')+B('saute','Continuer ici quand même',2));
 const l=relit('bib-l');if(l){const[s,t]=l.split(' ');garde('bib-l');if(Date.now()-t<6e5)return relie(s)}
 return vue(IC+'<h1>The world of bibitoss</h1><p>Crée votre maison, ou rejoins celle qui existe déjà sur l’autre téléphone.</p>'+B('cree','Créer notre maison')+B('scan','Rejoindre la maison',1)+B('code','J’ai le code de secours',2))};
const attends=t=>vue(IC+'<h1>'+t+'</h1><p>Un instant…</p>');
async function relie(s){attends('On relie ce téléphone');try{const g=await graine(deurl(s)),id=url64(await bits(g,'lien-id',18)),c=await api('lien_prendre',{p_id:id});await adopte(de64((await libere(await aes(await bits(g,'lien-cle',32)),id,c)).s))}catch(e){vue('<h1>Pas encore relié</h1><p>'+pourquoi(e)+'</p>'+B('scan','Scanner le code')+B('accueil','Retour',1))}}
const lien=t=>/#l=([\w-]{22})(?![\w-])/.exec(t||'')?.[1];
const charge=(u,k)=>window[k]?Promise.resolve():new Promise((ok,x)=>{const s=document.createElement('script');s.src=u;s.onload=ok;s.onerror=()=>x(err('unavailable'));document.head.append(s)});
async function scanne(){await vue('<h1>Rejoindre la maison</h1><p>Sur l’autre téléphone : Réglages, puis « Relier un téléphone ». Vise le code avec la caméra.</p><video playsinline muted></video><p class="no"></p>'+B('scan','Rouvrir la caméra',1)+B('code','J’ai le code de secours',2)+B('accueil','Retour',2));$m('[data-m=scan]').hidden=true;const v=$m('video');
 try{film=await navigator.mediaDevices.getUserMedia({video:{facingMode:'environment',width:{ideal:1280}},audio:false})}catch{v.remove();$m('[data-m=scan]').hidden=false;return non('La caméra est bloquée. Autorise-la dans les réglages du téléphone, ou scanne le code avec l’appli Appareil photo.')}
 if(!v.isConnected)return arrete();v.srcObject=film;await v.play().catch(()=>{});let det=null;try{if((await window.BarcodeDetector?.getSupportedFormats?.())?.includes('qr_code'))det=new BarcodeDetector({formats:['qr_code']})}catch{}
 if(!det)await charge('jsqr.js','jsQR').catch(()=>non('Pas de connexion.'));const c=document.createElement('canvas'),x=c.getContext('2d',{willReadFrequently:true});let occ=false;clearInterval(garder);
 garder=setInterval(async()=>{if(occ||!v.videoWidth)return;occ=true;try{let t='';if(det)t=(await det.detect(v))[0]?.rawValue;else if(window.jsQR){const z=Math.min(v.videoWidth,v.videoHeight),p=Math.min(z,560);c.width=c.height=p;x.drawImage(v,(v.videoWidth-z)/2,(v.videoHeight-z)/2,z,z,0,0,p,p);t=jsQR(x.getImageData(0,0,p,p).data,p,p,{inversionAttempts:'dontInvert'})?.data}
  const s=lien(t);if(s&&garder){arrete();garder=0;relie(s)}else if(t)non('Ce n’est pas le code du jeu.')}catch{}occ=false},180)}
async function montre(){await vue('<h1>Relier un téléphone</h1><p>On prépare le code…</p>');try{await charge('qr.js','qrcode');const s=hasard(16),g=await graine(s),id=url64(await bits(g,'lien-id',18));await api('lien_poser',{p_jeton:K.jeton,p_id:id,p_c:await enferme(await aes(await bits(g,'lien-cle',32)),id,{s:b64(K.s)})});
  const q=qrcode(0,'M');q.addData(location.origin+location.pathname+'#l='+url64(s));q.make();const N=q.getModuleCount();let d='';for(let y=0;y<N;y++)for(let x=0;x<N;x++)if(q.isDark(y,x))d+=`M${x} ${y}h1v1h-1z`;
  await vue(`<h1>Relier un téléphone</h1><p>Sur l’autre téléphone, installe le jeu, ouvre-le, touche « Rejoindre la maison » et vise ce code.</p><div class="qr"><svg viewBox="0 0 ${N} ${N}" role="img" aria-label="Code à scanner" shape-rendering="crispEdges"><path d="${d}" fill="#10163a"/></svg></div><p>Il marche une seule fois, pendant dix minutes. Ne l’envoie à personne.</p>`+B('ferme','Fermer',1));
  const fin=Date.now()+6e5;garder=setInterval(async()=>{if(!$m('.qr'))return arrete();if(Date.now()>fin)return vue('<h1>Le code a expiré</h1>'+B('montre','Afficher un nouveau code')+B('ferme','Fermer',1));if(document.hidden)return;try{if(!await api('lien_attend',{p_jeton:K.jeton,p_id:id})&&$m('.qr'))vue(IC+'<h1>Téléphone relié</h1><p>La maison est ouverte sur l’autre téléphone.</p>'+B('ferme','Continuer'))}catch{}},2500)}
 catch(e){vue('<h1>Relier un téléphone</h1><p>'+pourquoi(e)+'</p>'+B('montre','Réessayer')+B('ferme','Fermer',1))}}
async function secours(rappel){if(rappel)garde('bib-rappel',new Date().toDateString());const c=await enCode(K.s),nt=await lisX('note');await vue('<h1>Votre code de secours</h1><p>Si vous perdez les deux téléphones, ce code est le seul moyen de retrouver votre partie. Personne d’autre ne l’a.</p><div class="co">'+c.split(' ').map(x=>`<span>${x}</span>`).join('')+'</div><p>Recopiez-le sur un papier, rangé à la maison. Pas de capture d’écran, pas de message.</p>'+(nt===0?'<p>Pour vérifier, tape les 4 derniers signes de ton papier.</p><input id="mv" maxlength="4" autocomplete="off" autocapitalize="characters" spellcheck="false" aria-label="Les 4 derniers signes"><p class="no"></p>'+B('note','C’est noté')+B('ferme','Plus tard',2):B('ferme','Fermer',1)))}
const demandeCle=()=>vue('<h1>Changer la clé</h1><p>À faire si un téléphone est perdu ou volé. Il n’aura plus accès à la maison, et ce qu’il garde s’effacera dès qu’il se connectera.</p><p>Rien n’est perdu dans le jeu. Ensuite, il faudra noter un nouveau code de secours et relier l’autre téléphone.</p><p class="no"></p>'+B('change','Changer la clé')+B('ferme','Annuler',1));
async function changer(){for(let t=0;t<6;t++){await tirer();const s=hasard(16),k=await clef(s),L=[],p_n=n;for(const[p,x]of D){const i=await nomme(k,p);L.push([i,await enferme(k.f,i,{p,d:x.d})])}
  await range(x=>{x.put(s,'attente')});try{await api('changer',{p_jeton:K.jeton,p_nouveau:k.jeton,p_canal:k.canal,p_n,p_l:L})}catch(e){if(e.code==='conflit'){await dors(300*(t+1));continue}throw e}
  ferme=true;ws?.close();await range((x,f)=>{f.clear();x.put(s,'cle');x.put(0,'n');x.put(0,'note');x.delete('attente')});garde('bib-rappel');try{sessionStorage.setItem('bib-apres','1')}catch{}return location.reload()}throw err('conflit')}
async function faire(q,b){if(q==='accueil')accueil(true);else if(q==='saute')accueil(true);else if(q==='ferme')cache();else if(q==='relance')location.reload();else if(q==='scan')scanne();else if(q==='montre')montre();
 else if(q==='installe'){const i=inst;inst=null;i?.prompt();const r=await i?.userChoice;if(r?.outcome!=='accepted')accueil()}
 else if(q==='cree')vue('<h1>Créer notre maison</h1><p>Tape le code d’ouverture que tu as reçu. Il ne sert qu’à ça.</p><input id="mo" maxlength="12" autocomplete="off" autocapitalize="characters" spellcheck="false" aria-label="Code d’ouverture"><p class="no"></p>'+B('ouvre','Créer la maison')+B('accueil','Retour',2)).then(()=>{$m('#mo').value=relit('bib-o')||''});
 else if(q==='ouvre'){const o=propre($m('#mo').value);b.disabled=true;non('');try{const s=hasard(16),k=await clef(s);await api('ouvrir',{p_code:o,p_jeton:k.jeton,p_canal:k.canal});await adopte(s,{note:0,neuf:true})}catch(e){b.disabled=false;non(pourquoi(e))}}
 else if(q==='code')vue('<h1>Le code de secours</h1><p>Tape les 28 signes notés sur votre papier.</p><input id="ms" maxlength="40" autocomplete="off" autocapitalize="characters" spellcheck="false" aria-label="Code de secours"><p class="no"></p>'+B('entre','Ouvrir la maison')+B('accueil','Retour',2)).then(()=>{$m('#ms').oninput=e=>{const x=e.target;if(x.selectionEnd===x.value.length)x.value=(propre(x.value).slice(0,28).match(/.{1,4}/g)||[]).join(' ')}});
 else if(q==='entre'){const s=await deCode($m('#ms').value);if(!s)return non('Il y a une faute de copie. Vérifie chaque signe.');b.disabled=true;non('');try{await adopte(s)}catch(e){b.disabled=false;non(pourquoi(e))}}
 else if(q==='note'){if(propre($m('#mv').value)!==(await enCode(K.s)).slice(-4))return non('Ce n’est pas ça. Vérifie ton papier.');await range(x=>{x.put(1,'note')});const ap=apres();try{sessionStorage.removeItem('bib-apres')}catch{}ap?montre():cache()}
 else if(q==='change'){b.disabled=true;$m('[data-m=ferme]').disabled=true;non('On change la clé, ne ferme pas le jeu…');try{await changer()}catch(e){b.disabled=false;$m('[data-m=ferme]').disabled=false;non(pourquoi(e))}}}
const avMsg=t=>{const e=document.getElementById('maison-n');if(e)e.textContent=t};
async function avis(q){avMsg('Un instant…');try{if(q==='avoui'){await avActive();avMsg('C’est activé.')}else if(q==='avnon'){await avCoupe();avMsg('C’est coupé sur ce téléphone.')}else{const r=await avDis('essai',[app]);avMsg(r===null?'Attends deux secondes.':r.some(x=>x>=200&&x<300)?'Envoyée. Elle arrive même si tu fermes le jeu.':r.length?'Google ne l’a pas prise. Coupe les notifications, puis active-les de nouveau.':'Ce téléphone n’est plus inscrit. Coupe les notifications, puis active-les de nouveau.')}}catch(e){avMsg(avSoucis[e?.code]||'Pas de connexion. Réessaie dans un moment.')}}
/* dans les réglages du jeu */
async function boutons(){await page();const v=document.getElementById('ver');if(!v||!K)return;let d=document.getElementById('maison-r');if(!d){d=document.createElement('div');d.id='maison-r';v.before(d);d.onclick=e=>{const q=e.target.closest('[data-m]')?.dataset.m;if(q?.startsWith('av'))avis(q);if(q==='montre')montre();else if(q==='secours')secours();else if(q==='cle')demandeCle();else if(q==='installe')faire(q)}}
 d.innerHTML='<h2>Les notifications</h2><p>Pour savoir, même jeu fermé, quand l’autre fait une tâche, attend ta réponse, te donne des points ou t’écrit. Elles ne disent jamais quoi, au cas où quelqu’un regarde ton écran.</p>'+(!avOk()?'<p>'+avSoucis.non+'</p>':avOn()?'<button data-m="avessai">M’envoyer un essai</button><button data-m="avnon">Les couper ici</button><div id="avf"></div>':'<button data-m="avoui">Activer les notifications</button>')+'<p id="maison-n" role="status"></p><h2 style="margin-top:22px">Vos téléphones</h2><p>Tout est chiffré sur vos téléphones avant de partir. Personne d’autre ne peut lire votre partie. Pour les mises à jour, seuls partent en clair le thème choisi pour un mois, les erreurs, le modèle du téléphone et la vitesse.</p><button data-m="montre">Relier un téléphone</button><button data-m="secours">Le code de secours</button><button data-m="cle">Changer la clé</button>'+(inst&&!app0()?'<button data-m="installe">Installer le jeu</button>':'');window.dispatchEvent(new Event('bib-avf'))}

/* ===== l'ouverture : deux moitiés de maison, une par joueur, qui n'en font qu'une. Le jeu se charge derrière ===== */
const ses=(k,v)=>{try{if(v===undefined)return sessionStorage.getItem(k);v===null?sessionStorage.removeItem(k):sessionStorage.setItem(k,v)}catch{return null}},calme=matchMedia('(prefers-reduced-motion:reduce)').matches;
const MARQUE='<svg class="mq" viewBox="0 0 200 184" aria-hidden="true"><defs><linearGradient id="mqa" x1="0" y1="0" x2="0" y2="1"><stop stop-color="#ffb06b"/><stop offset="1" stop-color="#ff7a45"/></linearGradient><linearGradient id="mqb" x1="0" y1="0" x2="0" y2="1"><stop stop-color="#5fe6d2"/><stop offset="1" stop-color="#1fb3a6"/></linearGradient></defs><g class="g1"><path d="M100 12Q95 12 90 17L17 85Q6 97 21 98H34V152Q34 170 52 170H101V12Z" fill="url(#mqa)"/></g><g class="g2"><path d="M100 12Q105 12 110 17L183 85Q194 97 179 98H166V152Q166 170 148 170H100Z" fill="url(#mqb)"/></g><path class="co2" d="M100 144C58 116 66 84 88 84 95 84 99 89 100 93 101 89 105 84 112 84 134 84 142 116 100 144Z" fill="#fff"/></svg>';
const CSO=`#ouv,#maj{position:fixed;inset:0;z-index:2147483000;display:grid;place-items:center;align-content:center;font-family:"Lilita One",Nunito,sans-serif;text-align:center;user-select:none;-webkit-user-select:none}
#ouv{background:radial-gradient(circle at 50% 44%,#3b2f86,#1d1650 46%,#120f33 78%);color:#fff;transition:opacity .38s ease,transform .38s ease}#ouv.fin{opacity:0;transform:scale(1.06);pointer-events:none}
#ouv .mq{width:min(38vw,170px);overflow:visible}#ouv .sc{position:relative;display:grid;place-items:center}
#ouv .g1{animation:mqg .62s cubic-bezier(.2,.9,.25,1) .1s both}#ouv .g2{animation:mqd .62s cubic-bezier(.2,.9,.25,1) .1s both}
@keyframes mqg{0%{transform:translate(-190px,26px) rotate(-26deg);opacity:0}60%{opacity:1}100%{transform:none}}@keyframes mqd{0%{transform:translate(190px,26px) rotate(26deg);opacity:0}60%{opacity:1}100%{transform:none}}
#ouv .g1,#ouv .g2{transform-box:view-box;transform-origin:100px 100px}
#ouv .mq{animation:mqc .5s cubic-bezier(.3,1.7,.5,1) .62s both}@keyframes mqc{0%{transform:scale(1)}35%{transform:scale(1.13,.9)}70%{transform:scale(.97,1.05)}100%{transform:none}}
#ouv .co2{transform-box:fill-box;transform-origin:center;animation:mqh .5s cubic-bezier(.3,1.8,.5,1) .72s both}@keyframes mqh{0%{transform:scale(0)}100%{transform:none}}
#ouv .an{position:absolute;width:150px;height:150px;border-radius:50%;border:5px solid #ffe08a;opacity:0;animation:mqa .7s ease-out .66s forwards}@keyframes mqa{0%{transform:scale(.45);opacity:.95}100%{transform:scale(2.1);opacity:0}}
#ouv .et{position:absolute;width:9px;height:9px;border-radius:50%;opacity:0;animation:mqe .75s cubic-bezier(.1,.8,.3,1) .66s forwards}@keyframes mqe{0%{transform:rotate(var(--a)) translateY(-30px) scale(.4);opacity:1}70%{opacity:1}100%{transform:rotate(var(--a)) translateY(-138px) scale(1);opacity:0}}
#ouv small{font:800 17px Nunito,system-ui,sans-serif;letter-spacing:.5px;color:#cfc6ff;margin-top:26px;animation:mqt .4s ease-out .95s both}@keyframes mqt{0%{transform:translateY(10px);opacity:0}100%{transform:none;opacity:1}}
#ouv b{font-weight:400;font-size:clamp(40px,12.5vw,58px);line-height:1.1;color:#ffe08a;display:block}#ouv b i{display:inline-block;font-style:normal;animation:mql .46s cubic-bezier(.3,1.9,.5,1) both;animation-delay:calc(1.04s + var(--i)*45ms)}@keyframes mql{0%{transform:translateY(26px) scale(.3);opacity:0}100%{transform:none;opacity:1}}
#maj{background:#fff;color:#2b1a55;transition:opacity .4s ease;padding:24px}#maj.fin{opacity:0;pointer-events:none}#maj .mq{width:104px}#maj h1{font-weight:400;font-size:28px;margin:20px 0 4px}#maj p{font:700 16px Nunito,system-ui,sans-serif;margin:0;color:#6a5694}
#maj .ba{width:min(74vw,300px);height:14px;border-radius:9px;background:#ece6fb;overflow:hidden;margin:24px 0 10px}#maj .ba i{display:block;height:100%;border-radius:9px;background:linear-gradient(90deg,#ff9152,#ffd052 50%,#3bd0bf);transform-origin:0 50%;transform:translateX(-100%)}#maj .pct{font-size:18px;color:#5b3fc4}
#maj .co2{transform-box:fill-box;transform-origin:center;animation:mjb 1.1s ease-in-out infinite}@keyframes mjb{0%,100%{transform:none}50%{transform:scale(1.16)}}
@media(prefers-reduced-motion:reduce){#ouv *,#maj *{animation:none!important}#ouv .an,#ouv .et{display:none}}`;
{const s=document.createElement('style');s.textContent=CSO;document.head.append(s)}
const couvre=(id,h)=>{document.getElementById(id)?.remove();const e=document.createElement('div');e.id=id;e.innerHTML=h;R.append(e);return e},ote=e=>{e.classList.add('fin');setTimeout(()=>e.remove(),450)};
/* le vrai jeu est-il derrière ? on ne découvre jamais un écran vide, mais on n'attend jamais plus de trois secondes */
const jeuPret=async()=>{const v=i=>{const e=document.getElementById(i);return e&&!e.hidden};for(let k=0;k<60&&!(document.getElementById('maison')||v('hud')||(frais&&(v('setup')||v('who'))));k++)await dors(50)};
const intro=async()=>{ses('bib-vu','1');const e=couvre('ouv','<div class="sc"><i class="an"></i>'+[...Array(12)].map((_,i)=>`<i class="et" style="--a:${i*30+8}deg;background:${['#ffb06b','#5fe6d2','#ffe08a'][i%3]}"></i>`).join('')+MARQUE+'</div><small>Made by</small><b>'+[...'bibitoss'].map((c,i)=>`<i style="--i:${i}">${c}</i>`).join('')+'</b>');e.setAttribute('aria-hidden','true');
 await new Promise(r=>{e.addEventListener('pointerdown',r,{once:true});setTimeout(r,calme?900:2250)});return e};
/* ===== la mise à jour : un écran blanc et une vraie barre, qui suit les fichiers reçus ===== */
let mj=null;const majVue=v=>{const e=couvre('maj',MARQUE+'<h1>Mise à jour</h1><p role="status">Le jeu installe les nouveautés.</p><div class="ba"><i></i></div><div class="pct">0 %</div>'),b=e.querySelector('.ba i'),t=e.querySelector(".pct"),o={e,v,but:v};mj=o;const pas=()=>{if(mj!==o||!e.isConnected)return;o.v=Math.min(o.but,o.v+Math.max(.004,(o.but-o.v)*.09));b.style.transform=`translateX(${(o.v-1)*100}%)`;t.textContent=Math.round(o.v*100)+' %';requestAnimationFrame(pas)};pas();return o},
arrive=async(o,v,max=4000)=>{o.but=v;for(const t=Date.now();o.v<v-.005&&Date.now()-t<max;)await dors(40)},
majFinit=async o=>{while(document.hidden)await dors(200);await Promise.all([jeuPret(),dors(250)]);await arrive(o,1);o.e.querySelector('h1').textContent='C’est prêt';o.e.querySelector('p').textContent='Bon jeu à vous deux.';await dors(650);ote(o.e);mj=null};
/* Une mise à jour trouvée au lancement se pose tout de suite, sous les yeux. Trouvée plus tard, elle attend qu'on quitte le jeu : jamais en pleine partie */
let geste=false,ouverture=null;for(const t of['pointerdown','keydown'])addEventListener(t,()=>{if(!document.getElementById('ouv'))geste=true},{capture:true,passive:true});
function majs(){if(!('serviceWorker'in navigator)||location.protocol==='file:')return;const avant=!!navigator.serviceWorker.controller;let fait=false,vuA=Date.now(),reg=null,vite=false;
 navigator.serviceWorker.addEventListener('controllerchange',()=>{if(!avant||fait)return;fait=true;ses('bib-maj',String(mj?.v||.6));try{const h=photoJeu?.();if(h)ses('bib-suite',JSON.stringify({t:Date.now(),h}))}catch{}location.reload()});
 const pose=()=>{if(document.hidden&&!$m('*')&&!vite)reg?.waiting?.postMessage('va')};
 const deSuite=async()=>{if(vite||!avant||fait||geste||document.hidden||performance.now()>9000||$m('*')||!(reg.installing||reg.waiting))return pose();vite=true;const i=reg.installing;await ouverture;const t=Date.now(),o=majVue(.03);document.getElementById('ouv')?.remove();o.but=.12;
  const w=reg.waiting||await new Promise(r=>{if(!i)return r(reg.waiting);const f=()=>i.state==='installed'?r(i):/activ|redundant/.test(i.state)&&r(null);i.addEventListener('statechange',f);f();setTimeout(()=>r(null),20000)});
  if(!w){vite=false;ote(o.e);mj=null;return}await arrive(o,.86);await dors(Math.max(0,1100-(Date.now()-t)));w.postMessage('va');setTimeout(()=>{if(!fait){vite=false;ote(o.e);mj=null}},6000)};
 navigator.serviceWorker.addEventListener('message',e=>{if(e.data==='cloche')window.dispatchEvent(new Event('bib-cloche'));else if(e.data?.sur&&mj)mj.but=Math.max(mj.but,.12+.72*e.data.recu/e.data.sur)});
 navigator.serviceWorker.register('sw.js',{updateViaCache:'none'}).then(r=>{reg=r;r.addEventListener('updatefound',()=>{r.installing?.addEventListener('statechange',pose);deSuite()});if(r.waiting||r.installing)deSuite()}).catch(()=>{});
 document.addEventListener('visibilitychange',()=>{if(document.hidden)pose();else if(reg&&Date.now()-vuA>18e5){vuA=Date.now();reg.update().catch(()=>{})}})}
/* ce qu'on voit en premier */
{const v=ses('bib-maj');if(v){ses('bib-maj',null);ses('bib-vu','1');majFinit(majVue(Math.min(.9,+v||.6)))}else if(!ses('bib-vu')&&location.hash!=='#n'){ouverture=intro();ouverture.then(async e=>{await jeuPret();if(e.isConnected&&!mj)ote(e)})}}

(async()=>{const h=location.hash,l=lien(h),o=/#o=(\w{6,12})/.exec(h)?.[1];if(h==='#n'){history.replaceState(null,'',location.pathname);quand.then(()=>{const f=()=>frais?setTimeout(()=>window.dispatchEvent(new Event('bib-cloche')),600):setTimeout(f,300);f()})}if(l||o)history.replaceState(null,'',location.pathname);
 majs();veille();
 if(!SU||!window.indexedDB)return vue('<h1>Ce navigateur est trop ancien</h1><p>Ouvre le jeu avec une version récente de Chrome ou de Safari.</p>');
 try{const s=await lisX('cle');if(s){if(l)garde('bib-l');return await entre(await clef(s),{app:await lisX('app'),n:await lisX('n'),f:await lisF()})}}catch(e){console.error(e);return vue('<h1>La mémoire du téléphone est bloquée</h1><p>Le jeu a besoin de garder sa clé ici. Ouvre-le en dehors de la navigation privée.</p>'+B('relance','Réessayer'))}
 if(l)garde('bib-l',l+' '+Date.now());if(o)garde('bib-o',o);accueil()})();
})();
