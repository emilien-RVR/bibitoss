#!/usr/bin/env python3
"""À lancer après CHAQUE modification, juste avant d'envoyer sur GitHub :  python3 outils/sceller.py
   - autorise uniquement les scripts du jeu (empreintes) : rien d'autre ne peut s'exécuter dans la page ;
   - écrit sw.js : la liste exacte des fichiers, pour que les téléphones reçoivent la nouvelle version entière."""
import os,re,json,hashlib,base64
R=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))+'/'
B='https://ixtirtzmcewrurmeplec.supabase.co'
lis=lambda f:open(R+f,encoding='utf8').read()
for f,co in(('index.html',f"'self' {B} {B.replace('https','wss')}"),('duo.html',"'none'")):
    s=lis(f);h=' '.join("'sha256-%s'"%base64.b64encode(hashlib.sha256(x.encode()).digest()).decode() for x in re.findall(r'<script>(.*?)</script>',s,re.S))
    c=f"default-src 'none'; script-src 'self' {h}; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob:; font-src 'self'; connect-src {co}; frame-src 'self'; manifest-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'"
    s,k=re.subn(r'<!--tete-->.*?<!--/tete-->',lambda m:f'<!--tete--><meta http-equiv="Content-Security-Policy" content="{c}"><!--/tete-->',s,flags=re.S);assert k==1;open(R+f,'w',encoding='utf8',newline='').write(s)
HORS={'sw.js','README.md'};F={f:hashlib.sha256(open(R+f,'rb').read()).hexdigest()[:16] for f in sorted(os.listdir(R)) if os.path.isfile(R+f) and not f.startswith('.') and f not in HORS}
N=[f for f in F if re.search(r'^(index\.html|maison\.js|ile\.js|aide\.js|monde\.js|manifest\.webmanifest)$|\.woff2$|^icone-192\.png$|^icone-avis\.png$|^icones\.webp$',f)]
m=lis('outils/sw.modele.js').replace('/*LISTE*/{}',json.dumps(F,ensure_ascii=False,separators=(',',':'))).replace('/*NOYAU*/[]',json.dumps(N,separators=(',',':')))
open(R+'sw.js','w',encoding='utf8').write(m);print(len(F),'fichiers,',re.search(r"const VER='([^']+)'",lis('index.html'))[1])
