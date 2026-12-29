"""Maquettes (données fictives). Usage : python3 gen.py, puis captures avec shot.js."""
import pathlib
N,G,O,R,B,P='#14215c','#1b7f2e','#ee8a12','#d93025','#1f4fd8','#5b21b6'
CSS=f'''*{{box-sizing:border-box;margin:0;padding:0}}body{{font-family:Inter,Arial,'Liberation Sans',sans-serif;color:{N};background:#f4f6fb}}
.c{{background:#fff;border:1.5px solid #d5daea;border-radius:10px;padding:16px}}h3{{font-size:13px;text-transform:uppercase;margin-bottom:12px}}
table{{width:100%;border-collapse:collapse;font-size:12.5px}}th{{background:{N};color:#fff;text-align:left;padding:8px 10px}}td{{padding:8px 10px;border-bottom:1px solid #e3e7f2}}
.t{{display:inline-block;padding:2px 9px;border-radius:20px;font-size:11px;font-weight:700;border:1.5px solid}}.g{{color:{G};border-color:{G}}}.o{{color:#b86500;border-color:{O}}}.r{{color:{R};border-color:{R}}}
.k b{{display:block;font-size:30px;margin:4px 0}}.k span{{font-size:12px}}.fic{{font-size:11px;font-weight:700;color:{R};border:1.5px dashed {R};border-radius:6px;padding:4px 9px}}
.bar{{display:flex;height:22px;border-radius:6px;overflow:hidden;gap:2px}}.bar i{{display:block}}.row{{display:flex;gap:14px}}p,li{{font-size:13px;line-height:1.6}}ol,ul{{padding-left:20px}}'''
def T(c,t): return f'<span class="t {c}">{t}</span>'
def table(head,rows): return '<table><tr>'+''.join(f'<th>{h}</th>' for h in head)+'</tr>'+''.join('<tr>'+''.join(f'<td>{x}</td>' for x in r)+'</tr>' for r in rows)+'</table>'
def kpi(t,v,s,c): return f'<div class="c k" style="flex:1;border-top:4px solid {c}"><span>{t}</span><b style="color:{c}">{v}</b><span>{s}</span></div>'
bar=f'<div class="bar"><i style="width:38%;background:{G}"></i><i style="width:47%;background:{O}"></i><i style="width:15%;background:#9aa3bd"></i></div><p style="margin-top:8px"><b style="color:{G}">■</b> Hybride post-quantique 38 % &nbsp; <b style="color:{O}">■</b> Classique 47 % &nbsp; <b style="color:#9aa3bd">■</b> Non déterminé 15 %</p>'
def page(w,h,body): return f'<!doctype html><meta charset="utf-8"><style>{CSS}body{{width:{w}px;height:{h}px;overflow:hidden}}</style><body>{body}</body>'

nav=''.join(f'<div style="padding:11px 16px;font-size:13px;{"background:#fff;color:"+N+";font-weight:700;border-radius:8px" if i==0 else ""}">{x}</div>' for i,x in enumerate(['Vue d\'ensemble','Connexions','Actifs','Fournisseurs','Rapports','Capteurs','Paramètres']))
dash=f'''<div class="row" style="height:100%;gap:0"><div style="width:190px;background:{N};color:#fff;padding:18px 12px"><div style="font-size:18px;font-weight:800;margin:0 6px 22px">PQC Radar</div>{nav}</div>
<div style="flex:1;padding:20px;display:flex;flex-direction:column;gap:14px"><div class="row" style="justify-content:space-between;align-items:center"><div style="font-size:21px;font-weight:800">Vue d'ensemble — 7 derniers jours</div><div class="fic">MAQUETTE · DONNÉES FICTIVES</div></div>
<div class="row">{kpi('Connexions TLS et SSH observées','12 480','214 services distincts',N)}{kpi('Hybrides post-quantiques','38 %','+4 points en 7 jours',G)}{kpi('Classiques','47 %','dont 9 services prioritaires',O)}{kpi('Alertes','6','TLS antérieur à 1.2, DNS en clair',R)}</div>
<div class="c"><h3>Répartition des échanges de clés</h3>{bar}</div>
<div class="c"><h3>Services à traiter en priorité</h3>{table(['Service','Protocole','Échange de clés','Données','Priorité','Action proposée'],[
['intranet.exemple.lab','TLS 1.2','secp256r1','RH',T('r','Haute'),'Passer en TLS 1.3 hybride'],['vpn.exemple.lab','IKEv2','ECDH','Accès distant',T('r','Haute'),'Vérifier le support ML-KEM'],
['mail.exemple.lab','TLS 1.3','X25519','Messagerie',T('o','Moyenne'),'Activer X25519MLKEM768'],['git.exemple.lab','SSH','curve25519','Code source',T('o','Moyenne'),'Mettre à jour OpenSSH'],
['www.exemple.lab','TLS 1.3','X25519MLKEM768','Public',T('g','OK'),'Aucune']])}</div></div></div>'''

def head(t,s): return f'<div style="background:{N};color:#fff;padding:26px 36px"><div style="font-size:12px;letter-spacing:2px">PQC RADAR</div><div style="font-size:23px;font-weight:800;margin:6px 0">{t}</div><div style="font-size:13px">{s}</div></div>'
foot='<div style="position:absolute;bottom:14px;left:36px;right:36px;font-size:11px;border-top:1px solid #d5daea;padding-top:8px">Maquette à données fictives · Confidentiel · Aide à la conformité, ne vaut pas certification</div>'
def rep(t,s,body): return f'<div style="background:#fff;height:100%">{head(t,s)}<div style="padding:22px 36px;display:flex;flex-direction:column;gap:14px">{body}</div>{foot}</div>'
direction=rep('Synthèse pour la direction','Société Exemple · décembre 2026 · périmètre : siège',
f'''<div class="row">{kpi('Indice d\'exposition (100 = pire)','62','à réduire sous 40',O)}{kpi('Échanges post-quantiques','38 %','objectif à fixer',G)}{kpi('Priorités hautes','2','services',R)}</div>
<div class="c"><h3>En trois phrases</h3><p>Près de la moitié des connexions observées utilisent un échange de clés classique : un attaquant qui les enregistre aujourd'hui pourrait les déchiffrer avec un futur ordinateur quantique. Les services RH et l'accès distant sont les plus sensibles. Les services web publics sont déjà protégés.</p></div>
<div class="c"><h3>Répartition</h3>{bar}</div>
<div class="c"><h3>Décisions attendues</h3><ol><li>Valider la mise à niveau de l'intranet RH.</li><li>Demander au fournisseur VPN sa feuille de route ML-KEM.</li><li>Ajouter une clause cryptographique aux contrats fournisseurs.</li></ol></div>
<div class="c"><h3>Limites de la mesure</h3><p>Seul le trafic passant par le port miroir est vu. L'authentification (certificats) n'est pas encore évaluée.</p></div>''')
tech=rep('Annexe technique et NIS 2','Inventaire, fournisseurs et correspondance avec l\'article 21.2',
f'''<div class="c"><h3>Inventaire (extrait)</h3>{table(['Serveur','Port','TLS','Groupe','Verdict'],[['10.0.10.12','443','1.2','secp256r1',T('o','classique')],['10.0.10.20','443','1.3','X25519',T('o','classique')],['10.0.10.31','443','1.3','X25519MLKEM768',T('g','hybride')],['10.0.20.5','8443','1.0','—',T('r','obsolète')]])}</div>
<div class="c"><h3>Fournisseurs (services publics)</h3>{table(['Fournisseur','Services testés','Hybrides','Statut'],[['Hébergeur A','4','4',T('g','OK')],['Éditeur paie B','2','0',T('r','à relancer')],['Infogérant C','3','1',T('o','en cours')]])}</div>
<div class="c"><h3>Correspondance NIS 2</h3>{table(['Point','Thème','Élément fourni'],[['21.2 d','Chaîne d\'approvisionnement','Tableau fournisseurs'],['21.2 f','Évaluation de l\'efficacité','Évolution de l\'indice'],['21.2 h','Cryptographie','Inventaire des échanges de clés'],['21.2 i','Gestion des actifs','Liste des services observés']])}</div>''')
for name,html in [('dashboard',page(1280,800,dash)),('rapport-direction',page(794,1123,direction)),('rapport-technique',page(794,1123,tech))]:
    pathlib.Path(name+'.html').write_text(html)
