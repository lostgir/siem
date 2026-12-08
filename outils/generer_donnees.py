"""
Génère les jeux de données de test cohérents entre les deux bases :
  - mongodb/donnees_test.js     (script mongosh : collections, validation, index, données)
  - cassandra/donnees_test.cql  (logs de connexion, compteurs, scores d'anomalie)

Les alertes MongoDB référencent les identifiants (UUID) des logs stockés dans
Cassandra : générer les deux fichiers ensemble garantit leur cohérence.
Les données sont pseudo-aléatoires mais reproductibles (graine fixe).

Usage (depuis le dossier siem/) :  python outils/generer_donnees.py
Dépendances : bcrypt, numpy, scikit-learn
"""
import json
import os
import random
import sys
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

import bcrypt

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RACINE, "app"))
from ia.caracteristiques import NOMS_CARACTERISTIQUES  # noqa: E402
from ia.modele import HYPERPARAMETRES, SEUIL_ANOMALIE, entrainer_et_scorer, evaluer  # noqa: E402

rnd = random.Random(2026)
LOCAL = timezone(timedelta(hours=1))
DEBUT = datetime(2026, 11, 24, 0, 0, tzinfo=LOCAL)
FIN = datetime(2026, 12, 7, 10, 0, tzinfo=LOCAL)  # « maintenant » dans les données
NB_JOURS = (FIN.date() - DEBUT.date()).days + 1


# ---------------------------------------------------------------- utilitaires
class OID(str):
    """Identifiant MongoDB (ObjectId) rendu en JS sous la forme ObjectId("...")."""


def oid(date):
    return OID(f"{int(date.timestamp()):08x}{rnd.getrandbits(64):016x}")


def nouvel_uuid():
    return str(uuid.UUID(int=rnd.getrandbits(128), version=4))


def js(v, ind=0):
    """Convertit une valeur Python en littéral JavaScript pour mongosh."""
    esp = "  " * ind
    if isinstance(v, OID):
        return f'ObjectId("{v}")'
    if isinstance(v, datetime):
        return f'ISODate("{v.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}")'
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return repr(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list):
        if not v:
            return "[]"
        if all(not isinstance(x, (dict, list)) for x in v):
            return "[" + ", ".join(js(x) for x in v) + "]"
        return "[\n" + ",\n".join(esp + "  " + js(x, ind + 1) for x in v) + "\n" + esp + "]"
    if isinstance(v, dict):
        items = [f"{esp}  {k}: {js(x, ind + 1)}" for k, x in v.items()]
        return "{\n" + ",\n".join(items) + "\n" + esp + "}"
    raise TypeError(type(v))


def cql_str(v):
    if v is None:
        return "null"
    if isinstance(v, (int, float)):
        return repr(v)
    return "'" + str(v).replace("'", "''") + "'"


def cql_ts(d):
    return "'" + d.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.000+0000") + "'"


def hacher(mdp):
    return bcrypt.hashpw(mdp.encode(), bcrypt.gensalt(rounds=10)).decode()


# ---------------------------------------------------------------- utilisateurs
H_ADMIN = hacher("Admin@2026")
H_ANALYSTE = hacher("Analyste@2026")

personnes = [
    # login, prenom, nom, role, niveau, specialite
    ("admin", "Youssef", "El Idrissi", "ADMIN", None, None),
    ("k.benjelloun", "Karim", "Benjelloun", "ADMIN", None, None),
    ("s.alami", "Salma", "Alami", "ADMIN", None, None),
    ("m.tazi", "Mehdi", "Tazi", "ADMIN", None, None),
    ("analyste", "Nadia", "Bennani", "ANALYSTE", 2, "Réseau"),
    ("o.chraibi", "Omar", "Chraibi", "ANALYSTE", 3, "Forensique"),
    ("i.fassi", "Imane", "Fassi", "ANALYSTE", 1, "Web"),
    ("a.berrada", "Amine", "Berrada", "ANALYSTE", 2, "Systèmes Windows"),
    ("h.ouazzani", "Hajar", "Ouazzani", "ANALYSTE", 1, "Réseau"),
    ("r.kettani", "Rachid", "Kettani", "ANALYSTE", 3, "Systèmes Linux"),
    ("l.squalli", "Leila", "Squalli", "ANALYSTE", 2, "Web"),
    ("y.amrani", "Yassine", "Amrani", "ANALYSTE", 1, "Systèmes Linux"),
    ("z.sebti", "Zineb", "Sebti", "ANALYSTE", 2, "Forensique"),
    ("t.lahlou", "Taha", "Lahlou", "ANALYSTE", 1, "Systèmes Windows"),
    ("g.bouzidi", "Ghita", "Bouzidi", "ANALYSTE", 3, "Réseau"),
    ("n.hajji", "Nabil", "Hajji", "ANALYSTE", 2, "Systèmes Linux"),
    ("f.zahraoui", "Fatima", "Zahraoui", "ANALYSTE", 1, "Web"),
    ("b.mansouri", "Badr", "Mansouri", "ANALYSTE", 2, "Systèmes Windows"),
    ("s.naciri", "Soukaina", "Naciri", "ANALYSTE", 1, "Réseau"),
    ("w.raji", "Walid", "Raji", "ANALYSTE", 2, "Forensique"),
    ("c.benkirane", "Chaimae", "Benkirane", "ANALYSTE", 1, "Web"),
    ("j.filali", "Jalil", "Filali", "ANALYSTE", 3, "Systèmes Windows"),
]

utilisateurs = []
for i, (login, prenom, nom, role, niveau, spec) in enumerate(personnes):
    cree = datetime(2026, 9, 1, 9, 0, tzinfo=LOCAL) + timedelta(days=i * 3)
    u = {
        "_id": oid(cree),
        "login": login,
        "nom": nom,
        "prenom": prenom,
        "email": f"{login.replace('.', '_')}@siem-entreprise.local",
        "motDePasseHash": H_ADMIN if role == "ADMIN" else H_ANALYSTE,
        "role": role,
        "actif": True,
        "tentativesEchouees": 0,
        "dateCreation": cree,
        "derniereConnexion": FIN - timedelta(hours=rnd.randint(1, 120)),
    }
    if role == "ANALYSTE":
        u["niveau"] = niveau
        u["specialite"] = spec
    utilisateurs.append(u)
# Un compte verrouillé après trop d'échecs, un compte désactivé
utilisateurs[19]["tentativesEchouees"] = 5
utilisateurs[19]["actif"] = False
utilisateurs[20]["tentativesEchouees"] = 2
utilisateurs[21]["actif"] = False
utilisateurs[21]["derniereConnexion"] = datetime(2026, 10, 15, 17, 30, tzinfo=LOCAL)

admins = [u for u in utilisateurs if u["role"] == "ADMIN"]
analystes = [u for u in utilisateurs if u["role"] == "ANALYSTE" and u["actif"]]

# ---------------------------------------------------------------- serveurs
def app_(nom, type_, version, port):
    return {"nom": nom, "type": type_, "version": version, "port": port}


serveurs_def = [
    ("srv-web-01", "10.10.1.11", "Ubuntu Server 22.04", "PRODUCTION", "CRITIQUE",
     [app_("Site e-commerce", "WEB", "nginx 1.24", 443), app_("OpenSSH", "SSH", "8.9p1", 22)]),
    ("srv-web-02", "10.10.1.12", "Ubuntu Server 22.04", "PRODUCTION", "CRITIQUE",
     [app_("Portail clients", "WEB", "Apache 2.4.58", 443), app_("OpenSSH", "SSH", "8.9p1", 22)]),
    ("srv-db-01", "10.10.2.21", "Debian 12", "PRODUCTION", "CRITIQUE",
     [app_("PostgreSQL", "BDD", "15.5", 5432), app_("OpenSSH", "SSH", "9.2p1", 22)]),
    ("srv-db-02", "10.10.2.22", "Rocky Linux 9", "PRODUCTION", "HAUTE",
     [app_("MySQL", "BDD", "8.0.35", 3306), app_("OpenSSH", "SSH", "8.7p1", 22)]),
    ("srv-mail-01", "10.10.3.31", "Debian 12", "PRODUCTION", "HAUTE",
     [app_("Dovecot IMAP", "MAIL", "2.3.19", 993), app_("Postfix SMTP", "MAIL", "3.7.6", 587),
      app_("Webmail Roundcube", "WEB", "1.6.5", 443)]),
    ("srv-vpn-01", "10.10.0.5", "pfSense 2.7", "PRODUCTION", "CRITIQUE",
     [app_("OpenVPN", "VPN", "2.6.8", 1194)]),
    ("srv-ad-01", "10.10.4.41", "Windows Server 2022", "PRODUCTION", "CRITIQUE",
     [app_("Active Directory", "ANNUAIRE", "2022", 389), app_("Bureau à distance", "RDP", "10.0", 3389)]),
    ("srv-ad-02", "10.10.4.42", "Windows Server 2022", "PRODUCTION", "HAUTE",
     [app_("Active Directory (secours)", "ANNUAIRE", "2022", 389), app_("Bureau à distance", "RDP", "10.0", 3389)]),
    ("srv-fs-01", "10.10.4.45", "Windows Server 2019", "PRODUCTION", "HAUTE",
     [app_("Partage de fichiers", "SMB", "3.1.1", 445), app_("Bureau à distance", "RDP", "10.0", 3389)]),
    ("srv-erp-01", "10.10.5.51", "Ubuntu Server 22.04", "PRODUCTION", "HAUTE",
     [app_("Odoo ERP", "WEB", "17.0", 8069), app_("OpenSSH", "SSH", "8.9p1", 22)]),
    ("srv-crm-01", "10.10.5.52", "Ubuntu Server 20.04", "PRODUCTION", "MOYENNE",
     [app_("SuiteCRM", "WEB", "8.4", 443), app_("OpenSSH", "SSH", "8.2p1", 22)]),
    ("srv-rh-01", "10.10.5.53", "Windows Server 2019", "PRODUCTION", "HAUTE",
     [app_("Application RH", "WEB", "IIS 10", 443), app_("Bureau à distance", "RDP", "10.0", 3389)]),
    ("srv-git-01", "10.10.6.61", "Ubuntu Server 22.04", "PRODUCTION", "HAUTE",
     [app_("GitLab", "WEB", "16.6", 443), app_("OpenSSH", "SSH", "8.9p1", 22)]),
    ("srv-ci-01", "10.10.6.62", "Ubuntu Server 22.04", "PRODUCTION", "MOYENNE",
     [app_("Jenkins", "WEB", "2.426", 8080), app_("OpenSSH", "SSH", "8.9p1", 22)]),
    ("srv-mon-01", "10.10.7.71", "Debian 12", "PRODUCTION", "MOYENNE",
     [app_("Zabbix", "WEB", "6.4", 443), app_("OpenSSH", "SSH", "9.2p1", 22)]),
    ("srv-bkp-01", "10.10.7.72", "Windows Server 2022", "PRODUCTION", "HAUTE",
     [app_("Veeam Backup", "SAUVEGARDE", "12.1", 9392), app_("Bureau à distance", "RDP", "10.0", 3389)]),
    ("srv-ftp-01", "10.10.8.81", "Debian 11", "PRODUCTION", "MOYENNE",
     [app_("vsftpd", "FTP", "3.0.3", 21), app_("OpenSSH", "SSH", "8.4p1", 22)]),
    ("srv-dns-01", "10.10.0.53", "Debian 12", "PRODUCTION", "HAUTE",
     [app_("BIND", "DNS", "9.18", 53), app_("OpenSSH", "SSH", "9.2p1", 22)]),
    ("srv-dev-01", "10.20.1.11", "Ubuntu Server 24.04", "TEST", "FAIBLE",
     [app_("Serveur de développement", "WEB", "Node.js 20", 3000), app_("OpenSSH", "SSH", "9.6p1", 22)]),
    ("srv-test-01", "10.20.1.12", "Ubuntu Server 24.04", "TEST", "FAIBLE",
     [app_("Recette e-commerce", "WEB", "nginx 1.24", 443), app_("OpenSSH", "SSH", "9.6p1", 22)]),
    ("srv-preprod-01", "10.20.2.11", "Ubuntu Server 22.04", "PREPRODUCTION", "MOYENNE",
     [app_("Préproduction portail", "WEB", "Apache 2.4.58", 443), app_("OpenSSH", "SSH", "8.9p1", 22)]),
]

serveurs = []
srv_par_code = {}
for i, (code, ip, os_, env, crit, apps) in enumerate(serveurs_def):
    ajout = datetime(2026, 9, 2, 10, 0, tzinfo=LOCAL) + timedelta(days=i)
    s = {
        "_id": oid(ajout),
        "nomHote": code,
        "adresseIP": ip,
        "systemeExploitation": os_,
        "environnement": env,
        "localisation": "Datacenter Casablanca" if i % 3 else "Datacenter Rabat",
        "criticite": crit,
        "statut": "ACTIF",
        "applications": [dict(a, actif=True) for a in apps],
        "responsable": admins[i % len(admins)]["login"],
        "dateAjout": ajout,
    }
    serveurs.append(s)
    srv_par_code[code] = s
srv_par_code["srv-preprod-01"]["statut"] = "MAINTENANCE"


def protocole_de(app_type):
    return {"SSH": "SSH", "WEB": "HTTPS", "RDP": "RDP", "MAIL": "IMAPS", "VPN": "OPENVPN",
            "SMB": "SMB", "FTP": "FTP", "BDD": "TCP", "ANNUAIRE": "LDAP", "SAUVEGARDE": "HTTPS",
            "DNS": "SSH"}[app_type]


def appli(code, type_):
    for a in srv_par_code[code]["applications"]:
        if a["type"] == type_:
            return a
    return srv_par_code[code]["applications"][0]


# ---------------------------------------------------------------- logs : trafic normal
UA_NAV = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0",
          "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_1) Safari/17.1",
          "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/121.0"]
logs = []          # tous les logs (dictionnaires)
etiquettes = []    # 1 = attaque simulée, 0 = normal


def ajouter_log(t, code, type_app, login, ip, statut, pays="MA", code_err=None,
                methode=None, ua=None, attaque=0):
    a = appli(code, type_app)
    proto = protocole_de(a["type"])
    if methode is None:
        methode = {"SSH": "CLE_SSH", "RDP": "KERBEROS", "OPENVPN": "CERTIFICAT+MFA",
                   "LDAP": "KERBEROS"}.get(proto, "MOT_DE_PASSE")
    if ua is None:
        ua = {"SSH": "OpenSSH_9.0", "RDP": "mstsc 10.0", "OPENVPN": "OpenVPN Connect 3.4",
              "IMAPS": "Thunderbird 115", "SMB": "SMB3 Windows 11", "FTP": "FileZilla 3.66",
              "TCP": "psql 15", "LDAP": "Windows 11"}.get(proto, rnd.choice(UA_NAV))
    log = {
        "log_id": nouvel_uuid(), "serveur_id": code, "application": a["nom"],
        "horodatage": t, "jour": t.date().isoformat(), "login_tente": login,
        "ip_source": ip, "port": a["port"], "protocole": proto, "methode_auth": methode,
        "statut": statut, "code_erreur": code_err, "pays": pays, "user_agent": ua,
    }
    logs.append(log)
    etiquettes.append(attaque)
    return log


employes = [  # login, ip du poste, serveurs habituels (code, type d'appli)
    ("m.alaoui", "10.30.1.15", [("srv-erp-01", "WEB"), ("srv-mail-01", "MAIL")]),
    ("s.bennis", "10.30.1.22", [("srv-crm-01", "WEB"), ("srv-mail-01", "MAIL")]),
    ("k.ziani", "10.30.1.31", [("srv-rh-01", "WEB"), ("srv-fs-01", "SMB")]),
    ("h.idrissi", "10.30.2.12", [("srv-git-01", "WEB"), ("srv-dev-01", "SSH")]),
    ("a.saidi", "10.30.2.18", [("srv-git-01", "WEB"), ("srv-ci-01", "WEB"), ("srv-test-01", "SSH")]),
    ("n.elamrani", "10.30.2.25", [("srv-db-01", "SSH"), ("srv-db-02", "SSH")]),
    ("r.bouhaddou", "10.30.3.10", [("srv-ad-01", "RDP"), ("srv-fs-01", "RDP")]),
    ("l.mouline", "10.30.3.14", [("srv-web-01", "SSH"), ("srv-web-02", "SSH"), ("srv-mon-01", "WEB")]),
    ("y.cherkaoui", "10.30.1.40", [("srv-erp-01", "WEB"), ("srv-fs-01", "SMB")]),
    ("d.benali", "10.30.1.44", [("srv-crm-01", "WEB"), ("srv-mail-01", "MAIL")]),
    ("i.tahiri", "10.30.4.11", [("srv-vpn-01", "VPN"), ("srv-mail-01", "MAIL")]),
    ("o.benmoussa", "10.30.4.17", [("srv-vpn-01", "VPN"), ("srv-erp-01", "WEB")]),
    ("deploy", "10.10.6.62", [("srv-web-01", "SSH"), ("srv-web-02", "SSH"), ("srv-test-01", "SSH")]),
]

IP_DOMICILE = {e[0]: (f"196.200.{rnd.randint(10, 250)}.{rnd.randint(2, 250)}",
                      f"105.{rnd.randint(64, 79)}.{rnd.randint(0, 255)}.{rnd.randint(2, 250)}") for e in employes}

for j in range(NB_JOURS):
    jour = DEBUT + timedelta(days=j)
    week_end = jour.weekday() >= 5
    for login, ip, cibles in employes:
        if week_end and rnd.random() < 0.9:
            continue
        nb = rnd.randint(4, 8) if login != "deploy" else rnd.randint(2, 4)
        for _ in range(nb):
            t = jour + timedelta(hours=rnd.randint(8, 17), minutes=rnd.randint(0, 59),
                                 seconds=rnd.randint(0, 59))
            if t > FIN:
                continue
            code, type_ = rnd.choice(cibles)
            ip_src = ip
            if type_ == "VPN":  # télétravail : IP publique d'un FAI marocain (fictive)
                ip_src = IP_DOMICILE[login][rnd.random() < 0.2]
            if rnd.random() < 0.06:  # faute de frappe isolée, suivie d'un succès
                ajouter_log(t, code, type_, login, ip_src, "ECHEC", code_err="MAUVAIS_MOT_DE_PASSE")
                t += timedelta(seconds=rnd.randint(5, 40))
            ajouter_log(t, code, type_, login, ip_src, "SUCCES")
    # Sauvegarde nocturne planifiée (compte de service) : régulière, donc normale
    t = jour + timedelta(hours=2, minutes=rnd.randint(0, 4))
    if t <= FIN:
        ajouter_log(t, "srv-bkp-01", "RDP", "svc_backup", "10.10.7.72", "SUCCES", methode="KERBEROS")
        ajouter_log(t + timedelta(minutes=3), "srv-db-01", "SSH", "svc_backup", "10.10.7.72", "SUCCES")
    # Supervision Zabbix toutes les 6 heures
    for h in (0, 6, 12, 18):
        t = jour + timedelta(hours=h, minutes=1)
        if t <= FIN:
            ajouter_log(t, "srv-mon-01", "SSH", "zabbix", "10.10.7.71", "SUCCES")

# ---------------------------------------------------------------- IP suspectes
# Adresses fictives issues des plages réservées à la documentation (RFC 5737)
ips_def = [
    # ip, pays, score, motif, origine, bloquee
    ("203.0.113.45", "RU", 95, "Force brute SSH répétée", "LISTE_NOIRE", True),
    ("203.0.113.78", "CN", 88, "Force brute RDP", "LISTE_NOIRE", True),
    ("198.51.100.23", "BR", 82, "Password spraying sur la messagerie", "IA", True),
    ("198.51.100.67", "NL", 76, "Scan de ports et tentatives SSH", "LISTE_NOIRE", False),
    ("192.0.2.77", "CN", 91, "Bourrage d'identifiants (credential stuffing)", "LISTE_NOIRE", True),
    ("192.0.2.140", "US", 64, "Nœud de sortie Tor", "LISTE_NOIRE", False),
    ("203.0.113.12", "VN", 70, "Tentatives FTP anonymes", "MANUEL", False),
    ("198.51.100.201", "IR", 85, "Force brute VPN", "IA", True),
    ("203.0.113.199", "UA", 58, "Connexions hors horaires inhabituelles", "IA", False),
    ("192.0.2.18", "NG", 79, "Phishing : identifiants volés réutilisés", "MANUEL", True),
    ("198.51.100.9", "RO", 67, "Énumération de comptes", "LISTE_NOIRE", False),
    ("203.0.113.250", "KP", 99, "Groupe APT connu (renseignement CTI)", "LISTE_NOIRE", True),
    ("192.0.2.55", "IN", 61, "Robot de scan web", "LISTE_NOIRE", False),
    ("198.51.100.150", "DE", 55, "Hébergeur abusif", "LISTE_NOIRE", False),
    ("203.0.113.88", "RU", 93, "Force brute sur comptes privilégiés", "IA", True),
    ("192.0.2.200", "FR", 45, "Connexion VPN depuis un pays inhabituel", "IA", False),
    ("198.51.100.33", "CN", 87, "Force brute MySQL", "LISTE_NOIRE", True),
    ("203.0.113.5", "TR", 52, "Tentatives web répétées", "MANUEL", False),
    ("192.0.2.99", "PK", 73, "Password spraying RDP", "IA", True),
    ("198.51.100.88", "US", 40, "Scanner de vulnérabilités (Shodan)", "LISTE_NOIRE", False),
    ("203.0.113.160", "BR", 69, "Botnet Mirai", "LISTE_NOIRE", True),
    ("192.0.2.230", "SG", 48, "Activité suspecte signalée par un partenaire", "MANUEL", False),
]
ip_pays = {d[0]: d[1] for d in ips_def}

# ---------------------------------------------------------------- incidents (attaques)
regles = []


def regle(code, nom, desc, type_, sev, seuil=None, fenetre=None, plage=None, protocoles=None,
          exceptions=None, active=True, createur=0, modele=False, **extra):
    r = {
        "_id": oid(datetime(2026, 9, 10, 9, 0, tzinfo=LOCAL) + timedelta(days=len(regles))),
        "code": code, "nom": nom, "description": desc, "type": type_,
        "seuil": seuil, "fenetreMinutes": fenetre, "plageHoraire": plage,
        "protocoles": protocoles or [], "exceptions": exceptions or [],
        "severite": sev, "active": active,
        "createurId": admins[createur]["_id"],
        "modeleId": None, "dateCreation": None, "nbDeclenchements": 0,
    }
    r.update(extra)
    r["dateCreation"] = datetime.fromtimestamp(int(r["_id"][:8], 16), LOCAL)
    r["_modele"] = modele
    regles.append(r)
    return r


R = {}
R["R01"] = regle("R01", "Force brute SSH", "Au moins 5 échecs SSH depuis la même IP en 10 minutes",
                 "SEUIL_ECHECS", "HAUTE", 5, 10, protocoles=["SSH"])
R["R02"] = regle("R02", "Force brute RDP", "Au moins 8 échecs RDP depuis la même IP en 15 minutes",
                 "SEUIL_ECHECS", "HAUTE", 8, 15, protocoles=["RDP"], createur=1)
R["R03"] = regle("R03", "Échecs d'authentification web", "Au moins 10 échecs HTTPS/IMAPS en 5 minutes",
                 "SEUIL_ECHECS", "MOYENNE", 10, 5, protocoles=["HTTPS", "IMAPS"], createur=1)
R["R04"] = regle("R04", "Attaque sur compte privilégié", "Au moins 3 échecs sur root/admin/administrator en 10 minutes",
                 "SEUIL_ECHECS", "CRITIQUE", 3, 10, protocoles=["SSH", "RDP", "TCP"], createur=0,
                 loginsCibles=["root", "admin", "administrator"])
R["R05"] = regle("R05", "Connexion hors horaires", "Connexion réussie entre 20h et 7h (heure locale)",
                 "HORAIRE_INHABITUEL", "MOYENNE", plage="20:00-07:00",
                 exceptions=["svc_backup", "zabbix", "deploy"], createur=2)
R["R06"] = regle("R06", "Activité le week-end sur serveur critique", "Connexion réussie le samedi ou le dimanche",
                 "HORAIRE_INHABITUEL", "FAIBLE", plage="SAM-DIM", exceptions=["svc_backup", "zabbix"], createur=2,
                 criticiteMin="CRITIQUE")
R["R07"] = regle("R07", "Tentative depuis une IP en liste noire", "Échec de connexion depuis une IP suspecte connue",
                 "IP_LISTE_NOIRE", "HAUTE", createur=3)
R["R08"] = regle("R08", "Connexion réussie depuis une IP en liste noire", "Succès d'authentification depuis une IP suspecte",
                 "IP_LISTE_NOIRE", "CRITIQUE", createur=3)
R["R09"] = regle("R09", "Anomalie détectée par l'IA", "Score d'anomalie Isolation Forest >= 0,58",
                 "ANOMALIE_IA", "MOYENNE", exceptions=["svc_backup", "zabbix"], createur=0, modele=True,
                 seuilScore=SEUIL_ANOMALIE)
R["R10"] = regle("R10", "Anomalie forte détectée par l'IA", "Score d'anomalie Isolation Forest >= 0,65",
                 "ANOMALIE_IA", "HAUTE", exceptions=["svc_backup", "zabbix"], createur=0, modele=True,
                 seuilScore=0.65)
R["R11"] = regle("R11", "Force brute VPN", "Au moins 6 échecs VPN depuis la même IP en 30 minutes",
                 "SEUIL_ECHECS", "MOYENNE", 6, 30, protocoles=["OPENVPN"], createur=1)
R["R12"] = regle("R12", "Échecs FTP (désactivée)", "Règle en cours de réglage : trop de faux positifs",
                 "SEUIL_ECHECS", "FAIBLE", 15, 60, protocoles=["FTP"], active=False, createur=1)
R10_SEUIL = 0.65

incidents = []  # (regle, serveur, ip, logs, scenario, faux_positif)
LOGINS_BF = ["root", "admin", "test", "ubuntu", "oracle", "postgres", "user", "guest", "pi", "ftpuser"]
UA_BOT = ["libssh2_1.10.0", "Go-http-client/1.1", "python-requests/2.31", "Hydra v9.5", "nmap NSE"]


def incident_force_brute(jour, heure, code, type_app, ip, nb, regle_code, succes_final=False,
                         logins=None, pas=(4, 40), statut_err="MAUVAIS_MOT_DE_PASSE"):
    t = DEBUT + timedelta(days=jour, hours=heure, minutes=rnd.randint(0, 50))
    pays = ip_pays.get(ip, "RU")
    lst = []
    for k in range(nb):
        login = rnd.choice(logins or LOGINS_BF)
        err = "UTILISATEUR_INCONNU" if login not in ("root", "admin", "administrator") and rnd.random() < 0.6 else statut_err
        lst.append(ajouter_log(t, code, type_app, login, ip, "ECHEC", pays=pays, code_err=err,
                               methode="MOT_DE_PASSE", ua=rnd.choice(UA_BOT), attaque=1))
        t += timedelta(seconds=rnd.randint(*pas))
    if succes_final and regle_code == "R07":
        regle_code = "R08"  # succès depuis une IP en liste noire : règle critique dédiée
    if succes_final:
        lst.append(ajouter_log(t, code, type_app, "admin", ip, "SUCCES", pays=pays, methode="MOT_DE_PASSE",
                               ua=rnd.choice(UA_BOT), attaque=1))
    incidents.append({"regle": R[regle_code], "serveur": code, "ip": ip, "logs": lst,
                      "succes": succes_final, "fp": False})


def incident_hors_horaires(jour, heure, code, type_app, login, ip, pays, regle_code="R05", fp=False):
    t = DEBUT + timedelta(days=jour, hours=heure, minutes=rnd.randint(0, 59))
    lst = [ajouter_log(t, code, type_app, login, ip, "SUCCES", pays=pays, attaque=0 if fp else 1)]
    incidents.append({"regle": R[regle_code], "serveur": code, "ip": ip, "logs": lst, "succes": True, "fp": fp})


def incident_typo(jour, heure, code, type_app, login, ip, nb, regle_code):
    """Faux positif : un employé se trompe plusieurs fois de mot de passe."""
    t = DEBUT + timedelta(days=jour, hours=heure, minutes=rnd.randint(0, 50))
    lst = []
    for _ in range(nb):
        lst.append(ajouter_log(t, code, type_app, login, ip, "ECHEC", code_err="MAUVAIS_MOT_DE_PASSE"))
        t += timedelta(seconds=rnd.randint(10, 50))
    lst.append(ajouter_log(t, code, type_app, login, ip, "SUCCES"))
    incidents.append({"regle": R[regle_code], "serveur": code, "ip": ip, "logs": lst, "succes": True, "fp": True})


# Chronologie des incidents (jour 0 = 24/11/2026, jour 13 = 07/12/2026)
incident_force_brute(0, 3, "srv-web-01", "SSH", "203.0.113.45", 9, "R01")
incident_force_brute(0, 14, "srv-ad-01", "RDP", "203.0.113.78", 10, "R02", logins=["administrator", "admin", "backup", "scanner"])
incident_typo(1, 9, "srv-erp-01", "SSH", "y.cherkaoui", "10.30.1.40", 5, "R01")
incident_force_brute(1, 22, "srv-mail-01", "MAIL", "198.51.100.23", 12, "R03", logins=["contact", "rh", "compta", "direction", "support", "info", "ventes"], pas=(2, 20))
incident_force_brute(2, 1, "srv-db-02", "SSH", "198.51.100.33", 8, "R01", logins=["root", "mysql", "admin"])
incident_hors_horaires(2, 3, "srv-vpn-01", "VPN", "i.tahiri", "192.0.2.200", "FR")
incident_force_brute(3, 4, "srv-git-01", "SSH", "198.51.100.67", 7, "R01")
incident_force_brute(3, 11, "srv-web-02", "SSH", "203.0.113.88", 6, "R04", logins=["root", "admin"])
incident_typo(4, 10, "srv-rh-01", "RDP", "k.ziani", "10.30.1.31", 9, "R02")
incident_force_brute(4, 23, "srv-vpn-01", "VPN", "198.51.100.201", 8, "R11", logins=["vpnuser", "admin", "o.benmoussa", "i.tahiri"], pas=(30, 200))
incident_force_brute(5, 2, "srv-ftp-01", "FTP", "203.0.113.12", 6, "R07", logins=["anonymous", "ftp", "ftpuser"])
incident_hors_horaires(5, 23, "srv-db-01", "SSH", "n.elamrani", "10.30.2.25", "MA", fp=True)
incident_force_brute(6, 15, "srv-fs-01", "RDP", "192.0.2.99", 9, "R02", logins=["administrator", "k.ziani", "r.bouhaddou", "y.cherkaoui", "m.alaoui"])
incident_force_brute(6, 4, "srv-ci-01", "SSH", "192.0.2.140", 5, "R07")
incident_hors_horaires(6, 11, "srv-ad-01", "RDP", "r.bouhaddou", "10.30.3.10", "MA", regle_code="R06", fp=True)
incident_force_brute(7, 2, "srv-web-01", "SSH", "203.0.113.250", 7, "R04", succes_final=True, logins=["root", "admin"])
incident_force_brute(7, 13, "srv-crm-01", "WEB", "192.0.2.77", 12, "R03", logins=["s.bennis", "d.benali", "admin", "commercial", "manager"], pas=(1, 15))
incident_force_brute(8, 5, "srv-dns-01", "SSH", "198.51.100.9", 6, "R01")
incident_hors_horaires(8, 2, "srv-erp-01", "WEB", "m.alaoui", "203.0.113.199", "UA")
incident_force_brute(8, 20, "srv-mail-01", "MAIL", "192.0.2.18", 4, "R07", logins=["direction", "compta"], succes_final=True)
incident_force_brute(9, 3, "srv-db-01", "SSH", "203.0.113.88", 6, "R04", logins=["root", "postgres", "admin"])
incident_typo(9, 15, "srv-git-01", "WEB", "a.saidi", "10.30.2.18", 11, "R03")
incident_force_brute(10, 1, "srv-ad-02", "RDP", "203.0.113.78", 9, "R02", logins=["administrator", "admin", "svc_sql"])
incident_force_brute(10, 16, "srv-web-02", "WEB", "192.0.2.55", 11, "R03", logins=["admin", "test", "demo", "client"], pas=(1, 10))
incident_hors_horaires(11, 4, "srv-git-01", "WEB", "h.idrissi", "192.0.2.230", "SG")
incident_force_brute(11, 9, "srv-test-01", "SSH", "198.51.100.150", 5, "R01")
incident_force_brute(12, 3, "srv-db-02", "SSH", "198.51.100.33", 7, "R04", logins=["root", "mysql"])
incident_force_brute(12, 21, "srv-vpn-01", "VPN", "198.51.100.201", 7, "R11", logins=["vpnuser", "i.tahiri", "admin"], pas=(60, 240))
incident_force_brute(13, 1, "srv-web-01", "SSH", "203.0.113.160", 8, "R01")
incident_force_brute(13, 6, "srv-rh-01", "RDP", "192.0.2.99", 8, "R02", logins=["administrator", "k.ziani", "rh_admin"], succes_final=True)

logs.sort(key=lambda l: l["horodatage"])

# ---------------------------------------------------------------- IA : scores Isolation Forest
modele, scores = entrainer_et_scorer(logs)
INDEX_LOG = {l["log_id"]: i for i, l in enumerate(logs)}
VERSION_MODELE = "IF-v2"

# ---------------------------------------------------------------- alertes
alertes = []
sev_rang = {"FAIBLE": 1, "MOYENNE": 2, "HAUTE": 3, "CRITIQUE": 4}


def suivi(date, analyste, action, ancien, nouveau, commentaire):
    return {"date": date, "analysteId": analyste["_id"], "analysteLogin": analyste["login"],
            "action": action, "ancienStatut": ancien, "nouveauStatut": nouveau, "commentaire": commentaire}


COMMENTAIRES_RESOLU = [
    "IP bloquée sur le pare-feu périmétrique, aucune connexion réussie constatée.",
    "Règle fail2ban ajoutée, IP ajoutée à la liste noire pour 30 jours.",
    "Accès SSH par mot de passe désactivé, authentification par clé uniquement.",
    "Compte ciblé vérifié : mot de passe changé par précaution et MFA activé.",
    "Blocage géographique appliqué sur le VPN pour ce pays.",
]
COMMENTAIRES_FP = [
    "L'utilisateur a confirmé avoir oublié son nouveau mot de passe : faux positif.",
    "Intervention planifiée validée par le responsable (ticket de changement) : faux positif.",
    "Astreinte de l'équipe système, connexion légitime confirmée par téléphone.",
]
journal_modifs = []  # entrées de journal d'accès produites par le traitement des alertes

for n, inc in enumerate(incidents):
    lg = inc["logs"]
    r = inc["regle"]
    srv = srv_par_code[inc["serveur"]]
    debut_inc = lg[0]["horodatage"]
    creee = lg[-1]["horodatage"] + timedelta(minutes=rnd.randint(1, 4))
    sev = r["severite"]
    if inc["succes"] and not inc["fp"] and r["type"] != "HORAIRE_INHABITUEL":
        sev = "CRITIQUE"
    elif srv["criticite"] == "CRITIQUE" and sev_rang[sev] < 3 and not inc["fp"]:
        sev = "HAUTE"
    nb_echecs = sum(1 for x in lg if x["statut"] == "ECHEC")
    max_score = max(scores[INDEX_LOG[x["log_id"]]] for x in lg)
    risque = min(100, round(20 * sev_rang[sev] + 25 * max_score + (10 if inc["succes"] else 0)))
    if inc["fp"]:
        risque = min(risque, 45)
    age_jours = (FIN - creee).days
    analyste = analystes[(n * 7) % len(analystes)]
    if inc["fp"] and age_jours >= 1:
        statut = "FAUX_POSITIF"
    elif age_jours >= 5:
        statut = "RESOLUE"
    elif age_jours >= 2:
        statut = rnd.choice(["RESOLUE", "EN_COURS"])
    elif age_jours >= 1:
        statut = "EN_COURS"
    else:
        statut = "NOUVELLE"

    if r["type"] == "HORAIRE_INHABITUEL":
        titre = f"{r['nom']} : {lg[0]['login_tente']} sur {srv['nomHote']}"
        desc = (f"Connexion réussie de {lg[0]['login_tente']} à {debut_inc.strftime('%Hh%M')} "
                f"depuis {inc['ip']} ({lg[0]['pays']}).")
    elif r["type"] == "IP_LISTE_NOIRE":
        titre = f"{r['nom']} ({inc['ip']}) sur {srv['nomHote']}"
        desc = (f"{len(lg)} tentatives depuis {inc['ip']}, IP présente dans la liste des IP suspectes"
                + (" ; une connexion a réussi." if inc["succes"] else "."))
    else:
        titre = f"{r['nom']} depuis {inc['ip']} sur {srv['nomHote']}"
        desc = (f"{nb_echecs} échecs d'authentification en "
                f"{max(1, int((lg[-1]['horodatage'] - debut_inc).total_seconds() // 60))} min "
                f"({lg[0]['protocole']}, port {lg[0]['port']})"
                + (" suivis d'une connexion RÉUSSIE." if inc["succes"] else "."))

    suivis = []
    cloture = None
    if statut != "NOUVELLE":
        t1 = creee + timedelta(minutes=rnd.randint(5, 90))
        suivis.append(suivi(t1, analyste, "PRISE_EN_CHARGE", "NOUVELLE", "EN_COURS",
                            "Prise en charge, analyse des logs en cours."))
        t2 = t1 + timedelta(minutes=rnd.randint(10, 120))
        suivis.append(suivi(t2, analyste, "COMMENTAIRE", "EN_COURS", "EN_COURS",
                            f"{len(lg)} événements corrélés, IP {inc['ip']} ({lg[0]['pays']})."))
        if statut in ("RESOLUE", "FAUX_POSITIF"):
            cloture = t2 + timedelta(minutes=rnd.randint(20, 600))
            com = rnd.choice(COMMENTAIRES_FP if statut == "FAUX_POSITIF" else COMMENTAIRES_RESOLU)
            suivis.append(suivi(cloture, analyste, "CLOTURE", "EN_COURS", statut, com))
        for s in suivis:
            journal_modifs.append((s["date"], analyste, s["action"], n))

    a = {
        "_id": oid(creee),
        "titre": titre,
        "description": desc,
        "dateCreation": creee,
        "severite": sev,
        "statut": statut,
        "scoreRisque": risque,
        "ipSource": inc["ip"],
        "serveurId": srv["_id"],
        "serveurNom": srv["nomHote"],
        "regle": {"regleId": r["_id"], "code": r["code"], "nom": r["nom"], "type": r["type"]},
        "analysteId": analyste["_id"] if statut != "NOUVELLE" else None,
        "nbEvenements": len(lg),
        "preuves": [{"logId": x["log_id"], "horodatage": x["horodatage"], "login": x["login_tente"],
                     "statut": x["statut"], "scoreIA": scores[INDEX_LOG[x["log_id"]]]} for x in lg[:20]],
        "suivis": suivis,
        "dateCloture": cloture,
        "cleDedup": f"{srv['nomHote']}|{inc['ip']}|{debut_inc.date().isoformat()}",
        "reglesDeclenchees": [r["code"]],
        "tags": sorted({lg[0]["protocole"].lower(), lg[0]["pays"]}
                       | ({"compromission"} if inc["succes"] and not inc["fp"] else set())),
    }
    alertes.append(a)
    r["nbDeclenchements"] += 1

# Alertes produites par le module IA (règles R09/R10) : logs les plus anormaux
# non couverts par une alerte de règle classique, regroupés par (IP, serveur, jour)
couverts = {p["logId"] for a in alertes for p in a["preuves"]}
groupes = defaultdict(list)
for log, s in zip(logs, scores):
    if s >= SEUIL_ANOMALIE and log["log_id"] not in couverts and log["login_tente"] not in ("svc_backup", "zabbix"):
        groupes[(log["ip_source"], log["serveur_id"], log["jour"])].append((log, s))
for (ip, code, jour), lst in sorted(groupes.items(), key=lambda kv: -max(s for _, s in kv[1]))[:6]:
    smax = max(s for _, s in lst)
    r = R["R10"] if smax >= R10_SEUIL else R["R09"]
    srv = srv_par_code[code]
    creee = lst[-1][0]["horodatage"] + timedelta(minutes=10)
    statut = "NOUVELLE" if (FIN - creee).days < 2 else "RESOLUE"
    analyste = analystes[len(alertes) % len(analystes)]
    suivis, cloture = [], None
    if statut == "RESOLUE":
        t1 = creee + timedelta(hours=1)
        cloture = t1 + timedelta(hours=2)
        suivis = [suivi(t1, analyste, "PRISE_EN_CHARGE", "NOUVELLE", "EN_COURS", "Vérification du comportement signalé par l'IA."),
                  suivi(cloture, analyste, "CLOTURE", "EN_COURS", "RESOLUE", "Comportement inhabituel confirmé, utilisateur contacté et sensibilisé.")]
        for s_ in suivis:
            journal_modifs.append((s_["date"], analyste, s_["action"], len(alertes)))
    a = {
        "_id": oid(creee),
        "titre": f"{r['nom']} : {lst[0][0]['login_tente']}@{code} depuis {ip}",
        "description": f"{len(lst)} connexion(s) jugée(s) anormale(s) par le modèle {VERSION_MODELE} (score max {smax:.2f}).",
        "dateCreation": creee, "severite": r["severite"], "statut": statut,
        "scoreRisque": min(100, round(100 * smax)), "ipSource": ip,
        "serveurId": srv["_id"], "serveurNom": code,
        "regle": {"regleId": r["_id"], "code": r["code"], "nom": r["nom"], "type": r["type"]},
        "analysteId": analyste["_id"] if statut != "NOUVELLE" else None,
        "nbEvenements": len(lst),
        "preuves": [{"logId": l["log_id"], "horodatage": l["horodatage"], "login": l["login_tente"],
                     "statut": l["statut"], "scoreIA": s} for l, s in lst[:20]],
        "suivis": suivis, "dateCloture": cloture,
        "cleDedup": f"{code}|{ip}|{jour}",
        "reglesDeclenchees": [r["code"]],
        "tags": ["ia", lst[0][0]["protocole"].lower()],
    }
    alertes.append(a)
    r["nbDeclenchements"] += 1

alertes.sort(key=lambda a: a["dateCreation"])

# ---------------------------------------------------------------- modèles IA
modeles = [
    {"_id": oid(datetime(2026, 10, 1, 10, 0, tzinfo=LOCAL)), "nom": "Détection d'anomalies de connexion",
     "algorithme": "IsolationForest", "version": "IF-v1",
     "caracteristiques": NOMS_CARACTERISTIQUES[:7], "seuilAnomalie": 0.65,
     "hyperparametres": {"n_estimators": 100, "contamination": 0.05, "random_state": 42},
     "dateEntrainement": datetime(2026, 10, 1, 10, 0, tzinfo=LOCAL), "nbLogsEntrainement": 412,
     "precision": 0.71, "rappel": 0.58, "actif": False,
     "commentaire": "Première version : sans les compteurs par IP, trop de faux négatifs."},
    {"_id": oid(datetime(2026, 11, 24, 0, 30, tzinfo=LOCAL)), "nom": "Détection d'anomalies de connexion",
     "algorithme": "IsolationForest", "version": VERSION_MODELE,
     "caracteristiques": NOMS_CARACTERISTIQUES, "seuilAnomalie": SEUIL_ANOMALIE,
     "hyperparametres": {k: v for k, v in HYPERPARAMETRES.items()},
     "dateEntrainement": datetime(2026, 11, 24, 0, 30, tzinfo=LOCAL), "nbLogsEntrainement": len(logs),
     "precision": None, "rappel": None, "actif": True,
     "commentaire": "Ajout des fenêtres glissantes (échecs 10 min, logins distincts 1 h)."},
    {"_id": oid(datetime(2026, 11, 20, 15, 0, tzinfo=LOCAL)), "nom": "Essai Local Outlier Factor",
     "algorithme": "LocalOutlierFactor", "version": "LOF-test",
     "caracteristiques": NOMS_CARACTERISTIQUES, "seuilAnomalie": 1.5,
     "hyperparametres": {"n_neighbors": 20}, "dateEntrainement": datetime(2026, 11, 20, 15, 0, tzinfo=LOCAL),
     "nbLogsEntrainement": 655, "precision": 0.64, "rappel": 0.69, "actif": False,
     "commentaire": "Comparaison : plus lent et moins précis que l'Isolation Forest."},
]

# Évaluation du modèle (on connaît la vérité terrain car les attaques sont simulées)
ids_attaque = {x["log_id"] for inc in incidents if not inc["fp"] for x in inc["logs"]}
y = [1 if l["log_id"] in ids_attaque else 0 for l in logs]
perf = evaluer(scores, y, SEUIL_ANOMALIE)
modeles[1]["precision"] = perf["precision"]
modeles[1]["rappel"] = perf["rappel"]
modeles[1]["f1"] = perf["f1"]
# Taux de détection au niveau incident : au moins un log de l'attaque au-dessus du seuil
inc_reels = [inc for inc in incidents if not inc["fp"]]
detectes = sum(1 for inc in inc_reels if max(scores[INDEX_LOG[x["log_id"]]] for x in inc["logs"]) >= SEUIL_ANOMALIE)
modeles[1]["tauxDetectionIncidents"] = round(detectes / len(inc_reels), 3)
perf["incidentsDetectes"] = f"{detectes}/{len(inc_reels)}"

for r in regles:
    if r.pop("_modele"):
        r["modeleId"] = modeles[1]["_id"]

# ---------------------------------------------------------------- IP suspectes (documents)
ips = []
for i, (ip, pays, score, motif, origine, bloquee) in enumerate(ips_def):
    ajout = datetime(2026, 10, 20, 8, 0, tzinfo=LOCAL) + timedelta(days=i, hours=rnd.randint(0, 9))
    vus = [l for l in logs if l["ip_source"] == ip]
    d = {
        "_id": oid(ajout), "adresseIP": ip, "scoreReputation": float(score), "pays": pays,
        "motif": motif, "origine": origine, "dateAjout": ajout,
        "dateExpiration": ajout + timedelta(days=120 if score >= 80 else 60),
        "bloquee": bloquee,
        "nbSignalements": 1 + len({l["jour"] for l in vus}),
        "derniereActivite": vus[-1]["horodatage"] if vus else None,
        "tags": [t for t, c in [("bruteforce", "brute" in motif.lower()), ("tor", "tor" in motif.lower()),
                                ("scan", "scan" in motif.lower()), ("spraying", "spraying" in motif.lower()),
                                ("apt", "apt" in motif.lower())] if c],
    }
    if origine == "MANUEL":
        d["signaleePar"] = admins[i % len(admins)]["_id"]
    ips.append(d)
# IP déjà expirée (pour la requête de purge)
ips[19]["dateExpiration"] = datetime(2026, 11, 30, 0, 0, tzinfo=LOCAL)

# ---------------------------------------------------------------- journal des accès
journal = []
IP_POSTES = {u["login"]: f"10.40.0.{10 + i}" for i, u in enumerate(utilisateurs)}


def jrn(t, u, action, ressource, resultat="SUCCES", details=None, methode="GET", ip=None):
    journal.append({
        "_id": oid(t), "utilisateurId": u["_id"] if u else None, "login": u["login"] if u else "inconnu",
        "role": u["role"] if u else None, "horodatage": t, "action": action, "ressource": ressource,
        "methode": methode, "adresseIP": ip or (IP_POSTES[u["login"]] if u else "10.40.0.250"),
        "resultat": resultat, "details": details,
    })


for j in range(NB_JOURS):
    jour = DEBUT + timedelta(days=j)
    if jour.weekday() >= 5:
        continue
    presents = rnd.sample(analystes, 3) + [rnd.choice(admins)]
    for u in presents:
        t = jour + timedelta(hours=8, minutes=rnd.randint(0, 50))
        if t > FIN:
            continue
        if rnd.random() < 0.15:
            jrn(t - timedelta(minutes=1), u, "CONNEXION", "/api/auth/login", "ECHEC", "Mot de passe incorrect", "POST")
        jrn(t, u, "CONNEXION", "/api/auth/login", "SUCCES", None, "POST")
        jrn(t + timedelta(minutes=2), u, "CONSULTATION", "/api/tableau-de-bord")
        jrn(t + timedelta(minutes=5), u, "CONSULTATION", "/api/alertes")
        if u["role"] == "ADMIN" and rnd.random() < 0.5:
            jrn(t + timedelta(minutes=20), u, "CONSULTATION", "/api/journal-acces")
        jrn(t + timedelta(hours=rnd.randint(6, 9)), u, "DECONNEXION", "/api/auth/logout", "SUCCES", None, "POST")

for t, u, action, n in journal_modifs:
    jrn(t, u, "MODIFICATION", "/api/alertes", "SUCCES",
        f"Alerte n°{n + 1} : {action.lower().replace('_', ' ')}", "PATCH")

# Accès refusés (contrôle des rôles) et attaque sur la plateforme elle-même
jrn(datetime(2026, 12, 2, 10, 15, tzinfo=LOCAL), analystes[3], "ACCES_REFUSE", "/api/utilisateurs", "REFUSE",
    "Rôle ANALYSTE insuffisant (ADMIN requis)")
jrn(datetime(2026, 12, 4, 14, 2, tzinfo=LOCAL), analystes[6], "ACCES_REFUSE", "/api/regles", "REFUSE",
    "Rôle ANALYSTE insuffisant (ADMIN requis)", "POST")
u_verrou = utilisateurs[19]
for k in range(5):
    jrn(datetime(2026, 12, 5, 7, 40 + k, tzinfo=LOCAL), u_verrou, "CONNEXION", "/api/auth/login", "ECHEC",
        "Mot de passe incorrect" + (" - compte verrouillé" if k == 4 else ""), "POST", ip="10.40.0.29")
jrn(datetime(2026, 12, 6, 23, 12, tzinfo=LOCAL), None, "CONNEXION", "/api/auth/login", "ECHEC",
    "Login inexistant : 'admin' OR 1=1 (tentative d'injection rejetée)", "POST", ip="10.30.9.66")
journal.sort(key=lambda d: d["horodatage"])

# =============================================================== ÉCRITURE donnees_test.js
SCHEMAS = r'''
// ---------------------------------------------------------------------------
// 1. Création des collections avec règles de validation ($jsonSchema)
// ---------------------------------------------------------------------------
const SEVERITES = ["FAIBLE", "MOYENNE", "HAUTE", "CRITIQUE"];

db.createCollection("utilisateurs", {
  validator: { $jsonSchema: {
    bsonType: "object",
    required: ["login", "nom", "prenom", "email", "motDePasseHash", "role", "actif", "tentativesEchouees", "dateCreation"],
    properties: {
      login: { bsonType: "string", pattern: "^[a-z0-9._-]{3,30}$", description: "minuscules, chiffres, . _ -" },
      email: { bsonType: "string", pattern: "^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$" },
      motDePasseHash: { bsonType: "string", pattern: "^\\$2[aby]\\$\\d{2}\\$.{53}$", description: "hachage bcrypt obligatoire" },
      role: { enum: ["ADMIN", "ANALYSTE"] },
      actif: { bsonType: "bool" },
      tentativesEchouees: { bsonType: "int", minimum: 0 },
      niveau: { bsonType: "int", minimum: 1, maximum: 3 },
      specialite: { bsonType: "string" },
      dateCreation: { bsonType: "date" },
      derniereConnexion: { bsonType: ["date", "null"] }
    }
  } },
  validationLevel: "strict", validationAction: "error"
});

db.createCollection("serveurs", {
  validator: { $jsonSchema: {
    bsonType: "object",
    required: ["nomHote", "adresseIP", "systemeExploitation", "environnement", "criticite", "statut", "applications"],
    properties: {
      nomHote: { bsonType: "string", pattern: "^[a-z0-9-]+$" },
      adresseIP: { bsonType: "string", pattern: "^(\\d{1,3}\\.){3}\\d{1,3}$" },
      environnement: { enum: ["PRODUCTION", "PREPRODUCTION", "TEST"] },
      criticite: { enum: SEVERITES },
      statut: { enum: ["ACTIF", "MAINTENANCE", "HORS_SERVICE"] },
      applications: {
        bsonType: "array", maxItems: 50,
        items: {
          bsonType: "object", required: ["nom", "type", "port"],
          properties: {
            nom: { bsonType: "string" }, type: { bsonType: "string" }, version: { bsonType: "string" },
            port: { bsonType: "int", minimum: 1, maximum: 65535 }, actif: { bsonType: "bool" }
          }
        }
      }
    }
  } }
});

db.createCollection("ips_suspectes", {
  validator: { $jsonSchema: {
    bsonType: "object",
    required: ["adresseIP", "scoreReputation", "motif", "origine", "dateAjout", "bloquee"],
    properties: {
      adresseIP: { bsonType: "string", pattern: "^(\\d{1,3}\\.){3}\\d{1,3}$" },
      scoreReputation: { bsonType: ["double", "int"], minimum: 0, maximum: 100 },
      origine: { enum: ["LISTE_NOIRE", "IA", "MANUEL"] },
      bloquee: { bsonType: "bool" },
      dateAjout: { bsonType: "date" },
      dateExpiration: { bsonType: ["date", "null"] }
    }
  } }
});

db.createCollection("regles_detection", {
  validator: { $jsonSchema: {
    bsonType: "object",
    required: ["code", "nom", "type", "severite", "active", "createurId"],
    properties: {
      code: { bsonType: "string", pattern: "^R\\d{2,3}$" },
      type: { enum: ["SEUIL_ECHECS", "HORAIRE_INHABITUEL", "IP_LISTE_NOIRE", "ANOMALIE_IA"] },
      seuil: { bsonType: ["int", "null"], minimum: 1 },
      fenetreMinutes: { bsonType: ["int", "null"], minimum: 1 },
      severite: { enum: SEVERITES },
      active: { bsonType: "bool" },
      protocoles: { bsonType: "array", items: { bsonType: "string" } },
      exceptions: { bsonType: "array", items: { bsonType: "string" } },
      createurId: { bsonType: "objectId" },
      modeleId: { bsonType: ["objectId", "null"] }
    }
  } }
});

db.createCollection("modeles_ia", {
  validator: { $jsonSchema: {
    bsonType: "object",
    required: ["nom", "algorithme", "version", "caracteristiques", "seuilAnomalie", "dateEntrainement", "actif"],
    properties: {
      caracteristiques: { bsonType: "array", minItems: 1, items: { bsonType: "string" } },
      seuilAnomalie: { bsonType: ["double", "int"] },
      precision: { bsonType: ["double", "null"], minimum: 0, maximum: 1 },
      actif: { bsonType: "bool" }
    }
  } }
});

db.createCollection("alertes", {
  validator: { $jsonSchema: {
    bsonType: "object",
    required: ["titre", "dateCreation", "severite", "statut", "scoreRisque", "serveurId", "regle", "preuves", "suivis"],
    properties: {
      severite: { enum: SEVERITES },
      statut: { enum: ["NOUVELLE", "EN_COURS", "RESOLUE", "FAUX_POSITIF"] },
      scoreRisque: { bsonType: ["int", "double"], minimum: 0, maximum: 100 },
      serveurId: { bsonType: "objectId" },
      analysteId: { bsonType: ["objectId", "null"] },
      regle: {
        bsonType: "object", required: ["regleId", "code", "nom"],
        properties: { regleId: { bsonType: "objectId" }, code: { bsonType: "string" }, nom: { bsonType: "string" } }
      },
      preuves: {
        bsonType: "array", minItems: 1, maxItems: 20,
        items: { bsonType: "object", required: ["logId", "horodatage"],
                 properties: { logId: { bsonType: "string" }, horodatage: { bsonType: "date" } } }
      },
      suivis: {
        bsonType: "array",
        items: { bsonType: "object", required: ["date", "analysteId", "action", "nouveauStatut"],
                 properties: {
                   action: { enum: ["PRISE_EN_CHARGE", "COMMENTAIRE", "CHANGEMENT_STATUT", "CLOTURE", "REAFFECTATION"] },
                   nouveauStatut: { enum: ["NOUVELLE", "EN_COURS", "RESOLUE", "FAUX_POSITIF"] }
                 } }
      },
      dateCloture: { bsonType: ["date", "null"] }
    }
  } }
});

db.createCollection("journal_acces", {
  validator: { $jsonSchema: {
    bsonType: "object",
    required: ["login", "horodatage", "action", "ressource", "adresseIP", "resultat"],
    properties: {
      utilisateurId: { bsonType: ["objectId", "null"] },
      action: { enum: ["CONNEXION", "DECONNEXION", "CONSULTATION", "CREATION", "MODIFICATION", "SUPPRESSION", "ACCES_REFUSE"] },
      resultat: { enum: ["SUCCES", "ECHEC", "REFUSE"] },
      horodatage: { bsonType: "date" }
    }
  } }
});

// ---------------------------------------------------------------------------
// 2. Index prévus en conception
//    (l'index composé { statut, severite, dateCreation } des alertes est créé
//     dans requetes_metier.js pour comparer explain() avant / après)
// ---------------------------------------------------------------------------
db.utilisateurs.createIndex({ login: 1 }, { unique: true, name: "ux_login" });
db.utilisateurs.createIndex({ email: 1 }, { unique: true, name: "ux_email" });
db.utilisateurs.createIndex({ role: 1, actif: 1 }, { name: "ix_role_actif" });
db.serveurs.createIndex({ nomHote: 1 }, { unique: true, name: "ux_nomHote" });
db.serveurs.createIndex({ "applications.type": 1, "applications.port": 1 }, { name: "ix_app_type_port" });
db.ips_suspectes.createIndex({ adresseIP: 1 }, { unique: true, name: "ux_adresseIP" });
db.ips_suspectes.createIndex({ scoreReputation: -1 }, { name: "ix_score" });
db.regles_detection.createIndex({ code: 1 }, { unique: true, name: "ux_code" });
db.regles_detection.createIndex({ type: 1, active: 1 }, { name: "ix_type_active" });
db.alertes.createIndex({ cleDedup: 1 }, { unique: true, name: "ux_cleDedup" });   // pas de doublon d'alerte
db.alertes.createIndex({ serveurId: 1, dateCreation: -1 }, { name: "ix_serveur_date" });
db.alertes.createIndex({ analysteId: 1, statut: 1 }, { name: "ix_analyste_statut" });
db.alertes.createIndex({ ipSource: 1 }, { name: "ix_ip" });
db.journal_acces.createIndex({ utilisateurId: 1, horodatage: -1 }, { name: "ix_utilisateur_date" });
db.journal_acces.createIndex({ action: 1, resultat: 1, horodatage: -1 }, { name: "ix_action_resultat" });
// Conservation du journal pendant 1 an (index TTL)
db.journal_acces.createIndex({ horodatage: 1 }, { expireAfterSeconds: 31536000, name: "ttl_horodatage" });
'''


def bloc_insert(nom, docs):
    return f"db.{nom}.insertMany({js(docs)});\n"


# Les entiers doivent être stockés en int32 pour respecter les schémas : NumberInt(...)
_js_orig = js


def js(v, ind=0):  # noqa: F811
    if isinstance(v, bool):
        return _js_orig(v, ind)
    if isinstance(v, int):
        return f"NumberInt({v})"
    if isinstance(v, (dict, list)):
        esp = "  " * ind
        if isinstance(v, list):
            if not v:
                return "[]"
            if all(not isinstance(x, (dict, list)) for x in v):
                return "[" + ", ".join(js(x) for x in v) + "]"
            return "[\n" + ",\n".join(esp + "  " + js(x, ind + 1) for x in v) + "\n" + esp + "]"
        items = [f"{esp}  {k}: {js(x, ind + 1)}" for k, x in v.items()]
        return "{\n" + ",\n".join(items) + "\n" + esp + "}"
    return _js_orig(v, ind)


# scoreRisque, nbSignalements… sont des entiers ; scores IA et réputation sont des doubles
for d in ips:
    d["scoreReputation"] = float(d["scoreReputation"])

entete = f'''// ============================================================================
//  MINI SIEM - donnees_test.js
//  Création de la base « siem » : collections, validation, index, données de test.
//  Fichier généré par outils/generer_donnees.py (données cohérentes avec Cassandra).
//
//  Exécution (Docker) :
//    docker exec -i siem-mongo mongosh -u root -p 'RootSiem2026!' --quiet < mongodb/donnees_test.js
//  ou : mongosh "mongodb://root:RootSiem2026!@localhost:27017/admin" mongodb/donnees_test.js
//
//  Comptes de démonstration (mots de passe hachés avec bcrypt) :
//    admin / Admin@2026        (rôle ADMIN)
//    analyste / Analyste@2026  (rôle ANALYSTE)
// ============================================================================

db = db.getSiblingDB("siem");
db.dropDatabase();
print("Base siem réinitialisée");
'''

securite_bd = '''
// ---------------------------------------------------------------------------
// 3. Comptes MongoDB à privilèges minimaux (principe du moindre privilège)
//    - siem_app     : utilisé par l'application, lecture/écriture sur « siem » uniquement
//    - siem_lecteur : rôle personnalisé en lecture seule pour les tableaux de bord
// ---------------------------------------------------------------------------
if (db.getUser("siem_app")) db.dropUser("siem_app");
if (db.getUser("siem_lecteur")) db.dropUser("siem_lecteur");
if (db.getRole("lectureTableauBord")) db.dropRole("lectureTableauBord");
db.createUser({ user: "siem_app", pwd: "AppSiem2026!", roles: [{ role: "readWrite", db: "siem" }] });
db.createRole({
  role: "lectureTableauBord",
  privileges: [
    { resource: { db: "siem", collection: "alertes" }, actions: ["find"] },
    { resource: { db: "siem", collection: "serveurs" }, actions: ["find"] },
    { resource: { db: "siem", collection: "regles_detection" }, actions: ["find"] }
  ],
  roles: []
});
db.createUser({ user: "siem_lecteur", pwd: "LecteurSiem2026!", roles: ["lectureTableauBord"] });
print("Comptes siem_app et siem_lecteur créés");
'''

with open(os.path.join(RACINE, "mongodb", "donnees_test.js"), "w", encoding="utf-8") as f:
    f.write(entete)
    f.write(SCHEMAS)
    f.write(securite_bd)
    f.write("\n// ---------------------------------------------------------------------------\n")
    f.write("// 4. Insertion des données de test\n")
    f.write("// ---------------------------------------------------------------------------\n\n")
    for nom, docs in [("utilisateurs", utilisateurs), ("serveurs", serveurs), ("modeles_ia", modeles),
                      ("regles_detection", regles), ("ips_suspectes", ips), ("alertes", alertes),
                      ("journal_acces", journal)]:
        f.write(f"// {nom} : {len(docs)} documents\n")
        f.write(bloc_insert(nom, docs))
        f.write("\n")
    f.write('''print("\\nNombre de documents par collection :");
db.getCollectionNames().sort().forEach(c => print("  " + c.padEnd(18) + db[c].countDocuments()));
''')

# =============================================================== ÉCRITURE donnees_test.cql
with open(os.path.join(RACINE, "cassandra", "donnees_test.cql"), "w", encoding="utf-8") as f:
    f.write(f"""-- ============================================================================
--  MINI SIEM - donnees_test.cql
--  Logs de connexion ({len(logs)} événements du 24/11/2026 au 07/12/2026), compteurs et
--  scores d'anomalie calculés par le modèle {VERSION_MODELE} (Isolation Forest).
--  Fichier généré par outils/generer_donnees.py.
--  Exécution : docker exec -i siem-cassandra cqlsh < cassandra/donnees_test.cql
--  (après cassandra/schema.cql)
--
--  Chaque log est écrit dans 3 tables (dénormalisation guidée par les requêtes).
--  Un BATCH « logged » garantit que les 3 écritures réussissent ensemble.
-- ============================================================================
USE siem_logs;

""")
    for l in logs:
        ts = cql_ts(l["horodatage"])
        v = {k: cql_str(l[k]) for k in l if k not in ("horodatage", "port")}
        f.write("BEGIN BATCH\n")
        f.write(f"  INSERT INTO logs_par_serveur (serveur_id, jour, horodatage, log_id, application, login_tente, ip_source, port, protocole, methode_auth, statut, code_erreur, pays, user_agent) "
                f"VALUES ({v['serveur_id']}, {v['jour']}, {ts}, {l['log_id']}, {v['application']}, {v['login_tente']}, {v['ip_source']}, {l['port']}, {v['protocole']}, {v['methode_auth']}, {v['statut']}, {v['code_erreur']}, {v['pays']}, {v['user_agent']});\n")
        f.write(f"  INSERT INTO logs_par_ip (ip_source, statut, horodatage, log_id, serveur_id, application, login_tente, port, protocole, code_erreur, pays) "
                f"VALUES ({v['ip_source']}, {v['statut']}, {ts}, {l['log_id']}, {v['serveur_id']}, {v['application']}, {v['login_tente']}, {l['port']}, {v['protocole']}, {v['code_erreur']}, {v['pays']});\n")
        f.write(f"  INSERT INTO logs_par_login (login_tente, horodatage, log_id, serveur_id, ip_source, statut, protocole, code_erreur, pays) "
                f"VALUES ({v['login_tente']}, {ts}, {l['log_id']}, {v['serveur_id']}, {v['ip_source']}, {v['statut']}, {v['protocole']}, {v['code_erreur']}, {v['pays']});\n")
        f.write("APPLY BATCH;\n")

    f.write("\n-- Compteurs : statistiques journalières par serveur (tableau de bord)\n")
    stats = defaultdict(lambda: [0, 0])
    echecs_h = Counter()
    for l in logs:
        k = (l["serveur_id"], l["jour"])
        stats[k][0] += 1
        if l["statut"] == "ECHEC":
            stats[k][1] += 1
            echecs_h[(l["ip_source"], l["jour"], l["horodatage"].hour)] += 1
    for (srv, jour), (tot, ech) in sorted(stats.items()):
        f.write(f"UPDATE stats_connexions_jour SET total = total + {tot}, echecs = echecs + {ech} "
                f"WHERE serveur_id = '{srv}' AND jour = '{jour}';\n")
    f.write("\n-- Compteurs : échecs par IP et par heure (détection de force brute)\n")
    for (ip, jour, h), c in sorted(echecs_h.items()):
        f.write(f"UPDATE echecs_par_ip_heure SET echecs = echecs + {c} "
                f"WHERE ip_source = '{ip}' AND jour = '{jour}' AND heure = {h};\n")

    f.write(f"\n-- Scores d'anomalie produits par le module IA (modèle {VERSION_MODELE}), logs au-dessus de 0.50\n")
    for l, s in zip(logs, scores):
        if s >= 0.50:
            f.write(f"INSERT INTO scores_anomalie (jour, version_modele, score, log_id, horodatage, serveur_id, ip_source, login_tente, statut) "
                    f"VALUES ('{l['jour']}', '{VERSION_MODELE}', {s}, {l['log_id']}, {cql_ts(l['horodatage'])}, '{l['serveur_id']}', "
                    f"{cql_str(l['ip_source'])}, {cql_str(l['login_tente'])}, '{l['statut']}');\n")

# =============================================================== résumé
nb_anormaux = sum(1 for s in scores if s >= SEUIL_ANOMALIE)
print(f"Logs Cassandra      : {len(logs)} (dont {len(ids_attaque)} issus d'attaques simulées)")
print(f"Scores >= seuil     : {nb_anormaux} ; performance IA : {perf}")
print(f"utilisateurs={len(utilisateurs)} serveurs={len(serveurs)} regles={len(regles)} ips={len(ips)} "
      f"alertes={len(alertes)} journal={len(journal)} modeles={len(modeles)}")
print("Statuts alertes     :", Counter(a["statut"] for a in alertes))
print("Sévérités alertes   :", Counter(a["severite"] for a in alertes))
