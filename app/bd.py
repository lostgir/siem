"""
Connexions aux deux bases :
  - MongoDB   : données métier (utilisateurs, serveurs, règles, alertes, journal…)
  - Cassandra : logs de connexion (gros volume, séries temporelles)

Côté Cassandra, toutes les requêtes sont des requêtes PRÉPARÉES : les valeurs
sont transmises séparément du texte CQL, ce qui empêche toute injection.
"""
import time
import uuid
from datetime import date, datetime, timedelta, timezone

from cassandra.cluster import Cluster
from cassandra.query import BatchStatement, BatchType, dict_factory
from pymongo import MongoClient

import config
from ia.caracteristiques import FUSEAU_LOCAL

_mongo = MongoClient(config.MONGO_URI, serverSelectionTimeoutMS=5000, tz_aware=True)
mongo = _mongo[config.MONGO_BASE]

_session = None
_req = {}

CHAMPS_LOG = ["serveur_id", "jour", "horodatage", "log_id", "application", "login_tente", "ip_source",
              "port", "protocole", "methode_auth", "statut", "code_erreur", "pays", "user_agent"]


def cassandra():
    """Ouvre (une seule fois) la session Cassandra et prépare les requêtes."""
    global _session
    if _session is not None:
        return _session
    derniere_erreur = None
    for _ in range(30):  # Cassandra peut mettre ~1 min à démarrer
        try:
            cluster = Cluster(config.CASSANDRA_HOSTS, protocol_version=5)
            s = cluster.connect(config.CASSANDRA_KEYSPACE)
            break
        except Exception as e:  # noqa: BLE001
            derniere_erreur = e
            time.sleep(3)
    else:
        raise RuntimeError(f"Cassandra injoignable : {derniere_erreur}")
    s.row_factory = dict_factory
    p = s.prepare
    _req.update({
        "logs_serveur_jour": p("SELECT * FROM logs_par_serveur WHERE serveur_id = ? AND jour = ? LIMIT ?"),
        "logs_serveur_jour_tout": p("SELECT * FROM logs_par_serveur WHERE serveur_id = ? AND jour = ?"),
        "log_par_cle": p("SELECT * FROM logs_par_serveur WHERE serveur_id = ? AND jour = ? AND horodatage = ? AND log_id = ?"),
        "logs_ip": p("SELECT * FROM logs_par_ip WHERE ip_source = ? AND statut = ? LIMIT ?"),
        "logs_login": p("SELECT * FROM logs_par_login WHERE login_tente = ? LIMIT ?"),
        "stats_serveur": p("SELECT jour, total, echecs FROM stats_connexions_jour WHERE serveur_id = ? AND jour >= ?"),
        "echecs_ip_jour": p("SELECT heure, echecs FROM echecs_par_ip_heure WHERE ip_source = ? AND jour = ?"),
        "scores_jour": p("SELECT * FROM scores_anomalie WHERE jour = ? AND version_modele = ? LIMIT ?"),
        "ins_serveur": p("INSERT INTO logs_par_serveur (serveur_id, jour, horodatage, log_id, application, login_tente, "
                         "ip_source, port, protocole, methode_auth, statut, code_erreur, pays, user_agent) "
                         "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"),
        "ins_ip": p("INSERT INTO logs_par_ip (ip_source, statut, horodatage, log_id, serveur_id, application, "
                    "login_tente, port, protocole, code_erreur, pays) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"),
        "ins_login": p("INSERT INTO logs_par_login (login_tente, horodatage, log_id, serveur_id, ip_source, statut, "
                       "protocole, code_erreur, pays) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"),
        "inc_stats": p("UPDATE stats_connexions_jour SET total = total + 1, echecs = echecs + ? "
                       "WHERE serveur_id = ? AND jour = ?"),
        "inc_echecs": p("UPDATE echecs_par_ip_heure SET echecs = echecs + 1 WHERE ip_source = ? AND jour = ? AND heure = ?"),
        "ins_score": p("INSERT INTO scores_anomalie (jour, version_modele, score, log_id, horodatage, serveur_id, "
                       "ip_source, login_tente, statut) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"),
    })
    _session = s
    return s


def req(nom):
    cassandra()
    return _req[nom]


def jour_local(horodatage: datetime) -> date:
    if horodatage.tzinfo is None:
        horodatage = horodatage.replace(tzinfo=timezone.utc)
    return horodatage.astimezone(FUSEAU_LOCAL).date()


def normaliser_log(ligne: dict) -> dict:
    """Ligne Cassandra -> dictionnaire JSON-compatible (horodatage UTC conscient)."""
    d = dict(ligne)
    if isinstance(d.get("horodatage"), datetime) and d["horodatage"].tzinfo is None:
        d["horodatage"] = d["horodatage"].replace(tzinfo=timezone.utc)
    if "jour" in d and d["jour"] is not None:
        d["jour"] = str(d["jour"])
    if "log_id" in d:
        d["log_id"] = str(d["log_id"])
    return d


def inserer_log(log: dict) -> str:
    """
    Écrit un log dans les 3 tables (BATCH logged = atomique) puis met à jour
    les compteurs (les compteurs ne peuvent pas être dans le même batch).
    """
    s = cassandra()
    t = log["horodatage"]
    j = jour_local(t)
    lid = uuid.uuid4()
    b = BatchStatement(batch_type=BatchType.LOGGED)
    b.add(_req["ins_serveur"], (log["serveur_id"], j, t, lid, log.get("application"), log["login_tente"],
                                log["ip_source"], log.get("port"), log["protocole"], log.get("methode_auth"),
                                log["statut"], log.get("code_erreur"), log.get("pays"), log.get("user_agent")))
    b.add(_req["ins_ip"], (log["ip_source"], log["statut"], t, lid, log["serveur_id"], log.get("application"),
                           log["login_tente"], log.get("port"), log["protocole"], log.get("code_erreur"), log.get("pays")))
    b.add(_req["ins_login"], (log["login_tente"], t, lid, log["serveur_id"], log["ip_source"], log["statut"],
                              log["protocole"], log.get("code_erreur"), log.get("pays")))
    s.execute(b)
    echec = 1 if log["statut"] == "ECHEC" else 0
    s.execute(_req["inc_stats"], (echec, log["serveur_id"], j))
    if echec:
        s.execute(_req["inc_echecs"], (log["ip_source"], j, t.astimezone(FUSEAU_LOCAL).hour))
    return str(lid)


def logs_periode(codes_serveurs, debut: date, fin: date):
    """Tous les logs des serveurs donnés entre deux dates (incluses), partition par partition."""
    s = cassandra()
    resultat = []
    jours = [debut + timedelta(days=i) for i in range((fin - debut).days + 1)]
    futures = [s.execute_async(_req["logs_serveur_jour_tout"], (code, j)) for code in codes_serveurs for j in jours]
    for f in futures:
        resultat.extend(normaliser_log(l) for l in f.result())
    resultat.sort(key=lambda l: l["horodatage"])
    return resultat
