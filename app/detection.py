"""
Moteur de détection : évalue les règles actives sur les logs Cassandra et crée
les alertes dans MongoDB.

  SEUIL_ECHECS        : N échecs depuis la même IP sur un serveur dans une fenêtre glissante
  HORAIRE_INHABITUEL  : connexion réussie hors plage horaire ou le week-end
  IP_LISTE_NOIRE      : connexion depuis une IP de la collection ips_suspectes
  ANOMALIE_IA         : score Isolation Forest supérieur au seuil de la règle

Une alerte est identifiée par (serveur, IP, jour) : la clé cleDedup, indexée
de façon unique, empêche de recréer la même alerte à chaque analyse.
"""
import os
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone

import joblib
from pymongo import ReturnDocument

import config
from bd import cassandra, jour_local, logs_periode, mongo, req
from ia import modele as ia
from ia.caracteristiques import FUSEAU_LOCAL, NOMS_CARACTERISTIQUES, heure_locale, ip_interne

RANG = {"FAIBLE": 1, "MOYENNE": 2, "HAUTE": 3, "CRITIQUE": 4}
MAX_PREUVES = 20
JOURS_HISTORIQUE = 30  # contexte utilisé pour entraîner le modèle et calculer les fenêtres


# ------------------------------------------------------------------ modèle IA
def chemin_modele(version):
    os.makedirs(config.DOSSIER_MODELES, exist_ok=True)
    return os.path.join(config.DOSSIER_MODELES, f"{version}.joblib")


def modele_actif():
    return mongo.modeles_ia.find_one({"actif": True}, sort=[("dateEntrainement", -1)])


def charger_ou_entrainer(doc_modele, logs_historique):
    """Charge le modèle sérialisé s'il existe, sinon l'entraîne sur l'historique et le sauvegarde."""
    chemin = chemin_modele(doc_modele["version"])
    if os.path.exists(chemin):
        return joblib.load(chemin)
    m = ia.entrainer(logs_historique)
    joblib.dump(m, chemin)
    return m


def entrainer_nouveau_modele(utilisateur, jours=JOURS_HISTORIQUE):
    """Entraîne une nouvelle version sur les N derniers jours, l'active et archive l'ancienne."""
    fin = jour_local(datetime.now(timezone.utc))
    serveurs = [s["nomHote"] for s in mongo.serveurs.find({}, {"nomHote": 1})]
    logs = logs_periode(serveurs, fin - timedelta(days=jours), fin)
    if len(logs) < 50:
        raise ValueError(f"Pas assez de logs pour entraîner le modèle ({len(logs)} < 50)")
    m, scores = ia.entrainer_et_scorer(logs)
    n = mongo.modeles_ia.count_documents({"algorithme": "IsolationForest"}) + 1
    version = f"IF-v{n}"
    joblib.dump(m, chemin_modele(version))
    nb_suspects = sum(1 for s in scores if s >= ia.SEUIL_ANOMALIE)
    mongo.modeles_ia.update_many({"actif": True}, {"$set": {"actif": False}})
    doc = {
        "nom": "Détection d'anomalies de connexion", "algorithme": "IsolationForest", "version": version,
        "caracteristiques": NOMS_CARACTERISTIQUES, "seuilAnomalie": ia.SEUIL_ANOMALIE,
        "hyperparametres": dict(ia.HYPERPARAMETRES), "dateEntrainement": datetime.now(timezone.utc),
        "nbLogsEntrainement": len(logs), "precision": None, "rappel": None, "actif": True,
        "tauxLogsSuspects": round(nb_suspects / len(logs), 3),
        "commentaire": f"Réentraîné par {utilisateur['login']} sur {jours} jours d'historique.",
    }
    doc["_id"] = mongo.modeles_ia.insert_one(doc).inserted_id
    mongo.regles_detection.update_many({"type": "ANOMALIE_IA"}, {"$set": {"modeleId": doc["_id"]}})
    return doc


# ------------------------------------------------------------------ règles
def fenetre_glissante(logs_echecs, seuil, fenetre_min):
    """Renvoie les logs du premier paquet de `seuil` échecs tenant dans la fenêtre (ou [])."""
    debut = 0
    for fin in range(len(logs_echecs)):
        while logs_echecs[fin]["horodatage"] - logs_echecs[debut]["horodatage"] > timedelta(minutes=fenetre_min):
            debut += 1
        if fin - debut + 1 >= seuil:
            # on étend le paquet à tous les échecs de la même rafale
            return logs_echecs[debut:]
    return []


def hors_plage(t, plage):
    """plage « 20:00-07:00 » : vrai si l'heure locale est dans l'intervalle (qui peut passer minuit)."""
    try:
        a, b = plage.split("-")
        ha, hb = int(a.split(":")[0]), int(b.split(":")[0])
    except (ValueError, AttributeError):
        return False
    h = heure_locale(t).hour
    return (h >= ha or h < hb) if ha > hb else (ha <= h < hb)


def evaluer_regle(regle, logs_par_groupe, ips_suspectes, scores, serveurs):
    """Retourne une liste de (cle_groupe, logs_declencheurs) pour une règle."""
    resultats = []
    exceptions = set(regle.get("exceptions") or [])
    protocoles = set(regle.get("protocoles") or [])
    cibles = set(regle.get("loginsCibles") or [])
    for (serveur, ip, jour), lst in logs_par_groupe.items():
        lst = [l for l in lst if l["login_tente"] not in exceptions
               and (not protocoles or l["protocole"] in protocoles)]
        if not lst:
            continue
        t = regle["type"]
        if t == "SEUIL_ECHECS":
            echecs = [l for l in lst if l["statut"] == "ECHEC" and (not cibles or l["login_tente"] in cibles)]
            paquet = fenetre_glissante(echecs, regle.get("seuil") or 5, regle.get("fenetreMinutes") or 10)
            if paquet:
                # on ajoute l'éventuel succès qui suit la rafale (compromission)
                apres = [l for l in lst if l["statut"] == "SUCCES" and l["horodatage"] >= paquet[0]["horodatage"]]
                resultats.append(((serveur, ip, jour), paquet + apres[:1]))
        elif t == "HORAIRE_INHABITUEL":
            plage = regle.get("plageHoraire") or ""
            succes = [l for l in lst if l["statut"] == "SUCCES"]
            if plage == "SAM-DIM":
                crit_min = RANG.get(regle.get("criticiteMin", "CRITIQUE"), 4)
                if RANG.get(serveurs.get(serveur, {}).get("criticite"), 0) < crit_min:
                    continue
                hits = [l for l in succes if heure_locale(l["horodatage"]).weekday() >= 5]
            else:
                hits = [l for l in succes if hors_plage(l["horodatage"], plage)]
            if hits:
                resultats.append(((serveur, ip, jour), hits))
        elif t == "IP_LISTE_NOIRE":
            if ip not in ips_suspectes:
                continue
            statut_vise = "SUCCES" if regle.get("severite") == "CRITIQUE" else "ECHEC"
            hits = [l for l in lst if l["statut"] == statut_vise]
            if hits:
                resultats.append(((serveur, ip, jour), hits))
        elif t == "ANOMALIE_IA":
            seuil = regle.get("seuilScore") or ia.SEUIL_ANOMALIE
            hits = [l for l in lst if scores.get(l["log_id"], 0) >= seuil]
            if hits:
                resultats.append(((serveur, ip, jour), hits))
    return resultats


def construire_alerte(regle, serveur_doc, ip, jour, lst, scores, version):
    nb_echecs = sum(1 for l in lst if l["statut"] == "ECHEC")
    succes_apres_echecs = nb_echecs > 0 and lst[-1]["statut"] == "SUCCES"
    sev = regle["severite"]
    if succes_apres_echecs and regle["type"] == "SEUIL_ECHECS":
        sev = "CRITIQUE"
    elif serveur_doc.get("criticite") == "CRITIQUE" and RANG[sev] < 3:
        sev = "HAUTE"
    smax = max((scores.get(l["log_id"], 0) for l in lst), default=0)
    risque = min(100, round(20 * RANG[sev] + 25 * smax + (10 if succes_apres_echecs else 0)))
    duree = max(1, int((lst[-1]["horodatage"] - lst[0]["horodatage"]).total_seconds() // 60))
    l0 = lst[0]
    if regle["type"] == "SEUIL_ECHECS":
        titre = f"{regle['nom']} depuis {ip} sur {serveur_doc['nomHote']}"
        desc = (f"{nb_echecs} échecs d'authentification en {duree} min ({l0['protocole']}, port {l0.get('port')})"
                + (" suivis d'une connexion RÉUSSIE." if succes_apres_echecs else "."))
    elif regle["type"] == "HORAIRE_INHABITUEL":
        titre = f"{regle['nom']} : {l0['login_tente']} sur {serveur_doc['nomHote']}"
        desc = (f"Connexion réussie de {l0['login_tente']} à {heure_locale(l0['horodatage']).strftime('%Hh%M')} "
                f"depuis {ip} ({l0.get('pays')}).")
    elif regle["type"] == "IP_LISTE_NOIRE":
        titre = f"{regle['nom']} ({ip}) sur {serveur_doc['nomHote']}"
        desc = f"{len(lst)} connexion(s) depuis {ip}, présente dans la liste des IP suspectes."
    else:
        titre = f"{regle['nom']} : {l0['login_tente']}@{serveur_doc['nomHote']} depuis {ip}"
        desc = f"{len(lst)} connexion(s) jugée(s) anormale(s) par le modèle {version} (score max {smax:.2f})."
        risque = min(100, round(100 * smax))
    return {
        "titre": titre, "description": desc, "dateCreation": datetime.now(timezone.utc),
        "severite": sev, "statut": "NOUVELLE", "scoreRisque": risque, "ipSource": ip,
        "serveurId": serveur_doc["_id"], "serveurNom": serveur_doc["nomHote"],
        "regle": {"regleId": regle["_id"], "code": regle["code"], "nom": regle["nom"], "type": regle["type"]},
        "analysteId": None, "nbEvenements": len(lst),
        "preuves": [{"logId": l["log_id"], "horodatage": l["horodatage"], "login": l["login_tente"],
                     "statut": l["statut"], "scoreIA": scores.get(l["log_id"])} for l in lst[:MAX_PREUVES]],
        "suivis": [], "dateCloture": None,
        "cleDedup": f"{serveur_doc['nomHote']}|{ip}|{jour}",
        "tags": sorted({l0["protocole"].lower(), l0.get("pays") or "?"}
                       | ({"compromission"} if succes_apres_echecs else set())
                       | ({"ia"} if regle["type"] == "ANOMALIE_IA" else set())),
    }


# ------------------------------------------------------------------ analyse complète
def analyser(jours=1):
    """
    Analyse les logs des `jours` derniers jours :
      1. charge l'historique (30 j) depuis Cassandra ;
      2. score chaque log avec le modèle actif et enregistre les scores (table scores_anomalie) ;
      3. évalue chaque règle active et crée les alertes (sans doublon) ;
      4. ajoute à la liste des IP suspectes les IP externes jugées très anormales.
    """
    fin = jour_local(datetime.now(timezone.utc))
    debut_analyse = fin - timedelta(days=jours - 1)
    serveurs = {s["nomHote"]: s for s in mongo.serveurs.find({})}
    historique = logs_periode(list(serveurs), fin - timedelta(days=JOURS_HISTORIQUE), fin)
    a_analyser = [l for l in historique if jour_local(l["horodatage"]) >= debut_analyse]
    bilan = {"periode": f"{debut_analyse} → {fin}", "logsAnalyses": len(a_analyser),
             "logsHistorique": len(historique), "alertesCreees": 0, "parRegle": {}, "ipsAjoutees": 0}
    if not a_analyser:
        return bilan

    # 2. IA
    doc_modele = modele_actif()
    version = doc_modele["version"] if doc_modele else "aucun"
    scores = {}
    if doc_modele:
        m = charger_ou_entrainer(doc_modele, historique)
        tous = ia.scorer(m, historique)  # les fenêtres glissantes ont besoin du contexte
        ids_a = {l["log_id"] for l in a_analyser}
        s = cassandra()
        for l, sc in zip(historique, tous):
            if l["log_id"] in ids_a:
                scores[l["log_id"]] = sc
                if sc >= 0.5:
                    s.execute(req("ins_score"), (jour_local(l["horodatage"]), version, sc, uuid.UUID(l["log_id"]),
                                                 l["horodatage"], l["serveur_id"], l["ip_source"], l["login_tente"], l["statut"]))
        bilan["logsSuspectsIA"] = sum(1 for v in scores.values() if v >= doc_modele["seuilAnomalie"])
    bilan["modele"] = version

    # 3. Règles : une seule alerte par (serveur, IP, jour), portée par la règle la plus sévère ;
    #    les autres règles déclenchées sur le même groupe sont listées dans reglesDeclenchees.
    groupes = defaultdict(list)
    for l in a_analyser:
        groupes[(l["serveur_id"], l["ip_source"], str(jour_local(l["horodatage"])))].append(l)
    ips_suspectes = {d["adresseIP"] for d in mongo.ips_suspectes.find({}, {"adresseIP": 1})}
    declenchements = defaultdict(list)  # groupe -> [(regle, logs)]
    for r in mongo.regles_detection.find({"active": True}):
        for cle, lst in evaluer_regle(r, groupes, ips_suspectes, scores, serveurs):
            declenchements[cle].append((r, lst))
    for (serveur, ip, jour), liste in declenchements.items():
        # priorité : règles classiques avant l'IA, puis sévérité, puis nombre de preuves
        liste.sort(key=lambda x: (x[0]["type"] != "ANOMALIE_IA", RANG[x[0]["severite"]], len(x[1])), reverse=True)
        r, lst = liste[0]
        alerte = construire_alerte(r, serveurs[serveur], ip, jour, lst, scores, version)
        alerte["reglesDeclenchees"] = sorted({x[0]["code"] for x in liste})
        res = mongo.alertes.find_one_and_update(
            {"cleDedup": alerte["cleDedup"]}, {"$setOnInsert": alerte},
            upsert=True, return_document=ReturnDocument.BEFORE)
        if res is None:  # aucun document avant : c'est une nouvelle alerte
            bilan["alertesCreees"] += 1
            bilan["parRegle"][r["code"]] = bilan["parRegle"].get(r["code"], 0) + 1
            mongo.regles_detection.update_many({"code": {"$in": alerte["reglesDeclenchees"]}},
                                               {"$inc": {"nbDeclenchements": 1}})

    # 4. Les IP externes très anormales enrichissent la liste des IP suspectes
    if doc_modele:
        pire = {}
        for l in a_analyser:
            sc = scores.get(l["log_id"], 0)
            if sc >= 0.65 and not ip_interne(l["ip_source"]):
                pire[l["ip_source"]] = (max(pire.get(l["ip_source"], (0, None))[0], sc), l.get("pays"))
        for ip, (sc, pays) in pire.items():
            r = mongo.ips_suspectes.update_one(
                {"adresseIP": ip},
                {"$setOnInsert": {"adresseIP": ip, "scoreReputation": round(100 * sc, 1), "pays": pays,
                                  "motif": f"Comportement anormal détecté par le modèle {version}",
                                  "origine": "IA", "dateAjout": datetime.now(timezone.utc),
                                  "dateExpiration": datetime.now(timezone.utc) + timedelta(days=30),
                                  "bloquee": False, "nbSignalements": 1, "tags": ["ia"]}},
                upsert=True)
            if r.upserted_id:
                bilan["ipsAjoutees"] += 1
    return bilan
