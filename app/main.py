"""
Mini SIEM - API REST (FastAPI) + interface web.

Lancement local :  uvicorn main:app --reload   (depuis le dossier app/)
Documentation interactive de l'API : http://localhost:8000/docs
"""
import ipaddress
import os
import uuid
from datetime import date, datetime, timedelta, timezone
from typing import Literal, Optional

from bson import ObjectId
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.encoders import jsonable_encoder
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator
from pymongo.errors import DuplicateKeyError

import config
import detection
from bd import jour_local, mongo, normaliser_log, req, cassandra, inserer_log
from securite import (MESSAGE_REGLE_MDP, REGLE_MDP, creer_jeton, exiger_role, hacher_mot_de_passe,
                      journaliser, maintenant, oid, utilisateur_courant,
                      verifier_mot_de_passe)

app = FastAPI(title="Mini SIEM", description="Analyse de journaux de connexion et détection d'intrusions",
              version="1.0")

ADMIN = exiger_role("ADMIN")
TOUS = exiger_role("ADMIN", "ANALYSTE")

SEVERITES = Literal["FAIBLE", "MOYENNE", "HAUTE", "CRITIQUE"]
STATUTS = Literal["NOUVELLE", "EN_COURS", "RESOLUE", "FAUX_POSITIF"]
LOGIN = Field(pattern=r"^[a-z0-9._-]{3,30}$")


def json(obj, code=200):
    """Sérialise les ObjectId et dates MongoDB."""
    return JSONResponse(jsonable_encoder(obj, custom_encoder={ObjectId: str}), status_code=code)


@app.middleware("http")
async def entetes_securite(request: Request, call_next):
    reponse = await call_next(request)
    reponse.headers["X-Content-Type-Options"] = "nosniff"
    reponse.headers["X-Frame-Options"] = "DENY"
    reponse.headers["Referrer-Policy"] = "no-referrer"
    if not request.url.path.startswith(("/docs", "/openapi")):  # Swagger UI charge des scripts externes
        reponse.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'"
    return reponse


# =================================================================== authentification
class Identifiants(BaseModel):
    login: str = Field(min_length=3, max_length=30)    # type str strict : {"$ne": null} est refusé
    motDePasse: str = Field(min_length=1, max_length=72)


@app.post("/api/auth/connexion", tags=["Authentification"])
def connexion(donnees: Identifiants, request: Request):
    u = mongo.utilisateurs.find_one({"login": {"$eq": donnees.login}})
    if u and not u["actif"]:
        journaliser(request, u, "CONNEXION", "ECHEC", "Compte verrouillé ou désactivé")
        raise HTTPException(403, "Compte verrouillé ou désactivé : contactez un administrateur")
    if not verifier_mot_de_passe(donnees.motDePasse, u["motDePasseHash"] if u else None):
        if u:
            u = mongo.utilisateurs.find_one_and_update(
                {"_id": u["_id"]}, {"$inc": {"tentativesEchouees": 1}}, return_document=True)
            details = f"Mot de passe incorrect ({u['tentativesEchouees']}/{config.MAX_TENTATIVES})"
            if u["tentativesEchouees"] >= config.MAX_TENTATIVES:
                mongo.utilisateurs.update_one({"_id": u["_id"]}, {"$set": {"actif": False}})
                details += " - compte verrouillé"
            journaliser(request, u, "CONNEXION", "ECHEC", details)
        else:
            journaliser(request, None, "CONNEXION", "ECHEC", "Login inexistant", login=donnees.login[:30])
        raise HTTPException(401, "Identifiants incorrects")  # message identique : pas d'énumération de comptes
    mongo.utilisateurs.update_one({"_id": u["_id"]},
                                  {"$set": {"tentativesEchouees": 0, "derniereConnexion": maintenant()}})
    journaliser(request, u, "CONNEXION")
    return {"jeton": creer_jeton(u), "expireDans": config.JWT_DUREE_MINUTES * 60,
            "utilisateur": {"login": u["login"], "prenom": u["prenom"], "nom": u["nom"], "role": u["role"]}}


@app.get("/api/auth/moi", tags=["Authentification"])
def moi(u=Depends(utilisateur_courant)):
    return json(u)


@app.post("/api/auth/deconnexion", tags=["Authentification"])
def deconnexion(request: Request, u=Depends(utilisateur_courant)):
    journaliser(request, u, "DECONNEXION")
    return {"ok": True}


class ChangementMdp(BaseModel):
    ancien: str = Field(max_length=72)
    nouveau: str = Field(max_length=72)


@app.put("/api/auth/mot-de-passe", tags=["Authentification"])
def changer_mot_de_passe(d: ChangementMdp, request: Request, u=Depends(utilisateur_courant)):
    complet = mongo.utilisateurs.find_one({"_id": u["_id"]})
    if not verifier_mot_de_passe(d.ancien, complet["motDePasseHash"]):
        journaliser(request, u, "MODIFICATION", "ECHEC", "Changement de mot de passe : ancien incorrect")
        raise HTTPException(400, "Ancien mot de passe incorrect")
    if not REGLE_MDP.match(d.nouveau):
        raise HTTPException(400, MESSAGE_REGLE_MDP)
    mongo.utilisateurs.update_one({"_id": u["_id"]}, {"$set": {"motDePasseHash": hacher_mot_de_passe(d.nouveau)}})
    journaliser(request, u, "MODIFICATION", details="Mot de passe changé")
    return {"ok": True}


# =================================================================== tableau de bord
@app.get("/api/tableau-de-bord", tags=["Tableau de bord"])
def tableau_de_bord(request: Request, u=Depends(TOUS)):
    derniere = mongo.alertes.find_one({}, {"dateCreation": 1}, sort=[("dateCreation", -1)])
    ref = derniere["dateCreation"] if derniere else maintenant()
    depuis = ref - timedelta(days=6)
    depuis = depuis.replace(hour=0, minute=0, second=0)
    ouvertes = {"statut": {"$in": ["NOUVELLE", "EN_COURS"]}}
    kpi = {
        "alertesOuvertes": mongo.alertes.count_documents(ouvertes),
        "alertesCritiquesOuvertes": mongo.alertes.count_documents({**ouvertes, "severite": "CRITIQUE"}),
        "mesAlertes": mongo.alertes.count_documents({"analysteId": u["_id"], "statut": "EN_COURS"}),
        "ipsBloquees": mongo.ips_suspectes.count_documents({"bloquee": True}),
        "serveursSurveilles": mongo.serveurs.count_documents({"statut": {"$ne": "HORS_SERVICE"}}),
    }
    par_severite = list(mongo.alertes.aggregate([
        {"$match": ouvertes}, {"$group": {"_id": "$severite", "nb": {"$sum": 1}}}]))
    par_jour = list(mongo.alertes.aggregate([
        {"$match": {"dateCreation": {"$gte": depuis}}},
        {"$group": {"_id": {"$dateToString": {"format": "%Y-%m-%d", "date": "$dateCreation", "timezone": "+01:00"}},
                    "total": {"$sum": 1}}},
        {"$sort": {"_id": 1}}]))
    top_ips = list(mongo.alertes.aggregate([
        {"$match": {"dateCreation": {"$gte": depuis}}},
        {"$group": {"_id": "$ipSource", "alertes": {"$sum": 1}, "evenements": {"$sum": "$nbEvenements"},
                    "serveurs": {"$addToSet": "$serveurNom"}}},
        {"$sort": {"evenements": -1}}, {"$limit": 5}]))
    mttr = list(mongo.alertes.aggregate([
        {"$match": {"dateCloture": {"$ne": None}}},
        {"$group": {"_id": None, "ms": {"$avg": {"$subtract": ["$dateCloture", "$dateCreation"]}}}}]))
    kpi["mttrHeures"] = round(mttr[0]["ms"] / 3600000, 1) if mttr else None
    # Cassandra : compteurs journaliers de connexions par serveur
    connexions = {}
    s = cassandra()
    jour_debut = jour_local(depuis)
    futures = [s.execute_async(req("stats_serveur"), (srv["nomHote"], jour_debut))
               for srv in mongo.serveurs.find({}, {"nomHote": 1})]
    for f in futures:
        for ligne in f.result():
            j = str(ligne["jour"])
            c = connexions.setdefault(j, {"jour": j, "total": 0, "echecs": 0})
            c["total"] += ligne["total"] or 0
            c["echecs"] += ligne["echecs"] or 0
    journaliser(request, u, "CONSULTATION")
    return json({"reference": ref, "kpi": kpi, "parSeverite": par_severite, "alertesParJour": par_jour,
                 "connexionsParJour": sorted(connexions.values(), key=lambda c: c["jour"]), "topIps": top_ips})


# =================================================================== alertes
@app.get("/api/alertes", tags=["Alertes"])
def lister_alertes(request: Request, u=Depends(TOUS),
                   statut: Optional[STATUTS] = None, severite: Optional[SEVERITES] = None,
                   mes: bool = False, ip: Optional[str] = Query(None, max_length=45),
                   page: int = Query(1, ge=1), taille: int = Query(20, ge=1, le=100)):
    filtre = {}
    if statut:
        filtre["statut"] = statut
    if severite:
        filtre["severite"] = severite
    if mes:
        filtre["analysteId"] = u["_id"]
    if ip:
        filtre["ipSource"] = {"$eq": ip}
    total = mongo.alertes.count_documents(filtre)
    docs = list(mongo.alertes.find(filtre, {"preuves": 0, "suivis": 0})
                .sort("dateCreation", -1).skip((page - 1) * taille).limit(taille))
    journaliser(request, u, "CONSULTATION")
    return json({"total": total, "page": page, "alertes": docs})


@app.get("/api/alertes/{id_alerte}", tags=["Alertes"])
def detail_alerte(id_alerte: str, request: Request, u=Depends(TOUS)):
    docs = list(mongo.alertes.aggregate([
        {"$match": {"_id": oid(id_alerte)}},
        {"$lookup": {"from": "serveurs", "localField": "serveurId", "foreignField": "_id", "as": "serveur"}},
        {"$lookup": {"from": "utilisateurs", "localField": "analysteId", "foreignField": "_id", "as": "analyste",
                     "pipeline": [{"$project": {"login": 1, "prenom": 1, "nom": 1, "niveau": 1}}]}},
        {"$set": {"serveur": {"$first": "$serveur"}, "analyste": {"$first": "$analyste"}}},
    ]))
    if not docs:
        raise HTTPException(404, "Alerte introuvable")
    a = docs[0]
    # Détail complet des logs de preuve, lu dans Cassandra par clé primaire complète
    logs = []
    for p in a["preuves"]:
        t = p["horodatage"]
        lignes = cassandra().execute(req("log_par_cle"), (a["serveurNom"], jour_local(t), t,
                                                           uuid.UUID(p["logId"])))
        logs.extend(normaliser_log(l) for l in lignes)
    a["logs"] = logs
    ip_doc = mongo.ips_suspectes.find_one({"adresseIP": a["ipSource"]}, {"_id": 0, "scoreReputation": 1,
                                                                         "motif": 1, "bloquee": 1, "origine": 1})
    a["ipSuspecte"] = ip_doc
    journaliser(request, u, "CONSULTATION")
    return json(a)


class ChangementStatut(BaseModel):
    statut: STATUTS
    commentaire: str = Field(min_length=3, max_length=1000)


class Commentaire(BaseModel):
    commentaire: str = Field(min_length=3, max_length=1000)


class Affectation(BaseModel):
    analysteId: str = Field(pattern=r"^[a-f0-9]{24}$")


TRANSITIONS = {"NOUVELLE": {"EN_COURS"}, "EN_COURS": {"RESOLUE", "FAUX_POSITIF"},
               "RESOLUE": {"EN_COURS"}, "FAUX_POSITIF": {"EN_COURS"}}


def _suivi(u, action, ancien, nouveau, commentaire):
    return {"date": maintenant(), "analysteId": u["_id"], "analysteLogin": u["login"], "action": action,
            "ancienStatut": ancien, "nouveauStatut": nouveau, "commentaire": commentaire}


@app.post("/api/alertes/{id_alerte}/prise-en-charge", tags=["Alertes"])
def prendre_en_charge(id_alerte: str, request: Request, u=Depends(exiger_role("ANALYSTE"))):
    r = mongo.alertes.update_one(
        {"_id": oid(id_alerte), "statut": "NOUVELLE"},
        {"$set": {"statut": "EN_COURS", "analysteId": u["_id"]},
         "$push": {"suivis": _suivi(u, "PRISE_EN_CHARGE", "NOUVELLE", "EN_COURS", "Prise en charge de l'alerte.")}})
    if r.matched_count == 0:
        raise HTTPException(409, "Alerte introuvable ou déjà prise en charge")
    journaliser(request, u, "MODIFICATION", details="Prise en charge d'une alerte")
    return {"ok": True}


@app.post("/api/alertes/{id_alerte}/statut", tags=["Alertes"])
def changer_statut(id_alerte: str, d: ChangementStatut, request: Request, u=Depends(TOUS)):
    a = mongo.alertes.find_one({"_id": oid(id_alerte)}, {"statut": 1, "analysteId": 1})
    if not a:
        raise HTTPException(404, "Alerte introuvable")
    if u["role"] == "ANALYSTE" and a.get("analysteId") != u["_id"]:
        journaliser(request, u, "ACCES_REFUSE", "REFUSE", "Modification d'une alerte affectée à un autre analyste")
        raise HTTPException(403, "Seul l'analyste affecté (ou un administrateur) peut changer le statut")
    if d.statut not in TRANSITIONS[a["statut"]]:
        raise HTTPException(400, f"Transition {a['statut']} → {d.statut} non autorisée")
    maj = {"$set": {"statut": d.statut,
                    "dateCloture": maintenant() if d.statut in ("RESOLUE", "FAUX_POSITIF") else None},
           "$push": {"suivis": _suivi(u, "CLOTURE" if d.statut in ("RESOLUE", "FAUX_POSITIF") else "CHANGEMENT_STATUT",
                                      a["statut"], d.statut, d.commentaire)}}
    if not a.get("analysteId"):
        maj["$set"]["analysteId"] = u["_id"]
    mongo.alertes.update_one({"_id": a["_id"], "statut": a["statut"]}, maj)
    journaliser(request, u, "MODIFICATION", details=f"Statut d'alerte {a['statut']} → {d.statut}")
    return {"ok": True}


@app.post("/api/alertes/{id_alerte}/commentaires", tags=["Alertes"])
def commenter(id_alerte: str, d: Commentaire, request: Request, u=Depends(TOUS)):
    a = mongo.alertes.find_one({"_id": oid(id_alerte)}, {"statut": 1})
    if not a:
        raise HTTPException(404, "Alerte introuvable")
    mongo.alertes.update_one({"_id": a["_id"]},
                             {"$push": {"suivis": _suivi(u, "COMMENTAIRE", a["statut"], a["statut"], d.commentaire)}})
    journaliser(request, u, "MODIFICATION", details="Commentaire sur une alerte")
    return {"ok": True}


@app.post("/api/alertes/{id_alerte}/affectation", tags=["Alertes"])
def affecter(id_alerte: str, d: Affectation, request: Request, u=Depends(ADMIN)):
    analyste = mongo.utilisateurs.find_one({"_id": ObjectId(d.analysteId), "role": "ANALYSTE", "actif": True})
    if not analyste:
        raise HTTPException(400, "Analyste introuvable ou inactif")
    a = mongo.alertes.find_one({"_id": oid(id_alerte)}, {"statut": 1})
    if not a:
        raise HTTPException(404, "Alerte introuvable")
    nouveau = "EN_COURS" if a["statut"] == "NOUVELLE" else a["statut"]
    mongo.alertes.update_one({"_id": a["_id"]}, {
        "$set": {"analysteId": analyste["_id"], "statut": nouveau},
        "$push": {"suivis": _suivi(u, "REAFFECTATION", a["statut"], nouveau, f"Affectée à {analyste['login']}")}})
    journaliser(request, u, "MODIFICATION", details=f"Alerte affectée à {analyste['login']}")
    return {"ok": True}


# =================================================================== logs (Cassandra)
def _verifier_ip(ip: str) -> str:
    try:
        return str(ipaddress.ip_address(ip))
    except ValueError:
        raise HTTPException(400, "Adresse IP invalide")


@app.get("/api/logs/serveur/{serveur}", tags=["Logs"])
def logs_serveur(serveur: str, request: Request, u=Depends(TOUS), jour: date = Query(...),
                 limite: int = Query(200, ge=1, le=2000)):
    if not mongo.serveurs.find_one({"nomHote": {"$eq": serveur}}):
        raise HTTPException(404, "Serveur inconnu")
    lignes = cassandra().execute(req("logs_serveur_jour"), (serveur, jour, limite))
    journaliser(request, u, "CONSULTATION")
    return json([normaliser_log(l) for l in lignes])


@app.get("/api/logs/ip/{ip}", tags=["Logs"])
def logs_ip(ip: str, request: Request, u=Depends(TOUS), statut: Literal["ECHEC", "SUCCES"] = "ECHEC",
            limite: int = Query(200, ge=1, le=2000)):
    lignes = cassandra().execute(req("logs_ip"), (_verifier_ip(ip), statut, limite))
    journaliser(request, u, "CONSULTATION")
    return json([normaliser_log(l) for l in lignes])


@app.get("/api/logs/ip/{ip}/echecs-par-heure", tags=["Logs"])
def echecs_par_heure(ip: str, u=Depends(TOUS), jour: date = Query(...)):
    lignes = cassandra().execute(req("echecs_ip_jour"), (_verifier_ip(ip), jour))
    return json(list(lignes))


@app.get("/api/logs/login/{login}", tags=["Logs"])
def logs_login(login: str, request: Request, u=Depends(TOUS), limite: int = Query(200, ge=1, le=2000)):
    if len(login) > 64:
        raise HTTPException(400, "Login trop long")
    lignes = cassandra().execute(req("logs_login"), (login, limite))
    journaliser(request, u, "CONSULTATION")
    return json([normaliser_log(l) for l in lignes])


class LogEntrant(BaseModel):
    serveur_id: str = Field(pattern=r"^[a-z0-9-]+$", max_length=50)
    horodatage: Optional[datetime] = None
    application: Optional[str] = Field(None, max_length=100)
    login_tente: str = Field(min_length=1, max_length=64)
    ip_source: str
    port: Optional[int] = Field(None, ge=1, le=65535)
    protocole: str = Field(max_length=20)
    methode_auth: Optional[str] = Field(None, max_length=30)
    statut: Literal["SUCCES", "ECHEC"]
    code_erreur: Optional[str] = Field(None, max_length=50)
    pays: Optional[str] = Field(None, max_length=2)
    user_agent: Optional[str] = Field(None, max_length=200)

    @field_validator("ip_source")
    @classmethod
    def ip_valide(cls, v):
        return str(ipaddress.ip_address(v))


@app.post("/api/collecte", tags=["Logs"], status_code=201)
def collecter(logs: list[LogEntrant], x_cle_api: str = Header(...)):
    """Point d'entrée des serveurs surveillés : ils envoient leurs logs de connexion (clé d'API)."""
    if x_cle_api != config.COLLECTE_CLE:
        raise HTTPException(401, "Clé d'API invalide")
    if len(logs) > 1000:
        raise HTTPException(413, "1000 logs maximum par envoi")
    connus = {s["nomHote"] for s in mongo.serveurs.find({}, {"nomHote": 1})}
    ids = []
    for l in logs:
        if l.serveur_id not in connus:
            raise HTTPException(400, f"Serveur inconnu : {l.serveur_id}")
        d = l.model_dump()
        d["horodatage"] = (d["horodatage"] or datetime.now(timezone.utc))
        if d["horodatage"].tzinfo is None:
            d["horodatage"] = d["horodatage"].replace(tzinfo=timezone.utc)
        ids.append(inserer_log(d))
    return {"inseres": len(ids), "ids": ids}


# =================================================================== serveurs
class Application(BaseModel):
    nom: str = Field(max_length=100)
    type: str = Field(max_length=20)
    version: str = Field("", max_length=50)
    port: int = Field(ge=1, le=65535)
    actif: bool = True


class NouveauServeur(BaseModel):
    nomHote: str = Field(pattern=r"^[a-z0-9-]{3,50}$")
    adresseIP: str
    systemeExploitation: str = Field(max_length=100)
    environnement: Literal["PRODUCTION", "PREPRODUCTION", "TEST"]
    localisation: str = Field("", max_length=100)
    criticite: SEVERITES
    applications: list[Application] = Field(default_factory=list, max_length=50)

    @field_validator("adresseIP")
    @classmethod
    def ip_valide(cls, v):
        return str(ipaddress.IPv4Address(v))


@app.get("/api/serveurs", tags=["Serveurs"])
def lister_serveurs(u=Depends(TOUS)):
    return json(list(mongo.serveurs.find({}).sort("nomHote", 1)))


@app.post("/api/serveurs", tags=["Serveurs"], status_code=201)
def creer_serveur(d: NouveauServeur, request: Request, u=Depends(ADMIN)):
    doc = d.model_dump() | {"statut": "ACTIF", "responsable": u["login"], "dateAjout": maintenant()}
    try:
        doc["_id"] = mongo.serveurs.insert_one(doc).inserted_id
    except DuplicateKeyError:
        raise HTTPException(409, "Un serveur porte déjà ce nom")
    journaliser(request, u, "CREATION", details=f"Serveur {d.nomHote}")
    return json(doc, 201)


class StatutServeur(BaseModel):
    statut: Literal["ACTIF", "MAINTENANCE", "HORS_SERVICE"]


@app.patch("/api/serveurs/{id_serveur}", tags=["Serveurs"])
def statut_serveur(id_serveur: str, d: StatutServeur, request: Request, u=Depends(ADMIN)):
    r = mongo.serveurs.update_one({"_id": oid(id_serveur)}, {"$set": {"statut": d.statut}})
    if not r.matched_count:
        raise HTTPException(404, "Serveur introuvable")
    journaliser(request, u, "MODIFICATION", details=f"Statut serveur → {d.statut}")
    return {"ok": True}


# =================================================================== IP suspectes
class NouvelleIP(BaseModel):
    adresseIP: str
    scoreReputation: float = Field(ge=0, le=100)
    pays: Optional[str] = Field(None, max_length=2)
    motif: str = Field(min_length=3, max_length=200)
    bloquee: bool = False
    joursValidite: int = Field(30, ge=1, le=365)

    @field_validator("adresseIP")
    @classmethod
    def ip_valide(cls, v):
        return str(ipaddress.ip_address(v))


@app.get("/api/ips-suspectes", tags=["IP suspectes"])
def lister_ips(u=Depends(TOUS)):
    return json(list(mongo.ips_suspectes.find({}).sort("scoreReputation", -1)))


@app.post("/api/ips-suspectes", tags=["IP suspectes"], status_code=201)
def ajouter_ip(d: NouvelleIP, request: Request, u=Depends(TOUS)):
    doc = {"adresseIP": d.adresseIP, "scoreReputation": d.scoreReputation, "pays": d.pays, "motif": d.motif,
           "origine": "MANUEL", "dateAjout": maintenant(),
           "dateExpiration": maintenant() + timedelta(days=d.joursValidite),
           "bloquee": d.bloquee and u["role"] == "ADMIN", "nbSignalements": 1, "signaleePar": u["_id"], "tags": []}
    try:
        mongo.ips_suspectes.insert_one(doc)
    except DuplicateKeyError:
        raise HTTPException(409, "Cette IP est déjà dans la liste")
    journaliser(request, u, "CREATION", details=f"IP suspecte {d.adresseIP}")
    return json(doc, 201)


class Blocage(BaseModel):
    bloquee: bool


@app.patch("/api/ips-suspectes/{id_ip}", tags=["IP suspectes"])
def bloquer_ip(id_ip: str, d: Blocage, request: Request, u=Depends(ADMIN)):
    r = mongo.ips_suspectes.update_one({"_id": oid(id_ip)},
                                       {"$set": {"bloquee": d.bloquee, "dateBlocage": maintenant() if d.bloquee else None}})
    if not r.matched_count:
        raise HTTPException(404, "IP introuvable")
    journaliser(request, u, "MODIFICATION", details=("Blocage" if d.bloquee else "Déblocage") + " d'une IP")
    return {"ok": True}


@app.delete("/api/ips-suspectes/{id_ip}", tags=["IP suspectes"])
def supprimer_ip(id_ip: str, request: Request, u=Depends(ADMIN)):
    r = mongo.ips_suspectes.delete_one({"_id": oid(id_ip)})
    if not r.deleted_count:
        raise HTTPException(404, "IP introuvable")
    journaliser(request, u, "SUPPRESSION", details="IP suspecte supprimée")
    return {"ok": True}


# =================================================================== règles de détection
class NouvelleRegle(BaseModel):
    code: str = Field(pattern=r"^R\d{2,3}$")
    nom: str = Field(min_length=3, max_length=100)
    description: str = Field("", max_length=300)
    type: Literal["SEUIL_ECHECS", "HORAIRE_INHABITUEL", "IP_LISTE_NOIRE", "ANOMALIE_IA"]
    seuil: Optional[int] = Field(None, ge=1, le=10000)
    fenetreMinutes: Optional[int] = Field(None, ge=1, le=1440)
    plageHoraire: Optional[str] = Field(None, pattern=r"^(\d{2}:\d{2}-\d{2}:\d{2}|SAM-DIM)$")
    protocoles: list[str] = Field(default_factory=list, max_length=20)
    exceptions: list[str] = Field(default_factory=list, max_length=100)
    severite: SEVERITES
    active: bool = True


@app.get("/api/regles", tags=["Règles"])
def lister_regles(u=Depends(TOUS)):
    return json(list(mongo.regles_detection.find({}).sort("code", 1)))


@app.post("/api/regles", tags=["Règles"], status_code=201)
def creer_regle(d: NouvelleRegle, request: Request, u=Depends(ADMIN)):
    doc = d.model_dump() | {"createurId": u["_id"], "dateCreation": maintenant(), "nbDeclenchements": 0,
                            "modeleId": None}
    if d.type == "ANOMALIE_IA":
        m = detection.modele_actif()
        doc["modeleId"] = m["_id"] if m else None
    try:
        doc["_id"] = mongo.regles_detection.insert_one(doc).inserted_id
    except DuplicateKeyError:
        raise HTTPException(409, "Ce code de règle existe déjà")
    journaliser(request, u, "CREATION", details=f"Règle {d.code}")
    return json(doc, 201)


class Activation(BaseModel):
    active: bool


@app.patch("/api/regles/{id_regle}", tags=["Règles"])
def activer_regle(id_regle: str, d: Activation, request: Request, u=Depends(ADMIN)):
    r = mongo.regles_detection.update_one({"_id": oid(id_regle)}, {"$set": {"active": d.active}})
    if not r.matched_count:
        raise HTTPException(404, "Règle introuvable")
    journaliser(request, u, "MODIFICATION", details=("Activation" if d.active else "Désactivation") + " d'une règle")
    return {"ok": True}


# =================================================================== utilisateurs (ADMIN)
class NouvelUtilisateur(BaseModel):
    login: str = LOGIN
    nom: str = Field(min_length=1, max_length=50)
    prenom: str = Field(min_length=1, max_length=50)
    email: str = Field(pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$", max_length=100)
    role: Literal["ADMIN", "ANALYSTE"]
    motDePasse: str = Field(max_length=72)
    niveau: Optional[int] = Field(None, ge=1, le=3)
    specialite: Optional[str] = Field(None, max_length=50)


@app.get("/api/utilisateurs", tags=["Utilisateurs"])
def lister_utilisateurs(request: Request, u=Depends(ADMIN)):
    journaliser(request, u, "CONSULTATION")
    return json(list(mongo.utilisateurs.find({}, {"motDePasseHash": 0}).sort([("role", 1), ("login", 1)])))


@app.get("/api/analystes", tags=["Utilisateurs"])
def lister_analystes(u=Depends(TOUS)):
    return json(list(mongo.utilisateurs.find({"role": "ANALYSTE", "actif": True},
                                             {"login": 1, "prenom": 1, "nom": 1, "niveau": 1, "specialite": 1})))


@app.post("/api/utilisateurs", tags=["Utilisateurs"], status_code=201)
def creer_utilisateur(d: NouvelUtilisateur, request: Request, u=Depends(ADMIN)):
    if not REGLE_MDP.match(d.motDePasse):
        raise HTTPException(400, MESSAGE_REGLE_MDP)
    doc = {"login": d.login, "nom": d.nom, "prenom": d.prenom, "email": d.email.lower(),
           "motDePasseHash": hacher_mot_de_passe(d.motDePasse), "role": d.role, "actif": True,
           "tentativesEchouees": 0, "dateCreation": maintenant(), "derniereConnexion": None}
    if d.role == "ANALYSTE":
        doc["niveau"] = d.niveau or 1
        doc["specialite"] = d.specialite or "Généraliste"
    try:
        doc["_id"] = mongo.utilisateurs.insert_one(doc).inserted_id
    except DuplicateKeyError:
        raise HTTPException(409, "Login ou e-mail déjà utilisé")
    journaliser(request, u, "CREATION", details=f"Utilisateur {d.login} ({d.role})")
    doc.pop("motDePasseHash")
    return json(doc, 201)


class EtatCompte(BaseModel):
    actif: bool


@app.patch("/api/utilisateurs/{id_utilisateur}", tags=["Utilisateurs"])
def etat_compte(id_utilisateur: str, d: EtatCompte, request: Request, u=Depends(ADMIN)):
    if oid(id_utilisateur) == u["_id"]:
        raise HTTPException(400, "Vous ne pouvez pas désactiver votre propre compte")
    maj = {"actif": d.actif} | ({"tentativesEchouees": 0} if d.actif else {})
    r = mongo.utilisateurs.update_one({"_id": oid(id_utilisateur)}, {"$set": maj})
    if not r.matched_count:
        raise HTTPException(404, "Utilisateur introuvable")
    journaliser(request, u, "MODIFICATION", details="Compte " + ("réactivé" if d.actif else "désactivé"))
    return {"ok": True}


# =================================================================== journal des accès (ADMIN)
@app.get("/api/journal-acces", tags=["Journal des accès"])
def journal_acces(request: Request, u=Depends(ADMIN),
                  login: Optional[str] = Query(None, max_length=30),
                  action: Optional[Literal["CONNEXION", "DECONNEXION", "CONSULTATION", "CREATION", "MODIFICATION",
                                           "SUPPRESSION", "ACCES_REFUSE"]] = None,
                  resultat: Optional[Literal["SUCCES", "ECHEC", "REFUSE"]] = None,
                  limite: int = Query(100, ge=1, le=500)):
    filtre = {}
    if login:
        filtre["login"] = {"$eq": login}
    if action:
        filtre["action"] = action
    if resultat:
        filtre["resultat"] = resultat
    docs = list(mongo.journal_acces.find(filtre).sort("horodatage", -1).limit(limite))
    journaliser(request, u, "CONSULTATION")
    return json(docs)


# =================================================================== module IA
@app.get("/api/ia/modeles", tags=["IA"])
def modeles(u=Depends(TOUS)):
    return json(list(mongo.modeles_ia.find({}).sort("dateEntrainement", -1)))


@app.get("/api/ia/scores", tags=["IA"])
def scores(u=Depends(TOUS), jour: date = Query(...), limite: int = Query(20, ge=1, le=200)):
    m = detection.modele_actif()
    if not m:
        return json([])
    lignes = cassandra().execute(req("scores_jour"), (jour, m["version"], limite))
    return json([normaliser_log(l) for l in lignes])


class DemandeAnalyse(BaseModel):
    jours: int = Field(1, ge=1, le=30)


@app.post("/api/ia/analyser", tags=["IA"])
def lancer_analyse(d: DemandeAnalyse, request: Request, u=Depends(ADMIN)):
    bilan = detection.analyser(d.jours)
    journaliser(request, u, "CREATION", details=f"Analyse lancée : {bilan['alertesCreees']} alerte(s) créée(s)")
    return json(bilan)


@app.post("/api/ia/entrainer", tags=["IA"])
def entrainer(request: Request, u=Depends(ADMIN)):
    try:
        doc = detection.entrainer_nouveau_modele(u)
    except ValueError as e:
        raise HTTPException(400, str(e))
    journaliser(request, u, "CREATION", details=f"Nouveau modèle {doc['version']}")
    return json(doc)


# =================================================================== interface web
STATIQUE = os.path.join(os.path.dirname(__file__), "static")
app.mount("/static", StaticFiles(directory=STATIQUE), name="static")


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    return FileResponse(os.path.join(STATIQUE, "favicon.svg"), media_type="image/svg+xml")


@app.get("/", include_in_schema=False)
def accueil():
    return FileResponse(os.path.join(STATIQUE, "index.html"))
