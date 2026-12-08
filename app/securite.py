"""
Sécurité de la plateforme :
  - hachage des mots de passe avec bcrypt (jamais de mot de passe en clair)
  - jetons JWT signés (HS256) avec durée de vie limitée
  - contrôle d'accès par rôle (ADMIN / ANALYSTE)
  - journalisation de chaque accès dans la collection journal_acces
  - protection contre l'injection NoSQL : types stricts (Pydantic) et rejet des clés « $ »
"""
import re
from datetime import datetime, timedelta, timezone

import bcrypt
import jwt
from bson import ObjectId
from bson.errors import InvalidId
from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

import config
from bd import mongo

_bearer = HTTPBearer(auto_error=False)
# Hachage factice : on vérifie quand même un mot de passe si le login n'existe pas,
# pour que le temps de réponse ne révèle pas l'existence d'un compte.
_HASH_FACTICE = bcrypt.hashpw(b"factice", bcrypt.gensalt(rounds=config.BCRYPT_COUT))

REGLE_MDP = re.compile(r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{10,72}$")
MESSAGE_REGLE_MDP = "10 caractères minimum, avec une minuscule, une majuscule, un chiffre et un caractère spécial."


def maintenant():
    return datetime.now(timezone.utc)


# ------------------------------------------------------------------ mots de passe
def hacher_mot_de_passe(mdp: str) -> str:
    return bcrypt.hashpw(mdp.encode("utf-8"), bcrypt.gensalt(rounds=config.BCRYPT_COUT)).decode()


def verifier_mot_de_passe(mdp: str, hachage: str | None) -> bool:
    if not hachage:
        bcrypt.checkpw(mdp.encode("utf-8"), _HASH_FACTICE)
        return False
    return bcrypt.checkpw(mdp.encode("utf-8"), hachage.encode())


# ------------------------------------------------------------------ JWT
def creer_jeton(utilisateur: dict) -> str:
    charge = {
        "sub": str(utilisateur["_id"]),
        "login": utilisateur["login"],
        "role": utilisateur["role"],
        "iat": maintenant(),
        "exp": maintenant() + timedelta(minutes=config.JWT_DUREE_MINUTES),
    }
    return jwt.encode(charge, config.JWT_SECRET, algorithm=config.JWT_ALGO)


def ip_client(request: Request) -> str:
    return request.client.host if request.client else "inconnue"


# ------------------------------------------------------------------ journal des accès
def journaliser(request: Request, utilisateur: dict | None, action: str, resultat: str = "SUCCES",
                details: str | None = None, login: str | None = None):
    mongo.journal_acces.insert_one({
        "utilisateurId": utilisateur["_id"] if utilisateur else None,
        "login": utilisateur["login"] if utilisateur else (login or "inconnu"),
        "role": utilisateur["role"] if utilisateur else None,
        "horodatage": maintenant(),
        "action": action,
        "ressource": request.url.path,
        "methode": request.method,
        "adresseIP": ip_client(request),
        "resultat": resultat,
        "details": details,
    })


# ------------------------------------------------------------------ dépendances FastAPI
def utilisateur_courant(request: Request, cred: HTTPAuthorizationCredentials = Depends(_bearer)) -> dict:
    """Vérifie le jeton JWT et recharge l'utilisateur (un compte désactivé perd l'accès immédiatement)."""
    if cred is None:
        raise HTTPException(401, "Authentification requise")
    try:
        charge = jwt.decode(cred.credentials, config.JWT_SECRET, algorithms=[config.JWT_ALGO])
    except jwt.ExpiredSignatureError:
        raise HTTPException(401, "Session expirée, veuillez vous reconnecter")
    except jwt.InvalidTokenError:
        raise HTTPException(401, "Jeton invalide")
    u = mongo.utilisateurs.find_one({"_id": ObjectId(charge["sub"])}, {"motDePasseHash": 0})
    if not u or not u["actif"]:
        raise HTTPException(401, "Compte désactivé")
    return u


def exiger_role(*roles):
    """Fabrique une dépendance qui refuse l'accès (403) aux rôles non autorisés, et le journalise."""
    def verifier(request: Request, u: dict = Depends(utilisateur_courant)) -> dict:
        if u["role"] not in roles:
            journaliser(request, u, "ACCES_REFUSE", "REFUSE",
                        f"Rôle {u['role']} insuffisant ({' ou '.join(roles)} requis)")
            raise HTTPException(403, "Accès refusé : droits insuffisants")
        return u
    return verifier


# ------------------------------------------------------------------ protection injection
def oid(valeur: str) -> ObjectId:
    try:
        return ObjectId(valeur)
    except (InvalidId, TypeError):
        raise HTTPException(400, "Identifiant invalide")


def sans_operateurs(obj):
    """Refuse toute clé commençant par « $ » ou contenant « . » dans les données reçues."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k.startswith("$") or "." in k:
                raise HTTPException(400, "Caractères interdits dans les données envoyées")
            sans_operateurs(v)
    elif isinstance(obj, list):
        for v in obj:
            sans_operateurs(v)
    return obj
