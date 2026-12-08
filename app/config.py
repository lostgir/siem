"""Configuration de l'application (lue depuis les variables d'environnement)."""
import os

MONGO_URI = os.getenv("MONGO_URI", "mongodb://siem_app:AppSiem2026!@localhost:27017/siem?authSource=siem")
MONGO_BASE = os.getenv("MONGO_BASE", "siem")
CASSANDRA_HOSTS = os.getenv("CASSANDRA_HOSTS", "localhost").split(",")
CASSANDRA_KEYSPACE = os.getenv("CASSANDRA_KEYSPACE", "siem_logs")

JWT_SECRET = os.getenv("JWT_SECRET", "secret-de-developpement-a-changer")
JWT_ALGO = "HS256"
JWT_DUREE_MINUTES = int(os.getenv("JWT_DUREE_MINUTES", "60"))

# Verrouillage du compte après N échecs de connexion consécutifs
MAX_TENTATIVES = int(os.getenv("MAX_TENTATIVES", "5"))
# Coût bcrypt (2^12 itérations) : environ 250 ms par hachage
BCRYPT_COUT = int(os.getenv("BCRYPT_COUT", "12"))

# Clé partagée avec les serveurs surveillés pour l'envoi de leurs logs (/api/collecte)
COLLECTE_CLE = os.getenv("COLLECTE_CLE", "cle-collecte-demo-2026")

DOSSIER_MODELES = os.getenv("DOSSIER_MODELES", os.path.join(os.path.dirname(__file__), "modeles"))
