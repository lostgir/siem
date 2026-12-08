"""
Extraction des caractéristiques (features) utilisées par le modèle d'IA.

Chaque log de connexion est transformé en un vecteur numérique décrivant son
contexte : heure, échec ou succès, comportement récent de l'IP source, etc.
Ce module est partagé par l'application (détection) et par le script de
génération des données de test, pour garantir les mêmes calculs partout.
"""
from collections import defaultdict, deque
from datetime import timedelta, timezone

# Le Maroc est à UTC+1 : les « heures inhabituelles » s'évaluent en heure locale.
FUSEAU_LOCAL = timezone(timedelta(hours=1))
PAYS_HABITUEL = "MA"

# Noms des caractéristiques, dans l'ordre du vecteur (repris dans la collection modeles_ia)
NOMS_CARACTERISTIQUES = [
    "hors_horaires",
    "week_end",
    "echec",
    "utilisateur_inconnu",
    "ip_externe",
    "pays_etranger",
    "echecs_ip_10min",
    "logins_distincts_ip_1h",
    "serveurs_distincts_ip_1h",
    "couple_login_ip_inedit",
    "habitude_horaire_login",
]


def ip_interne(ip: str) -> bool:
    """Vrai si l'IP appartient aux plages privées de l'entreprise (RFC 1918)."""
    if ip.startswith("10.") or ip.startswith("192.168."):
        return True
    if ip.startswith("172."):
        try:
            return 16 <= int(ip.split(".")[1]) <= 31
        except (IndexError, ValueError):
            return False
    return False


def heure_locale(horodatage):
    """Convertit un horodatage (naïf = UTC, comme le renvoie Cassandra) en heure locale."""
    if horodatage.tzinfo is None:
        horodatage = horodatage.replace(tzinfo=timezone.utc)
    return horodatage.astimezone(FUSEAU_LOCAL)


def est_hors_horaires(horodatage, debut=7, fin=20) -> bool:
    """Hors de la plage de travail habituelle [debut h ; fin h[ en heure locale."""
    h = heure_locale(horodatage).hour
    return h < debut or h >= fin


def calculer_caracteristiques(logs):
    """
    logs : liste de dictionnaires avec au minimum les clés
           horodatage, ip_source, login_tente, serveur_id, statut, code_erreur, pays.
    Retourne une liste de vecteurs (listes de float) dans le même ordre que `logs`.

    Les compteurs par IP sont calculés sur des fenêtres glissantes, en parcourant
    les logs dans l'ordre chronologique.
    """
    ordre = sorted(range(len(logs)), key=lambda i: logs[i]["horodatage"])
    vecteurs = [None] * len(logs)

    echecs_par_ip = defaultdict(deque)      # ip -> horodatages des échecs (10 min)
    evenements_par_ip = defaultdict(deque)  # ip -> (horodatage, login, serveur) (1 h)
    couples_vus = set()                     # (login, ip) déjà observés dans l'historique
    heures_par_login = defaultdict(lambda: [0] * 24)  # login -> histogramme des heures de connexion

    for i in ordre:
        log = logs[i]
        t = log["horodatage"]
        ip = log["ip_source"]
        echec = 1.0 if log["statut"] == "ECHEC" else 0.0

        # Fenêtre de 10 minutes pour les échecs
        file_echecs = echecs_par_ip[ip]
        while file_echecs and t - file_echecs[0] > timedelta(minutes=10):
            file_echecs.popleft()
        if echec:
            file_echecs.append(t)

        # Fenêtre d'1 heure pour la diversité des logins et des serveurs visés
        file_evt = evenements_par_ip[ip]
        while file_evt and t - file_evt[0][0] > timedelta(hours=1):
            file_evt.popleft()
        file_evt.append((t, log["login_tente"], log["serveur_id"]))

        couple = (log["login_tente"], ip)
        inedit = 0.0 if couple in couples_vus else 1.0
        couples_vus.add(couple)

        locale = heure_locale(t)
        # Part des connexions passées de ce login à cette heure (± 1 h) : 0 = jamais vu à cette heure
        histo = heures_par_login[log["login_tente"]]
        total = sum(histo)
        habitude = (sum(histo[(locale.hour + d) % 24] for d in (-1, 0, 1)) / total) if total else 0.0
        histo[locale.hour] += 1

        vecteurs[i] = [
            1.0 if est_hors_horaires(t) else 0.0,
            1.0 if locale.weekday() >= 5 else 0.0,
            echec,
            1.0 if log.get("code_erreur") == "UTILISATEUR_INCONNU" else 0.0,
            0.0 if ip_interne(ip) else 1.0,
            0.0 if (log.get("pays") or PAYS_HABITUEL) == PAYS_HABITUEL else 1.0,
            float(len(file_echecs)),
            float(len({e[1] for e in file_evt})),
            float(len({e[2] for e in file_evt})),
            inedit,
            round(habitude, 3),
        ]
    return vecteurs
