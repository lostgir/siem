"""
Simulateur de serveurs : envoie des logs de connexion à l'API de collecte (/api/collecte),
comme le feraient des agents installés sur les serveurs surveillés.

Exemples :
  python simulateur.py --scenario normal          # trafic normal des 2 dernières heures
  python simulateur.py --scenario force_brute     # attaque SSH en cours sur srv-web-01
  python simulateur.py --scenario tout            # trafic normal + 3 attaques
  (dans Docker : docker exec siem-app python simulateur.py --scenario tout)

Ensuite : Module IA > « Lancer l'analyse » (ou POST /api/ia/analyser) pour générer les alertes.
"""
import argparse
import random
from datetime import datetime, timedelta, timezone

import requests

EMPLOYES = [("m.alaoui", "10.30.1.15", "srv-erp-01", "HTTPS"), ("s.bennis", "10.30.1.22", "srv-crm-01", "HTTPS"),
            ("h.idrissi", "10.30.2.12", "srv-git-01", "HTTPS"), ("n.elamrani", "10.30.2.25", "srv-db-01", "SSH"),
            ("r.bouhaddou", "10.30.3.10", "srv-ad-01", "RDP"), ("l.mouline", "10.30.3.14", "srv-web-01", "SSH"),
            ("k.ziani", "10.30.1.31", "srv-rh-01", "HTTPS"), ("a.saidi", "10.30.2.18", "srv-ci-01", "HTTPS")]
PORTS = {"SSH": 22, "HTTPS": 443, "RDP": 3389, "IMAPS": 993, "OPENVPN": 1194}


def log(t, serveur, login, ip, proto, statut, pays="MA", err=None, ua="client"):
    return {"serveur_id": serveur, "horodatage": t.isoformat(), "login_tente": login, "ip_source": ip,
            "port": PORTS[proto], "protocole": proto, "methode_auth": "MOT_DE_PASSE", "statut": statut,
            "code_erreur": err, "pays": pays, "user_agent": ua}


def trafic_normal(maintenant, n=40):
    logs = []
    for _ in range(n):
        login, ip, srv, proto = random.choice(EMPLOYES)
        t = maintenant - timedelta(minutes=random.randint(1, 120))
        logs.append(log(t, srv, login, ip, proto, "SUCCES"))
    return logs


def force_brute(maintenant, ip="198.51.100.144", serveur="srv-web-01", n=14, succes=True):
    t = maintenant - timedelta(minutes=6)
    logs = []
    for _ in range(n):
        login = random.choice(["root", "admin", "ubuntu", "test", "oracle"])
        logs.append(log(t, serveur, login, ip, "SSH", "ECHEC", "NL",
                        "MAUVAIS_MOT_DE_PASSE" if login in ("root", "admin") else "UTILISATEUR_INCONNU", "Hydra v9.5"))
        t += timedelta(seconds=random.randint(5, 25))
    if succes:
        logs.append(log(t, serveur, "admin", ip, "SSH", "SUCCES", "NL", ua="Hydra v9.5"))
    return logs


def spraying(maintenant, ip="203.0.113.231", serveur="srv-mail-01"):
    t = maintenant - timedelta(minutes=4)
    comptes = ["contact", "rh", "compta", "direction", "support", "ventes", "info", "admin", "achats", "paie", "juridique"]
    return [log(t + timedelta(seconds=12 * i), serveur, c, ip, "IMAPS", "ECHEC", "BR", "MAUVAIS_MOT_DE_PASSE", "python-requests/2.31")
            for i, c in enumerate(comptes)]


def hors_horaires(maintenant):
    # connexion réussie d'un employé à 3 h du matin (heure locale) depuis l'étranger
    t = maintenant.astimezone(timezone(timedelta(hours=1))).replace(hour=3, minute=17, second=0)
    return [log(t, "srv-vpn-01", "i.tahiri", "203.0.113.177", "OPENVPN", "SUCCES", "RU", ua="OpenVPN Connect 3.4")]


def main():
    p = argparse.ArgumentParser(description="Simulateur de logs pour le mini SIEM")
    p.add_argument("--url", default="http://localhost:8000")
    p.add_argument("--cle", default="cle-collecte-demo-2026")
    p.add_argument("--scenario", choices=["normal", "force_brute", "spraying", "hors_horaires", "tout"], default="tout")
    a = p.parse_args()
    maintenant = datetime.now(timezone.utc)
    logs = []
    if a.scenario in ("normal", "tout"):
        logs += trafic_normal(maintenant)
    if a.scenario in ("force_brute", "tout"):
        logs += force_brute(maintenant)
    if a.scenario in ("spraying", "tout"):
        logs += spraying(maintenant)
    if a.scenario in ("hors_horaires", "tout"):
        logs += hors_horaires(maintenant)
    r = requests.post(f"{a.url}/api/collecte", json=logs, headers={"X-Cle-API": a.cle}, timeout=30)
    r.raise_for_status()
    print(f"{r.json()['inseres']} logs envoyés (scénario : {a.scenario}).")
    print("Lancez ensuite l'analyse depuis la page « Module IA » pour générer les alertes.")


if __name__ == "__main__":
    main()
