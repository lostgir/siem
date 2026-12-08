# Mini SIEM — Analyse de journaux de connexion et détection d'intrusions

Projet NoSQL 4IIR (sujet 2). Les journaux de connexion de 21 serveurs sont centralisés, analysés par des règles et par un modèle d'IA (Isolation Forest), et les alertes produites sont traitées par des analystes.

- **MongoDB** (base principale) : utilisateurs, serveurs et applications, règles de détection, IP suspectes, alertes et leur historique, journal des accès, modèles IA.
- **Cassandra** (base complémentaire) : logs de connexion (gros volume, séries temporelles), compteurs, scores d'anomalie.
- **Application** : API REST FastAPI (Python) + interface web, authentification JWT, mots de passe bcrypt, rôles ADMIN / ANALYSTE, journal des accès.

## Démarrage rapide

Prérequis : Docker Desktop.

```bash
docker compose up -d          # lance MongoDB, Cassandra et l'application
./init.sh                     # (Windows : .\init.ps1) crée les bases et insère les données de test
docker compose restart app    # l'application se reconnecte avec le compte MongoDB créé par le script
```

Puis ouvrir **http://localhost:8000**.

| Compte | Mot de passe | Rôle |
|---|---|---|
| `admin` | `Admin@2026` | ADMIN |
| `analyste` | `Analyste@2026` | ANALYSTE (niveau 2, réseau) |

Les 20 autres comptes de test ont le même mot de passe que leur rôle. Documentation interactive de l'API : http://localhost:8000/docs

### Démonstration en soutenance (≈ 3 min)

1. Se connecter en `admin` : tableau de bord (KPI, connexions par jour lues dans Cassandra, alertes par jour).
2. Simuler une attaque en cours :
   ```bash
   docker exec siem-app python simulateur.py --scenario tout
   ```
   (trafic normal + force brute SSH réussie + password spraying sur la messagerie + connexion VPN à 3 h depuis l'étranger)
3. Page **Module IA** → « Lancer l'analyse » (aujourd'hui) : les nouvelles alertes apparaissent, avec le nombre de logs jugés suspects par l'IA.
4. Se déconnecter, se connecter en `analyste` → **Alertes** → ouvrir une alerte : logs de preuve relus dans Cassandra, « Prendre en charge », puis « Résolue » avec un commentaire.
5. Montrer la sécurité : 5 mauvais mots de passe verrouillent un compte ; en `analyste`, l'URL `#utilisateurs` est refusée ; page **Journal des accès** (admin) qui trace tout.

## Scripts des livrables

| Fichier | Contenu | Exécution |
|---|---|---|
| `mongodb/donnees_test.js` | 7 collections avec validation `$jsonSchema`, index, comptes MongoDB à privilèges réduits, données de test (22 utilisateurs, 21 serveurs, 12 règles, 22 IP, 36 alertes, 269 entrées de journal, 3 modèles) | `docker exec siem-mongo mongosh -u root -p 'RootSiem2026!' --quiet /scripts/donnees_test.js` |
| `mongodb/requetes_metier.js` | **22 requêtes** métier : CRUD (5), recherche (4), imbriqués/tableaux (3), `$lookup` (2), agrégation (4), `explain()` avant/après index (1), sécurité (3) | `docker exec siem-mongo mongosh -u root -p 'RootSiem2026!' --quiet /scripts/requetes_metier.js` |
| `cassandra/schema.cql` | Keyspace `siem_logs` et 6 tables conçues à partir des requêtes | `docker exec siem-cassandra cqlsh -f /scripts/schema.cql` |
| `cassandra/donnees_test.cql` | 1 023 logs (24/11 → 07/12/2026) écrits dans 3 tables par BATCH, compteurs, scores IA | `docker exec siem-cassandra cqlsh -f /scripts/donnees_test.cql` |
| `cassandra/requetes_metier.cql` | **10 requêtes** CQL (partition unique, intervalles, compteurs, tri par score, BATCH d'écriture) | `docker exec siem-cassandra cqlsh -f /scripts/requetes_metier.cql` |
| `*/resultats_requetes_metier.txt` | Sortie complète des deux scripts de requêtes (pour vérifier ou copier dans le rapport) | — |

`requetes_metier.js` doit être exécuté sur une base fraîchement créée par `donnees_test.js` (il insère, modifie et supprime des documents). Relancer `donnees_test.js` réinitialise tout. Après une réinitialisation, redémarrer l'application (`docker compose restart app`), car le compte `siem_app` est recréé.

Les données de test sont générées par `outils/generer_donnees.py` (graine fixe, résultats reproductibles), qui garantit que les alertes MongoDB référencent de vrais logs Cassandra. Il n'est pas nécessaire de le relancer.

## Arborescence

```
siem/
├── docker-compose.yml        MongoDB + Cassandra + application
├── init.sh / init.ps1        initialisation des deux bases
├── mongodb/                  donnees_test.js, requetes_metier.js (+ résultats)
├── cassandra/                schema.cql, donnees_test.cql, requetes_metier.cql (+ résultats)
├── conception/               modelisation_nosql.md : texte des sections 3.2 et 3.3 du rapport
├── outils/generer_donnees.py générateur des données de test
└── app/
    ├── main.py               routes de l'API (auth, alertes, logs, serveurs, IP, règles, utilisateurs, journal, IA)
    ├── securite.py           bcrypt, JWT, contrôle des rôles, journalisation, anti-injection
    ├── bd.py                 connexions MongoDB / Cassandra, requêtes CQL préparées
    ├── detection.py          moteur de détection : règles + IA → alertes
    ├── ia/                   caractéristiques et modèle Isolation Forest
    ├── simulateur.py         envoie des logs (normaux ou d'attaque) à /api/collecte
    └── static/               interface web (HTML, CSS, JavaScript sans framework)
```

## Lancer l'application sans Docker (développement)

```bash
cd app
pip install -r requirements.txt
uvicorn main:app --reload     # MongoDB et Cassandra doivent tourner (docker compose up -d mongo cassandra)
```

## Remarques

- Les adresses IP « malveillantes » sont tirées des plages réservées à la documentation (RFC 5737) : elles sont fictives.
- Les mots de passe et le secret JWT du `docker-compose.yml` sont des valeurs de démonstration à changer en production.
- Cassandra tourne sur un seul nœud (facteur de réplication 1) ; en production on utiliserait 3 nœuds et un facteur 3.
