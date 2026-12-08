# Chapitre 3 — Conception : modélisation des bases NoSQL, sécurité et module IA

> Texte prêt à reprendre dans le rapport (sections 3.2 et 3.3). Les numéros de figures et de tableaux sont à adapter.

## 3.2 Modélisation des bases NoSQL

### 3.2.1 Outils retenus

| Outil | Rôle dans le projet | Justification |
|---|---|---|
| **MongoDB 7** | Base principale : utilisateurs, serveurs, règles, IP suspectes, alertes, journal des accès, modèles IA | Documents flexibles (une alerte embarque son historique), validation `$jsonSchema`, agrégations riches pour le tableau de bord, index secondaires variés |
| **Cassandra 4.1** | Base complémentaire : logs de connexion, compteurs, scores d'anomalie | Écritures massives et continues, données horodatées (séries temporelles), répartition linéaire sur plusieurs nœuds, pas de point unique de défaillance |
| **mongosh / Compass** | Exécution des scripts `donnees_test.js` et `requetes_metier.js`, exploration visuelle | Clients officiels MongoDB |
| **cqlsh** | Exécution de `schema.cql`, `donnees_test.cql`, `requetes_metier.cql` | Client officiel Cassandra |
| **Docker / Docker Compose** | Lancement reproductible des deux bases et de l'application | Un seul `docker compose up -d` sur n'importe quel poste |
| **Python (FastAPI, scikit-learn)** | API REST, interface web, module IA | Pilotes officiels pour les deux bases, bibliothèque de référence pour l'Isolation Forest |

### 3.2.2 Répartition des données entre les deux bases

| Données | Base | Raison |
|---|---|---|
| Logs de connexion (`LogConnexion`) | **Cassandra** | Volume le plus important (des milliers d'événements par jour et par serveur), écriture seule, lecture par serveur/jour, par IP ou par compte : cas d'usage typique d'une base orientée colonnes |
| Compteurs de connexions et d'échecs | **Cassandra** (type `counter`) | Incréments atomiques à chaque log, sans lecture préalable |
| Scores d'anomalie produits par l'IA | **Cassandra** | Un score par log, consulté par jour et trié par score |
| Utilisateurs, serveurs, règles, IP suspectes, alertes, modèles IA, journal des accès | **MongoDB** | Données métier structurées mais évolutives, mises à jour fréquentes (statut d'une alerte), relations, agrégations et contrôle de schéma |

Le lien entre les deux bases se fait par l'identifiant du log (`UUID`) : chaque alerte MongoDB conserve dans son tableau `preuves` les `logId` des connexions qui l'ont déclenchée. L'application relit le détail de ces logs dans Cassandra grâce à la clé primaire complète `(serveur_id, jour, horodatage, log_id)`.

### 3.2.3 Passage du diagramme de classes aux collections MongoDB

| Relation UML | Choix | Justification |
|---|---|---|
| Administrateur, Analyste → Utilisateur (héritage) | **Une seule collection `utilisateurs`** avec un champ discriminant `role` | Les deux rôles partagent l'authentification ; les attributs propres à l'analyste (`niveau`, `specialite`) ne sont présents que sur ses documents (modèle polymorphe) |
| Serveur ◆ Application (composition) | **Imbrication** : tableau `applications` dans `serveurs` | Une application n'existe pas sans son serveur, elle est toujours lue avec lui, et un serveur n'héberge que quelques applications (tableau borné à 50 par le schéma) |
| Alerte ◆ SuiviAlerte (composition) | **Imbrication** : tableau `suivis` dans `alertes` | L'historique est lu en même temps que l'alerte et supprimé avec elle ; quelques étapes par alerte |
| Alerte – LogConnexion (s'appuie sur) | **Référence inter-bases** + copie partielle : tableau `preuves` (`logId`, horodatage, login, statut, score IA), borné à 20 | Les logs restent dans Cassandra ; la copie minimale permet d'afficher la liste sans interroger Cassandra |
| Alerte – RegleDetection (déclenche) | **Référence étendue** : sous-document `regle` (`regleId`, `code`, `nom`, `type`) | La liste des alertes affiche le nom de la règle sans `$lookup` ; ces champs ne changent presque jamais |
| Alerte – Serveur (concerne) | **Référence** `serveurId` + champ dénormalisé `serveurNom` | Le serveur a sa propre vie (statut, applications) ; le nom est copié pour l'affichage et la clé de déduplication |
| Analyste – Alerte (est assignée à) | **Référence** `analysteId` | Un analyste traite un nombre illimité d'alertes |
| Analyste – SuiviAlerte (rédige) | **Référence** `analysteId` + `analysteLogin` dans chaque suivi | Traçabilité : le login reste lisible même si le compte est désactivé |
| Utilisateur – JournalAcces (génère) | **Collection séparée `journal_acces`** avec référence `utilisateurId` | Croissance illimitée : l'imbriquer ferait dépasser la limite de 16 Mo d'un document ; index TTL pour une conservation d'un an |
| Administrateur – RegleDetection (définit) | **Référence** `createurId` | Relation peu consultée |
| RegleDetection – ModeleIA (utilise) | **Référence** `modeleId` | Plusieurs règles partagent un même modèle ; nouvelle version = un nouveau document |
| LogConnexion – IPSuspecte (provient de) | **Lien par valeur** (`adresseIP` indexée de façon unique) | Le log est dans Cassandra : la correspondance se fait sur l'adresse IP au moment de la détection |

### 3.2.4 Collections, exemples de documents, index et validation

Les sept collections sont créées par `mongodb/donnees_test.js` avec un validateur `$jsonSchema` (`validationLevel: "strict"`, `validationAction: "error"`).

**`utilisateurs`** (22 documents)
```json
{
  "_id": ObjectId("6aa65800..."), "login": "analyste", "nom": "Bennani", "prenom": "Nadia",
  "email": "analyste@siem-entreprise.local",
  "motDePasseHash": "$2b$10$Qe...(bcrypt)", "role": "ANALYSTE", "actif": true,
  "tentativesEchouees": 0, "niveau": 2, "specialite": "Réseau",
  "dateCreation": ISODate("2026-09-13T08:00:00Z"), "derniereConnexion": ISODate("2026-12-05T10:00:00Z")
}
```
Validation : `login` (motif `^[a-z0-9._-]{3,30}$`), `motDePasseHash` doit être un **hachage bcrypt** (motif `^\$2[aby]\$\d{2}\$.{53}$`, un mot de passe en clair est refusé), `role` ∈ {ADMIN, ANALYSTE}, `niveau` entier 1 à 3.
Index : `{login:1}` unique, `{email:1}` unique, `{role:1, actif:1}`.

**`serveurs`** (21 documents)
```json
{
  "nomHote": "srv-web-01", "adresseIP": "10.10.1.11", "systemeExploitation": "Ubuntu Server 22.04",
  "environnement": "PRODUCTION", "localisation": "Datacenter Rabat", "criticite": "CRITIQUE", "statut": "ACTIF",
  "applications": [
    { "nom": "Site e-commerce", "type": "WEB", "version": "nginx 1.24", "port": 443, "actif": true },
    { "nom": "OpenSSH", "type": "SSH", "version": "8.9p1", "port": 22, "actif": true }
  ],
  "responsable": "admin", "dateAjout": ISODate("2026-09-02T09:00:00Z")
}
```
Validation : énumérations `environnement`, `criticite`, `statut` ; port entre 1 et 65535 ; 50 applications maximum.
Index : `{nomHote:1}` unique, `{"applications.type":1, "applications.port":1}` (index multiclé).

**`alertes`** (36 documents + celles créées par le moteur de détection)
```json
{
  "titre": "Connexion réussie depuis une IP en liste noire (192.0.2.18) sur srv-mail-01",
  "description": "5 tentatives depuis 192.0.2.18 ... ; une connexion a réussi.",
  "dateCreation": ISODate("2026-12-02T19:23:43Z"), "severite": "CRITIQUE", "statut": "EN_COURS",
  "scoreRisque": 100, "ipSource": "192.0.2.18",
  "serveurId": ObjectId("6a9d2b90..."), "serveurNom": "srv-mail-01",
  "regle": { "regleId": ObjectId("6aaa4c80..."), "code": "R08", "nom": "Connexion réussie depuis une IP en liste noire", "type": "IP_LISTE_NOIRE" },
  "reglesDeclenchees": ["R08"],
  "analysteId": ObjectId("6aba1e80..."), "nbEvenements": 5,
  "preuves": [ { "logId": "56474de9-090f-4016-a9e7-3af48f5528fa", "horodatage": ISODate("2026-12-02T19:21:00Z"),
                 "login": "direction", "statut": "ECHEC", "scoreIA": 0.6063 } ],
  "suivis": [ { "date": ISODate("2026-12-02T20:52:43Z"), "analysteId": ObjectId("6aba1e80..."), "analysteLogin": "r.kettani",
                "action": "PRISE_EN_CHARGE", "ancienStatut": "NOUVELLE", "nouveauStatut": "EN_COURS",
                "commentaire": "Prise en charge, analyse des logs en cours." } ],
  "dateCloture": null, "cleDedup": "srv-mail-01|192.0.2.18|2026-12-02", "tags": ["NG", "compromission", "imaps"]
}
```
Validation : énumérations `severite` et `statut`, `scoreRisque` entre 0 et 100, `preuves` entre 1 et 20 éléments, actions de suivi limitées à PRISE_EN_CHARGE, COMMENTAIRE, CHANGEMENT_STATUT, CLOTURE, REAFFECTATION.
Index : `{cleDedup:1}` **unique** (une seule alerte par serveur, IP et jour, même si l'analyse est relancée), `{serveurId:1, dateCreation:-1}`, `{analysteId:1, statut:1}`, `{ipSource:1}` et `{statut:1, severite:1, dateCreation:-1}` (créé dans `requetes_metier.js` pour la comparaison `explain()`).

**`ips_suspectes`** (22 documents)
```json
{ "adresseIP": "203.0.113.45", "scoreReputation": 95.0, "pays": "RU", "motif": "Force brute SSH répétée",
  "origine": "LISTE_NOIRE", "dateAjout": ISODate("2026-10-20T..."), "dateExpiration": ISODate("2027-02-17T..."),
  "bloquee": true, "nbSignalements": 2, "derniereActivite": ISODate("2026-11-24T02:..."), "tags": ["bruteforce"] }
```
Index : `{adresseIP:1}` unique, `{scoreReputation:-1}`. Les adresses utilisées appartiennent aux plages réservées à la documentation (RFC 5737), elles sont donc fictives.

**`regles_detection`** (12 documents)
```json
{ "code": "R01", "nom": "Force brute SSH", "description": "Au moins 5 échecs SSH depuis la même IP en 10 minutes",
  "type": "SEUIL_ECHECS", "seuil": 5, "fenetreMinutes": 10, "plageHoraire": null, "protocoles": ["SSH"], "exceptions": [],
  "severite": "HAUTE", "active": true, "createurId": ObjectId("..."), "modeleId": null, "nbDeclenchements": 8 }
```
Champs facultatifs selon le type : `loginsCibles` (R04, comptes privilégiés), `criticiteMin` (R06), `seuilScore` (règles IA R09/R10).
Index : `{code:1}` unique, `{type:1, active:1}`.

**`modeles_ia`** (3 documents : IF-v1 archivé, **IF-v2 actif**, essai LOF)
```json
{ "nom": "Détection d'anomalies de connexion", "algorithme": "IsolationForest", "version": "IF-v2",
  "caracteristiques": ["hors_horaires", "week_end", "echec", "utilisateur_inconnu", "ip_externe", "pays_etranger",
                       "echecs_ip_10min", "logins_distincts_ip_1h", "serveurs_distincts_ip_1h",
                       "couple_login_ip_inedit", "habitude_horaire_login"],
  "seuilAnomalie": 0.58, "hyperparametres": { "n_estimators": 200, "contamination": "auto", "random_state": 42 },
  "dateEntrainement": ISODate("2026-11-23T23:30:00Z"), "nbLogsEntrainement": 1023,
  "precision": 0.702, "rappel": 0.722, "f1": 0.711, "tauxDetectionIncidents": 1.0, "actif": true }
```

**`journal_acces`** (269 documents)
```json
{ "utilisateurId": ObjectId("..."), "login": "a.berrada", "role": "ANALYSTE", "horodatage": ISODate("2026-12-02T09:15:00Z"),
  "action": "ACCES_REFUSE", "ressource": "/api/utilisateurs", "methode": "GET", "adresseIP": "10.40.0.17",
  "resultat": "REFUSE", "details": "Rôle ANALYSTE insuffisant (ADMIN requis)" }
```
Index : `{utilisateurId:1, horodatage:-1}`, `{action:1, resultat:1, horodatage:-1}`, index **TTL** `{horodatage:1}` (`expireAfterSeconds` = 1 an).

### 3.2.5 Modèle Cassandra (keyspace `siem_logs`)

Avec Cassandra, on part des **requêtes** et non des entités : chaque requête fréquente a sa table, dont la clé de partition correspond exactement au filtre `WHERE`. Un log est donc écrit dans trois tables (dénormalisation) au sein d'un `BATCH` logged, qui garantit que les trois écritures aboutissent ensemble. Aucune requête n'utilise `ALLOW FILTERING`.

Réplication : `NetworkTopologyStrategy`, facteur 1 en développement (1 nœud Docker), 3 recommandé en production.

| Table | Requête servie | Clé de partition | Colonnes de clustering | Remarques |
|---|---|---|---|---|
| `logs_par_serveur` | Connexions d'un serveur pour un jour (et une plage horaire) | `(serveur_id, jour)` | `horodatage DESC, log_id` | Le « jour » borne la taille de la partition ; compaction `TimeWindowCompactionStrategy` adaptée aux séries temporelles |
| `logs_par_ip` | Échecs (ou succès) d'une IP depuis une date | `(ip_source)` | `statut, horodatage DESC, log_id` | Le statut en 1re colonne de clustering permet `WHERE ip_source=? AND statut='ECHEC' AND horodatage >= ?` |
| `logs_par_login` | Historique d'un compte | `(login_tente)` | `horodatage DESC, log_id` | Repère un même compte visé sur plusieurs serveurs |
| `stats_connexions_jour` | Connexions et échecs par jour (graphique) | `(serveur_id)` | `jour DESC` | Colonnes `counter` : incrément atomique à chaque log |
| `echecs_par_ip_heure` | Échecs d'une IP heure par heure | `(ip_source, jour)` | `heure` | Compteur utilisé pour repérer une force brute |
| `scores_anomalie` | Logs les plus anormaux d'un jour | `(jour, version_modele)` | `score DESC, log_id` | Tri natif par score ; la version du modèle évite de mélanger deux modèles |

Le champ `jour` est la date **locale** (UTC+1) de l'événement ; les horodatages sont stockés en UTC.

### 3.2.6 Diagramme de répartition (à dessiner dans draw.io)

```
 Serveurs surveillés ──(POST /api/collecte, clé d'API)──► API FastAPI ──► Cassandra (logs, compteurs, scores)
                                                              │
                     Analystes / Admins ◄──(JWT, HTTPS)──► Interface web
                                                              │
                                                              └──► MongoDB (utilisateurs, serveurs, règles,
                                                                    IP suspectes, alertes, journal, modèles IA)
 Moteur de détection : lit les logs (Cassandra) + règles et IP (MongoDB) → écrit scores (Cassandra) et alertes (MongoDB)
```

## 3.3 Sécurité et module IA

### 3.3.1 Matrice des rôles et des droits

| Action | ADMIN | ANALYSTE | Serveur surveillé |
|---|:-:|:-:|:-:|
| Se connecter, changer son mot de passe | ✔ | ✔ | — |
| Consulter le tableau de bord, les alertes, les logs | ✔ | ✔ | — |
| Prendre en charge une alerte | — | ✔ | — |
| Changer le statut / commenter une alerte | ✔ (toutes) | ✔ (celles qui lui sont affectées) | — |
| Affecter une alerte à un analyste | ✔ | — | — |
| Signaler une IP suspecte | ✔ | ✔ | — |
| Bloquer / débloquer / supprimer une IP | ✔ | — | — |
| Gérer les serveurs et les règles de détection | ✔ | lecture seule | — |
| Gérer les comptes utilisateurs | ✔ | — | — |
| Consulter le journal des accès | ✔ | — | — |
| Lancer l'analyse, réentraîner le modèle IA | ✔ | lecture des résultats | — |
| Envoyer des logs (`/api/collecte`) | — | — | ✔ (clé d'API) |

Le contrôle est fait côté serveur par la dépendance `exiger_role(...)` sur chaque route ; tout refus renvoie `403` et crée une entrée `ACCES_REFUSE` dans le journal.

### 3.3.2 Mécanismes de sécurité

| Exigence | Mise en œuvre | Critère mesurable |
|---|---|---|
| Authentification | Login + mot de passe, puis jeton **JWT** signé HS256, durée de vie 60 min | Toute route `/api` sans jeton valide renvoie 401 |
| Mots de passe | Hachage **bcrypt** (sel aléatoire, coût 12 pour les comptes créés dans l'application, 10 pour les comptes de test), politique : 10 caractères, minuscule, majuscule, chiffre, caractère spécial ; le validateur MongoDB refuse tout mot de passe non haché | Aucun mot de passe lisible en base (requête R22) |
| Force brute sur la plateforme | Compteur `tentativesEchouees`, compte **verrouillé après 5 échecs** ; message d'erreur identique pour un login inconnu ou un mauvais mot de passe ; vérification bcrypt factice pour un login inconnu (temps de réponse constant) | 6e tentative refusée même avec le bon mot de passe |
| Injection NoSQL | Types stricts (Pydantic) : un objet `{"$ne": null}` à la place d'une chaîne est rejeté (422) ; filtres construits avec `$eq` ; identifiants validés (`ObjectId`, adresse IP) ; requêtes Cassandra **préparées** | Test d'injection sur `/api/auth/connexion` refusé |
| XSS | Toutes les données affichées sont échappées (les logs contiennent des valeurs fournies par l'attaquant : login, user-agent) ; en-tête `Content-Security-Policy` sans script inline | — |
| Journalisation des accès | Collection `journal_acces` : connexion, déconnexion, consultation, création, modification, suppression, accès refusé, avec IP et résultat ; conservation 1 an (index TTL) | 100 % des appels authentifiés tracés |
| Moindre privilège en base | L'application utilise le compte MongoDB `siem_app` (`readWrite` sur la base `siem` uniquement) ; rôle personnalisé `lectureTableauBord` (lecture seule de 3 collections) ; le conteneur applicatif ne tourne pas en root | — |

### 3.3.3 Module IA : détection d'anomalies par Isolation Forest

**Données d'entrée.** Les logs de connexion lus dans Cassandra (30 jours d'historique). Chaque log est transformé en un vecteur de 11 caractéristiques :

| Caractéristique | Signification |
|---|---|
| `hors_horaires`, `week_end` | Connexion entre 20 h et 7 h, ou le samedi/dimanche (heure locale) |
| `echec`, `utilisateur_inconnu` | Échec d'authentification ; login inexistant (signe d'énumération) |
| `ip_externe`, `pays_etranger` | IP hors des plages privées ; pays différent du Maroc |
| `echecs_ip_10min` | Nombre d'échecs de la même IP sur les 10 dernières minutes (fenêtre glissante) |
| `logins_distincts_ip_1h`, `serveurs_distincts_ip_1h` | Diversité des comptes et des serveurs visés par l'IP sur 1 h (password spraying, balayage) |
| `couple_login_ip_inedit` | Ce compte ne s'est jamais connecté depuis cette IP |
| `habitude_horaire_login` | Part des connexions passées du compte à cette heure (± 1 h) : 0 = jamais vu à cette heure |

**Traitement.** L'Isolation Forest (scikit-learn, 200 arbres) isole chaque observation par des coupures aléatoires ; une connexion rare et différente est isolée en peu de coupures et reçoit un score proche de 1. L'apprentissage est **non supervisé** : aucun log n'a besoin d'être étiqueté, ce qui convient à un SIEM où les attaques sont rares et changeantes. Le modèle est sérialisé (joblib) et versionné dans `modeles_ia`.

**Résultat produit.** Un score d'anomalie entre 0 et 1 par log. Au-delà du seuil 0,58 (règle R09, sévérité MOYENNE) ou 0,65 (règle R10, HAUTE), une alerte est créée si aucune règle classique n'a déjà signalé le même serveur, la même IP et le même jour. Les IP externes dont le score dépasse 0,65 sont ajoutées à `ips_suspectes` avec l'origine `IA`.

**Stockage.** Scores ≥ 0,50 dans la table Cassandra `scores_anomalie` ; alertes dans MongoDB (`regle.type = "ANOMALIE_IA"`, `preuves[].scoreIA`) ; métadonnées et métriques du modèle dans `modeles_ia`.

**Évaluation sur les données de test** (1 023 logs dont 176 issus de 25 attaques simulées) :

| Mesure | Valeur |
|---|---|
| Précision (logs signalés qui sont bien des attaques) | 0,70 |
| Rappel (logs d'attaque signalés) | 0,72 |
| F1 | 0,71 |
| Attaques détectées (au moins un log au-dessus du seuil) | **25 / 25** |

Les faux positifs restants sont surtout des comptes de service nocturnes (`svc_backup`) et des employés qui se trompent plusieurs fois de mot de passe : c'est pourquoi les règles IA ont une liste d'exceptions et pourquoi l'analyste peut clôturer une alerte en FAUX_POSITIF. L'IA complète les règles classiques : elle repère des combinaisons inhabituelles (connexion réussie à 3 h depuis une IP jamais vue) que des seuils fixes ne voient pas.
