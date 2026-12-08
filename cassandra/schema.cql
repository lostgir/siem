-- ============================================================================
--  MINI SIEM - schema.cql : keyspace et tables Cassandra (logs de connexion)
--  Exécution : docker exec -i siem-cassandra cqlsh < cassandra/schema.cql
--
--  Modélisation guidée par les requêtes : une table par requête fréquente.
--  Un même log est donc écrit dans plusieurs tables (dénormalisation assumée).
--  Le « jour » est la date locale (UTC+1) de l'événement : il sert de « bucket »
--  pour borner la taille des partitions.
-- ============================================================================

DROP KEYSPACE IF EXISTS siem_logs;

-- Réplication par datacenter (1 nœud en développement, 3 recommandés en production)
CREATE KEYSPACE siem_logs
  WITH replication = {'class': 'NetworkTopologyStrategy', 'dc1': 1}
  AND durable_writes = true;

USE siem_logs;

-- Q1 : « Afficher les connexions d'un serveur pour un jour donné, des plus récentes aux plus anciennes »
--      (+ filtrage d'une plage horaire grâce à la colonne de clustering horodatage)
CREATE TABLE logs_par_serveur (
    serveur_id   text,
    jour         date,
    horodatage   timestamp,
    log_id       uuid,
    application  text,
    login_tente  text,
    ip_source    text,
    port         int,
    protocole    text,
    methode_auth text,
    statut       text,        -- SUCCES | ECHEC
    code_erreur  text,
    pays         text,
    user_agent   text,
    PRIMARY KEY ((serveur_id, jour), horodatage, log_id)
) WITH CLUSTERING ORDER BY (horodatage DESC, log_id ASC)
  AND compaction = {'class': 'TimeWindowCompactionStrategy',
                    'compaction_window_unit': 'DAYS', 'compaction_window_size': 1}
  AND comment = 'Logs de connexion par serveur et par jour';

-- Q2 : « Retrouver les échecs (ou les succès) d'une adresse IP sur une période »
--      Le statut est la 1re colonne de clustering : WHERE ip_source = ? AND statut = 'ECHEC'
CREATE TABLE logs_par_ip (
    ip_source    text,
    statut       text,
    horodatage   timestamp,
    log_id       uuid,
    serveur_id   text,
    application  text,
    login_tente  text,
    port         int,
    protocole    text,
    code_erreur  text,
    pays         text,
    PRIMARY KEY ((ip_source), statut, horodatage, log_id)
) WITH CLUSTERING ORDER BY (statut ASC, horodatage DESC, log_id ASC)
  AND comment = 'Historique des connexions par IP source';

-- Q3 : « Consulter l'historique des connexions d'un compte (login) »
CREATE TABLE logs_par_login (
    login_tente  text,
    horodatage   timestamp,
    log_id       uuid,
    serveur_id   text,
    ip_source    text,
    statut       text,
    protocole    text,
    code_erreur  text,
    pays         text,
    PRIMARY KEY ((login_tente), horodatage, log_id)
) WITH CLUSTERING ORDER BY (horodatage DESC, log_id ASC)
  AND comment = 'Historique des connexions par compte';

-- Q4 : « Nombre de connexions et d'échecs par jour pour un serveur » (graphiques du tableau de bord)
CREATE TABLE stats_connexions_jour (
    serveur_id text,
    jour       date,
    total      counter,
    echecs     counter,
    PRIMARY KEY ((serveur_id), jour)
) WITH CLUSTERING ORDER BY (jour DESC)
  AND comment = 'Compteurs journaliers par serveur';

-- Q5 : « Nombre d'échecs d'une IP heure par heure sur une journée » (détection de force brute)
CREATE TABLE echecs_par_ip_heure (
    ip_source text,
    jour      date,
    heure     int,
    echecs    counter,
    PRIMARY KEY ((ip_source, jour), heure)
) WITH comment = 'Compteur des échecs par IP et par heure';

-- Q6 : « Les connexions les plus anormales d'une journée selon le modèle d'IA »
--      Tri natif par score décroissant grâce au clustering
CREATE TABLE scores_anomalie (
    jour           date,
    version_modele text,
    score          double,
    log_id         uuid,
    horodatage     timestamp,
    serveur_id     text,
    ip_source      text,
    login_tente    text,
    statut         text,
    PRIMARY KEY ((jour, version_modele), score, log_id)
) WITH CLUSTERING ORDER BY (score DESC, log_id ASC)
  AND comment = 'Scores d''anomalie Isolation Forest par jour';
