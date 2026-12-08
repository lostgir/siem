-- ============================================================================
--  MINI SIEM - requetes_metier.cql : requêtes métier Cassandra (CQL)
--  À exécuter après schema.cql et donnees_test.cql :
--    docker exec -i siem-cassandra cqlsh < cassandra/requetes_metier.cql
--  Chaque requête interroge UNE partition (clé de partition complète) : aucune
--  requête n'utilise ALLOW FILTERING, conformément à la modélisation par requête.
-- ============================================================================
USE siem_logs;

-- C1. UC « Rechercher des logs » : l'analyste affiche les 15 dernières connexions
--     de srv-web-01 le 01/12/2026 (partition serveur + jour, tri natif décroissant).
SELECT horodatage, login_tente, ip_source, protocole, statut, code_erreur, pays
FROM logs_par_serveur
WHERE serveur_id = 'srv-web-01' AND jour = '2026-12-01'
LIMIT 15;

-- C2. UC « Rechercher des logs » : connexions de srv-web-01 entre 02h et 03h (heure locale)
--     le 01/12/2026 -> requête par intervalle sur la colonne de clustering horodatage.
SELECT horodatage, login_tente, ip_source, statut, user_agent
FROM logs_par_serveur
WHERE serveur_id = 'srv-web-01' AND jour = '2026-12-01'
  AND horodatage >= '2026-12-01 01:00:00+0000' AND horodatage < '2026-12-01 02:00:00+0000';

-- C3. UC « Enquêter sur une IP » : tous les échecs de l'IP 192.0.2.99 depuis le 30/11/2026
--     (le statut est la 1re colonne de clustering, puis l'horodatage).
SELECT statut, horodatage, serveur_id, login_tente, protocole, code_erreur, pays
FROM logs_par_ip
WHERE ip_source = '192.0.2.99' AND statut = 'ECHEC' AND horodatage >= '2026-11-30 00:00:00+0000';

-- C4. UC « Enquêter sur une IP » : l'IP 192.0.2.99 a-t-elle réussi à se connecter ?
--     (une connexion réussie après une force brute = compromission probable)
SELECT horodatage, serveur_id, login_tente, protocole
FROM logs_par_ip
WHERE ip_source = '192.0.2.99' AND statut = 'SUCCES';

-- C5. UC « Consulter l'historique d'un compte » : les 10 dernières connexions du compte « admin »
--     sur l'ensemble des serveurs.
SELECT horodatage, serveur_id, ip_source, statut, pays
FROM logs_par_login
WHERE login_tente = 'admin'
LIMIT 10;

-- C6. UC « Consulter le tableau de bord » : connexions et échecs par jour sur srv-web-01
--     pour la dernière semaine (compteurs, tri décroissant par jour).
SELECT jour, total, echecs
FROM stats_connexions_jour
WHERE serveur_id = 'srv-web-01' AND jour >= '2026-12-01';

-- C7. UC « Détecter une force brute » : échecs de l'IP 192.0.2.99 heure par heure le 07/12/2026.
SELECT heure, echecs
FROM echecs_par_ip_heure
WHERE ip_source = '192.0.2.99' AND jour = '2026-12-07';

-- C8. UC « Lancer l'analyse IA » : les 10 connexions les plus anormales du 01/12/2026
--     selon le modèle IF-v2 (tri natif par score décroissant).
SELECT score, horodatage, serveur_id, ip_source, login_tente, statut
FROM scores_anomalie
WHERE jour = '2026-12-01' AND version_modele = 'IF-v2'
LIMIT 10;

-- C9. UC « Lancer l'analyse IA » : nombre de connexions au-dessus du seuil d'anomalie (0.58)
--     le 01/12/2026 (agrégat COUNT limité à une partition).
SELECT COUNT(*) AS nb_suspects
FROM scores_anomalie
WHERE jour = '2026-12-01' AND version_modele = 'IF-v2' AND score >= 0.58;

-- C10. UC « Collecter les logs » : écriture d'un nouvel événement dans les 3 tables de logs
--      en une seule opération atomique (BATCH logged), puis mise à jour des compteurs.
BEGIN BATCH
  INSERT INTO logs_par_serveur (serveur_id, jour, horodatage, log_id, application, login_tente, ip_source, port, protocole, methode_auth, statut, code_erreur, pays, user_agent)
  VALUES ('srv-web-01', '2026-12-07', '2026-12-07 09:05:00+0000', 3f1d7c2a-5b8e-4c1a-9d3f-7e2b6a4c8d10, 'OpenSSH', 'root', '198.51.100.67', 22, 'SSH', 'MOT_DE_PASSE', 'ECHEC', 'MAUVAIS_MOT_DE_PASSE', 'NL', 'libssh2_1.10.0');
  INSERT INTO logs_par_ip (ip_source, statut, horodatage, log_id, serveur_id, application, login_tente, port, protocole, code_erreur, pays)
  VALUES ('198.51.100.67', 'ECHEC', '2026-12-07 09:05:00+0000', 3f1d7c2a-5b8e-4c1a-9d3f-7e2b6a4c8d10, 'srv-web-01', 'OpenSSH', 'root', 22, 'SSH', 'MAUVAIS_MOT_DE_PASSE', 'NL');
  INSERT INTO logs_par_login (login_tente, horodatage, log_id, serveur_id, ip_source, statut, protocole, code_erreur, pays)
  VALUES ('root', '2026-12-07 09:05:00+0000', 3f1d7c2a-5b8e-4c1a-9d3f-7e2b6a4c8d10, 'srv-web-01', '198.51.100.67', 'ECHEC', 'SSH', 'MAUVAIS_MOT_DE_PASSE', 'NL');
APPLY BATCH;
UPDATE stats_connexions_jour SET total = total + 1, echecs = echecs + 1 WHERE serveur_id = 'srv-web-01' AND jour = '2026-12-07';
UPDATE echecs_par_ip_heure SET echecs = echecs + 1 WHERE ip_source = '198.51.100.67' AND jour = '2026-12-07' AND heure = 10;

-- Vérification de l'écriture
SELECT horodatage, login_tente, ip_source, statut FROM logs_par_ip
WHERE ip_source = '198.51.100.67' AND statut = 'ECHEC' AND horodatage >= '2026-12-07 00:00:00+0000';
