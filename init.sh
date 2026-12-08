#!/usr/bin/env bash
# Initialise les deux bases du mini SIEM (Linux / macOS / Git Bash).
# Usage : ./init.sh   (après « docker compose up -d »)
set -e
cd "$(dirname "$0")"
echo "Attente de MongoDB et Cassandra (Cassandra peut mettre 1 à 2 minutes)…"
until docker exec siem-mongo mongosh --quiet -u root -p 'RootSiem2026!' --eval "db.adminCommand('ping').ok" >/dev/null 2>&1; do sleep 3; done
until docker exec siem-cassandra cqlsh -e "DESCRIBE KEYSPACES" >/dev/null 2>&1; do sleep 5; done

echo "== MongoDB : collections, validation, index, données de test"
docker exec siem-mongo mongosh -u root -p 'RootSiem2026!' --quiet /scripts/donnees_test.js

echo "== Cassandra : keyspace, tables, données de test"
docker exec siem-cassandra cqlsh -f /scripts/schema.cql
docker exec siem-cassandra cqlsh -f /scripts/donnees_test.cql
echo "Bases prêtes. Application : http://localhost:8000  (admin / Admin@2026, analyste / Analyste@2026)"
