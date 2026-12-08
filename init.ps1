# Initialise les deux bases du mini SIEM (Windows PowerShell).
# Usage : .\init.ps1   (après « docker compose up -d »)
Set-Location $PSScriptRoot
Write-Host "Attente de MongoDB et Cassandra (Cassandra peut mettre 1 a 2 minutes)..."
do { Start-Sleep 3; docker exec siem-mongo mongosh --quiet -u root -p 'RootSiem2026!' --eval "db.adminCommand('ping').ok" *> $null } until ($LASTEXITCODE -eq 0)
do { Start-Sleep 5; docker exec siem-cassandra cqlsh -e "DESCRIBE KEYSPACES" *> $null } until ($LASTEXITCODE -eq 0)

Write-Host "== MongoDB : collections, validation, index, donnees de test"
docker exec siem-mongo mongosh -u root -p 'RootSiem2026!' --quiet /scripts/donnees_test.js

Write-Host "== Cassandra : keyspace, tables, donnees de test"
docker exec siem-cassandra cqlsh -f /scripts/schema.cql
docker exec siem-cassandra cqlsh -f /scripts/donnees_test.cql
Write-Host "Bases pretes. Application : http://localhost:8000  (admin / Admin@2026, analyste / Analyste@2026)"
