#!/bin/sh
# Runs once, when the PostgreSQL volume is empty. The server's role does not own the
# tables, so row-level security applies to it.
set -eu
psql -v ON_ERROR_STOP=1 -v owner_pw="$AQS_OWNER_PASSWORD" -v app_pw="$AQS_APP_PASSWORD" -U postgres <<'SQL'
CREATE ROLE aqs_owner LOGIN PASSWORD :'owner_pw';
CREATE ROLE aqs_app LOGIN PASSWORD :'app_pw';
CREATE DATABASE aqs OWNER aqs_owner;
SQL
