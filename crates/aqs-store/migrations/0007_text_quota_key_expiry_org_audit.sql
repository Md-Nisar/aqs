-- SQL text takes space in the shared database for as long as it is kept, so it counts
-- against the storage quota like everything else.
ALTER TABLE queries ADD COLUMN sql_bytes int NOT NULL DEFAULT 0;
-- The owner is subject to row-level security too.
SELECT set_config('aqs.scope', 'system', true);
UPDATE queries SET sql_bytes = octet_length(sql_encrypted) WHERE sql_encrypted IS NOT NULL;
SELECT set_config('aqs.scope', '', true);
CREATE INDEX queries_text_stored ON queries (project_id) INCLUDE (sql_bytes) WHERE sql_encrypted IS NOT NULL;

-- Keys can have an end. NULL means none. A rotated key lives as long again.
ALTER TABLE api_keys ADD COLUMN lifetime_secs bigint CHECK (lifetime_secs > 0);

-- Changes to an organization belong to no project. Its administrators read them.
CREATE INDEX audit_logs_organization ON audit_logs (org_id, id DESC) WHERE project_id IS NULL;
