-- NULL means no limit.
ALTER TABLE project_limits
  ADD COLUMN max_stored_bytes        bigint CHECK (max_stored_bytes >= 0),
  ADD COLUMN max_compute_ms_per_month bigint CHECK (max_compute_ms_per_month >= 0);

-- The sum of usage_events for a calendar month in UTC, so that a query need not add them up.
CREATE TABLE project_compute (
  project_id uuid   NOT NULL REFERENCES projects,
  month      date   NOT NULL,
  compute_ms bigint NOT NULL,
  PRIMARY KEY (project_id, month)
);
ALTER TABLE project_compute ENABLE ROW LEVEL SECURITY;
ALTER TABLE project_compute FORCE ROW LEVEL SECURITY;
CREATE POLICY project_isolation ON project_compute USING (aqs_visible(project_id)) WITH CHECK (aqs_visible(project_id));

-- Bytes of all files that versions of the dataset still use, each counted once. Versions share
-- files, so adding them up takes too long when there are many.
ALTER TABLE datasets ADD COLUMN stored_bytes bigint NOT NULL DEFAULT 0 CHECK (stored_bytes >= 0);

-- Files that only this version uses. That is what it adds, and what deleting it frees.
CREATE FUNCTION aqs_own_bytes(version uuid) RETURNS bigint LANGUAGE sql STABLE AS $$
  SELECT coalesce(sum(f.size_bytes), 0)::bigint FROM dataset_files f
  WHERE f.version_id = version
    AND NOT EXISTS (SELECT 1 FROM dataset_files o WHERE o.object_key = f.object_key AND o.version_id <> version)
$$;

-- The owner is subject to row-level security too.
SELECT set_config('aqs.scope', 'system', true);
UPDATE datasets d SET stored_bytes = f.bytes FROM (
  SELECT dataset_id, sum(size_bytes)::bigint AS bytes FROM (
    SELECT DISTINCT v.dataset_id, f.object_key, f.size_bytes
    FROM dataset_versions v JOIN dataset_files f ON f.version_id = v.id) one
  GROUP BY dataset_id) f
WHERE f.dataset_id = d.id;
INSERT INTO project_compute
  SELECT project_id, date_trunc('month', now() AT TIME ZONE 'UTC')::date, sum(compute_ms)::bigint FROM usage_events
  WHERE created_at >= date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'
  GROUP BY project_id;
SELECT set_config('aqs.scope', '', true);

-- For adding up what a project stores.
CREATE INDEX datasets_stored ON datasets (project_id) WHERE purged_at IS NULL;
CREATE INDEX query_results_stored ON query_results (project_id) INCLUDE (byte_count) WHERE purged_at IS NULL;

CREATE OR REPLACE FUNCTION aqs_grant_service_role(role_name text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE format('GRANT USAGE ON SCHEMA public TO %I', role_name);
  EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON project_limits, idempotency_keys, dataset_grants,
    dataset_uploads, object_deletions, api_key_secrets, queries, query_results TO %I', role_name);
  EXECUTE format('GRANT SELECT, INSERT, UPDATE ON organizations, projects, storage_connections, api_keys,
    datasets, dataset_versions, project_compute TO %I', role_name);
  EXECUTE format('GRANT SELECT, INSERT, DELETE ON dataset_files TO %I', role_name);
  EXECUTE format('GRANT SELECT, INSERT ON usage_events, audit_logs TO %I', role_name);
  EXECUTE format('GRANT SELECT ON _sqlx_migrations TO %I', role_name);
  EXECUTE format('GRANT EXECUTE ON FUNCTION aqs_ensure_partitions(int) TO %I', role_name);
END $$;
