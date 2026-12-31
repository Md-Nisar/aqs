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

-- The owner is subject to row-level security too.
SELECT set_config('aqs.scope', 'system', true);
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
