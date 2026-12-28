-- AQS metadata. Project isolation is enforced twice: every statement filters by
-- project, and row-level security refuses anything a missing filter would let through.
--
-- The service connects as a role that owns nothing. It sets one of these per transaction:
--   aqs.project_id = '<uuid>'   work for one project
--   aqs.scope      = 'system'   key lookup, scheduling, recovery and clean-up

CREATE FUNCTION aqs_visible(project uuid) RETURNS boolean LANGUAGE sql STABLE PARALLEL SAFE AS $$
  SELECT coalesce(current_setting('aqs.scope', true), '') = 'system'
      OR project = nullif(current_setting('aqs.project_id', true), '')::uuid
$$;

CREATE TABLE organizations (
  id         uuid PRIMARY KEY,
  name       text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE projects (
  id         uuid PRIMARY KEY,
  org_id     uuid NOT NULL REFERENCES organizations,
  name       text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, name)
);

CREATE TABLE project_limits (
  project_id          uuid PRIMARY KEY REFERENCES projects,
  max_running         int    NOT NULL,
  max_queued          int    NOT NULL,
  weight              int    NOT NULL,
  default_timeout_ms  bigint NOT NULL,
  max_timeout_ms      bigint NOT NULL,
  max_result_bytes    bigint NOT NULL,
  requests_per_second int    NOT NULL,
  request_burst       int    NOT NULL
);

CREATE TABLE storage_connections (
  id         uuid PRIMARY KEY,
  project_id uuid NOT NULL REFERENCES projects,
  provider   text NOT NULL CHECK (provider IN ('managed')),
  prefix     text NOT NULL UNIQUE,
  -- Name of a secret in an external secret manager; never the secret itself.
  secret_ref text,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE api_keys (
  id         uuid PRIMARY KEY,
  org_id     uuid NOT NULL REFERENCES organizations,
  project_id uuid REFERENCES projects,
  name       text NOT NULL,
  role       text NOT NULL CHECK (role IN ('org_admin', 'admin', 'writer', 'reader')),
  created_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz,
  CHECK ((role = 'org_admin') = (project_id IS NULL))
);
CREATE INDEX ON api_keys (project_id);

-- The key is the identity that grants refer to. Rotation gives it a second secret.
CREATE TABLE api_key_secrets (
  prefix     text PRIMARY KEY,
  api_key_id uuid NOT NULL REFERENCES api_keys,
  digest     bytea NOT NULL CHECK (octet_length(digest) = 32),
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz
);
CREATE INDEX ON api_key_secrets (api_key_id);

CREATE TABLE datasets (
  id              uuid PRIMARY KEY,
  project_id      uuid NOT NULL REFERENCES projects,
  name            text NOT NULL,
  description     text NOT NULL DEFAULT '',
  current_version int,
  created_by      uuid NOT NULL REFERENCES api_keys,
  created_at      timestamptz NOT NULL DEFAULT now(),
  deleted_at      timestamptz,
  purged_at       timestamptz
);
CREATE UNIQUE INDEX datasets_live_name ON datasets (project_id, name) WHERE deleted_at IS NULL;

CREATE TABLE dataset_versions (
  id            uuid PRIMARY KEY,
  project_id    uuid NOT NULL REFERENCES projects,
  dataset_id    uuid NOT NULL REFERENCES datasets,
  version       int NOT NULL,
  state         text NOT NULL CHECK (state IN ('PENDING', 'READY', 'FAILED')),
  mode          text NOT NULL CHECK (mode IN ('replace', 'append')),
  schema        jsonb,
  row_count     bigint,
  byte_count    bigint,
  warnings      jsonb NOT NULL DEFAULT '[]',
  error_code    text,
  error_message text,
  created_by    uuid NOT NULL REFERENCES api_keys,
  created_at    timestamptz NOT NULL DEFAULT now(),
  finished_at   timestamptz,
  UNIQUE (dataset_id, version)
);
-- One registration at a time per dataset, so version numbers and content stay in order.
CREATE UNIQUE INDEX dataset_versions_one_pending ON dataset_versions (dataset_id) WHERE state = 'PENDING';

CREATE TABLE dataset_files (
  version_id uuid NOT NULL REFERENCES dataset_versions,
  ordinal    int NOT NULL,
  project_id uuid NOT NULL REFERENCES projects,
  object_key text NOT NULL,
  filename   text NOT NULL,
  size_bytes bigint NOT NULL,
  etag       text,
  row_count  bigint NOT NULL,
  row_groups bigint NOT NULL,
  PRIMARY KEY (version_id, ordinal)
);

CREATE TABLE dataset_uploads (
  id         uuid PRIMARY KEY,
  project_id uuid NOT NULL REFERENCES projects,
  dataset_id uuid NOT NULL REFERENCES datasets,
  filename   text NOT NULL,
  format     text NOT NULL CHECK (format IN ('parquet', 'csv')),
  object_key text NOT NULL,
  size_bytes bigint NOT NULL,
  etag       text,
  created_at timestamptz NOT NULL DEFAULT now(),
  -- The version that consumed this upload.
  version_id uuid REFERENCES dataset_versions
);
CREATE UNIQUE INDEX dataset_uploads_pending ON dataset_uploads (dataset_id, filename) WHERE version_id IS NULL;

CREATE TABLE dataset_grants (
  id         uuid PRIMARY KEY,
  project_id uuid NOT NULL REFERENCES projects,
  dataset_id uuid NOT NULL REFERENCES datasets,
  role       text CHECK (role IN ('writer', 'reader')),
  api_key_id uuid REFERENCES api_keys,
  permission text NOT NULL CHECK (permission IN ('read', 'write')),
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK (num_nonnulls(role, api_key_id) = 1),
  UNIQUE NULLS NOT DISTINCT (dataset_id, role, api_key_id)
);
CREATE INDEX ON dataset_grants (project_id);

-- Objects whose rows are gone or replaced, waiting to be deleted from the store.
CREATE TABLE object_deletions (
  object_key   text PRIMARY KEY,
  delete_after timestamptz NOT NULL
);

-- Partitioned by month. The ID is a version 7 UUID whose timestamp equals created_at,
-- so a lookup by ID also knows the partition.
CREATE TABLE queries (
  id                  uuid NOT NULL,
  created_at          timestamptz NOT NULL,
  project_id          uuid NOT NULL,
  api_key_id          uuid NOT NULL,
  state               text NOT NULL CHECK (state IN ('QUEUED','RUNNING','FINALIZING','SUCCEEDED','FAILED','CANCELLED','TIMED_OUT')),
  attempt             int NOT NULL DEFAULT 0,
  -- SQL and parameters, encrypted; NULL once purged. The fingerprint stays.
  sql_encrypted       bytea,
  sql_fingerprint     bytea NOT NULL,
  timeout_ms          bigint NOT NULL,
  max_result_bytes    bigint NOT NULL,
  deadline            timestamptz NOT NULL,
  worker_id           uuid,
  started_at          timestamptz,
  finished_at         timestamptz,
  cancel_requested_at timestamptz,
  error_code          text,
  error_message       text,
  retryable           boolean NOT NULL DEFAULT false,
  dataset_versions    jsonb NOT NULL DEFAULT '[]',
  PRIMARY KEY (id, created_at)
) PARTITION BY RANGE (created_at);
CREATE INDEX ON queries (project_id, created_at DESC, id DESC);
CREATE INDEX queries_open ON queries (state) WHERE state IN ('QUEUED','RUNNING','FINALIZING');

CREATE TABLE query_results (
  query_id         uuid NOT NULL,
  query_created_at timestamptz NOT NULL,
  project_id       uuid NOT NULL,
  schema           jsonb NOT NULL,
  row_count        bigint NOT NULL,
  byte_count       bigint NOT NULL,
  segment_count    int NOT NULL,
  -- Exactly one of these until the result is purged.
  inline_data      bytea,
  manifest_key     text,
  created_at       timestamptz NOT NULL DEFAULT now(),
  expires_at       timestamptz NOT NULL,
  purged_at        timestamptz,
  PRIMARY KEY (query_id),
  FOREIGN KEY (query_id, query_created_at) REFERENCES queries (id, created_at) ON DELETE CASCADE,
  CHECK (purged_at IS NOT NULL OR num_nonnulls(inline_data, manifest_key) = 1)
);
CREATE INDEX query_results_expiry ON query_results (expires_at) WHERE purged_at IS NULL;

CREATE TABLE idempotency_keys (
  project_id   uuid NOT NULL REFERENCES projects,
  key          text NOT NULL,
  request_hash bytea NOT NULL,
  query_id     uuid NOT NULL,
  expires_at   timestamptz NOT NULL,
  PRIMARY KEY (project_id, key)
);

CREATE TABLE usage_events (
  id             uuid NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now(),
  project_id     uuid NOT NULL,
  kind           text NOT NULL CHECK (kind IN ('query', 'ingest', 'result_read')),
  subject_id     uuid NOT NULL,
  compute_ms     bigint NOT NULL DEFAULT 0,
  bytes_scanned  bigint NOT NULL DEFAULT 0,
  bytes_returned bigint NOT NULL DEFAULT 0
) PARTITION BY RANGE (created_at);
CREATE INDEX ON usage_events (project_id, created_at);

CREATE TABLE audit_logs (
  id          uuid NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  org_id      uuid,
  project_id  uuid,
  api_key_id  uuid,
  action      text NOT NULL,
  target      text NOT NULL DEFAULT '',
  outcome     text NOT NULL CHECK (outcome IN ('success', 'denied', 'error')),
  source_addr text NOT NULL,
  request_id  text NOT NULL,
  detail      jsonb NOT NULL DEFAULT '{}'
) PARTITION BY RANGE (created_at);
CREATE INDEX ON audit_logs (project_id, created_at DESC);

-- Creates monthly partitions from this month to `ahead` months from now. Runs with the
-- owner's rights so the service role needs no CREATE privilege.
CREATE FUNCTION aqs_ensure_partitions(ahead int) RETURNS int
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE
  parent text; start date; name text; made int := 0;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('aqs_ensure_partitions'));
  FOREACH parent IN ARRAY ARRAY['queries', 'usage_events', 'audit_logs'] LOOP
    FOR i IN 0..least(ahead, 24) LOOP
      start := (date_trunc('month', now() AT TIME ZONE 'UTC') + make_interval(months => i))::date;
      name := format('%s_%s', parent, to_char(start, 'YYYYMM'));
      IF to_regclass(name) IS NULL THEN
        EXECUTE format('CREATE TABLE %I PARTITION OF %I FOR VALUES FROM (%L) TO (%L)', name, parent,
          start::timestamp AT TIME ZONE 'UTC', (start + interval '1 month')::timestamp AT TIME ZONE 'UTC');
        made := made + 1;
      END IF;
    END LOOP;
  END LOOP;
  RETURN made;
END $$;
SELECT aqs_ensure_partitions(3);

-- A finished version never changes.
CREATE FUNCTION aqs_freeze_version() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'dataset version % is immutable', OLD.id;
END $$;
CREATE TRIGGER dataset_versions_frozen BEFORE UPDATE OR DELETE ON dataset_versions
  FOR EACH ROW WHEN (OLD.state <> 'PENDING') EXECUTE FUNCTION aqs_freeze_version();

CREATE FUNCTION aqs_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION '% is append-only', TG_TABLE_NAME;
END $$;
CREATE TRIGGER audit_logs_append_only BEFORE UPDATE OR DELETE ON audit_logs
  FOR EACH ROW EXECUTE FUNCTION aqs_append_only();
CREATE TRIGGER usage_events_append_only BEFORE UPDATE OR DELETE ON usage_events
  FOR EACH ROW EXECUTE FUNCTION aqs_append_only();

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['project_limits','storage_connections','datasets','dataset_versions','dataset_files',
    'dataset_uploads','dataset_grants','queries','query_results','idempotency_keys','usage_events',
    'audit_logs','api_keys'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY project_isolation ON %I USING (aqs_visible(project_id)) WITH CHECK (aqs_visible(project_id))', t);
  END LOOP;
  FOREACH t IN ARRAY ARRAY['organizations','api_key_secrets','object_deletions'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY system_only ON %I USING (current_setting(''aqs.scope'', true) = ''system'')', t);
  END LOOP;
  ALTER TABLE projects ENABLE ROW LEVEL SECURITY;
  ALTER TABLE projects FORCE ROW LEVEL SECURITY;
  CREATE POLICY project_isolation ON projects USING (aqs_visible(id)) WITH CHECK (aqs_visible(id));
END $$;

-- Grants the service role exactly what it needs. Called by `aqs migrate`.
CREATE FUNCTION aqs_grant_service_role(role_name text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE format('GRANT USAGE ON SCHEMA public TO %I', role_name);
  EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON project_limits, idempotency_keys, dataset_grants,
    dataset_uploads, object_deletions, api_key_secrets, queries, query_results TO %I', role_name);
  EXECUTE format('GRANT SELECT, INSERT, UPDATE ON organizations, projects, storage_connections, api_keys,
    datasets, dataset_versions TO %I', role_name);
  EXECUTE format('GRANT SELECT, INSERT ON dataset_files, usage_events, audit_logs TO %I', role_name);
  EXECUTE format('GRANT SELECT ON _sqlx_migrations TO %I', role_name);
  EXECUTE format('GRANT EXECUTE ON FUNCTION aqs_ensure_partitions(int) TO %I', role_name);
END $$;
REVOKE EXECUTE ON FUNCTION aqs_ensure_partitions(int), aqs_grant_service_role(text) FROM PUBLIC;
