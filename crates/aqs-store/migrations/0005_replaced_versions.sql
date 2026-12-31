-- The files of replaced versions are deleted after a while. Until then a version can
-- become the current one again.
ALTER TABLE dataset_versions
  -- Since when another version is the current one.
  ADD COLUMN replaced_at timestamptz,
  -- When the files were given up. The rest of the row stays as history.
  ADD COLUMN purged_at   timestamptz,
  ADD CHECK (purged_at IS NULL OR replaced_at IS NOT NULL);

-- What a finished version contains still never changes.
CREATE OR REPLACE FUNCTION aqs_freeze_version() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'UPDATE' AND OLD.state = 'READY' AND OLD.purged_at IS NULL
     AND to_jsonb(OLD) - '{replaced_at,purged_at}'::text[] = to_jsonb(NEW) - '{replaced_at,purged_at}'::text[] THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'dataset version % is immutable', OLD.id;
END $$;

-- The owner is subject to row-level security too. Versions replaced before this migration
-- get the full time from now on.
SELECT set_config('aqs.scope', 'system', true);
UPDATE dataset_versions v SET replaced_at = now() FROM datasets d
WHERE d.id = v.dataset_id AND v.state = 'READY' AND v.version <> d.current_version;
SELECT set_config('aqs.scope', '', true);

CREATE INDEX dataset_versions_replaced ON dataset_versions (replaced_at)
  WHERE replaced_at IS NOT NULL AND purged_at IS NULL;
-- Finds other versions that use the same object.
CREATE INDEX dataset_files_object ON dataset_files (object_key);

CREATE FUNCTION aqs_keep_files() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM dataset_versions WHERE id = OLD.version_id AND purged_at IS NOT NULL) THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'dataset version % still needs its files', OLD.version_id;
END $$;
CREATE TRIGGER dataset_files_kept BEFORE DELETE ON dataset_files
  FOR EACH ROW EXECUTE FUNCTION aqs_keep_files();

CREATE OR REPLACE FUNCTION aqs_grant_service_role(role_name text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  EXECUTE format('GRANT USAGE ON SCHEMA public TO %I', role_name);
  EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON project_limits, idempotency_keys, dataset_grants,
    dataset_uploads, object_deletions, api_key_secrets, queries, query_results TO %I', role_name);
  EXECUTE format('GRANT SELECT, INSERT, UPDATE ON organizations, projects, storage_connections, api_keys,
    datasets, dataset_versions TO %I', role_name);
  EXECUTE format('GRANT SELECT, INSERT, DELETE ON dataset_files TO %I', role_name);
  EXECUTE format('GRANT SELECT, INSERT ON usage_events, audit_logs TO %I', role_name);
  EXECUTE format('GRANT SELECT ON _sqlx_migrations TO %I', role_name);
  EXECUTE format('GRANT EXECUTE ON FUNCTION aqs_ensure_partitions(int) TO %I', role_name);
END $$;
