-- The audit log is read newest first by ID. With the old index, a page of it read and
-- sorted all entries of the project.
CREATE INDEX audit_logs_newest ON audit_logs (project_id, id DESC);
DROP INDEX audit_logs_project_id_created_at_idx;
-- Each clean-up round read all idempotency keys to find those that have expired.
CREATE INDEX idempotency_keys_expiry ON idempotency_keys (expires_at);
