-- Without these, each clean-up run reads every old query and every planned deletion.
CREATE INDEX queries_sql_text ON queries (created_at) WHERE sql_encrypted IS NOT NULL;
CREATE INDEX object_deletions_due ON object_deletions (delete_after);
