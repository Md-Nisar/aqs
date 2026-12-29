-- Ensure each project has at most one storage connection per provider,
-- matching the joins in query recovery and housekeeping.
CREATE UNIQUE INDEX storage_connections_project_provider ON storage_connections (project_id, provider);
