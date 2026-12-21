-- OAuth owner-token tables are no longer used by the cloned NDUS-cookie integration.
DROP TABLE IF EXISTS owner_tokens;
DROP TABLE IF EXISTS token_locks;
