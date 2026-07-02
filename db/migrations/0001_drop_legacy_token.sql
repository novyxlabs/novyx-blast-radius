-- Example migration for verifying the Novyx Change Ticket action.
ALTER TABLE users ADD COLUMN nickname text;
ALTER TABLE users DROP COLUMN legacy_token;
