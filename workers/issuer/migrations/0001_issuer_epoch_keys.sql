-- Epoch signing keys the issuer generates (ISSUER_KEY_ROTATION_EPOCH): one row per
-- epoch, the PKCS#8 private key sealed with AES-256-GCM under the ISSUER_KEY_KEK secret.
-- Rows are written once and never updated; the cron deletes them once no longer live.
CREATE TABLE IF NOT EXISTS issuer_epoch_keys (
  epoch INTEGER PRIMARY KEY,
  wrapped TEXT NOT NULL,
  createdAt INTEGER NOT NULL
);
