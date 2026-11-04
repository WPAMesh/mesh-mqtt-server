-- Links a MeshCore observer (which logs in with its own key, not a user's
-- login) to the member who runs it. A claim is pending until confirmed_at is
-- set, either automatically by IP match or by an admin.
CREATE TABLE observer_claims (
    id           INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id      INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    pub_key      TEXT NOT NULL CHECK (pub_key ~ '^[0-9A-F]{64}$'),
    claim_ip     TEXT NOT NULL DEFAULT '',
    confirmed_by INT NULL REFERENCES users(id) ON DELETE SET NULL,
    confirmed_at TIMESTAMPTZ NULL,
    created      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (user_id, pub_key)
);

CREATE UNIQUE INDEX idx_observer_claims_confirmed_key ON observer_claims (pub_key) WHERE confirmed_at IS NOT NULL;
CREATE INDEX idx_observer_claims_user_id ON observer_claims (user_id);
