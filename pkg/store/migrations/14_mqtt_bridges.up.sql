CREATE TABLE mqtt_bridges (
    id                 INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id            INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name               TEXT NOT NULL,
    notes              TEXT NOT NULL DEFAULT '',
    mqtt_user          TEXT NOT NULL UNIQUE,
    password_hash      TEXT NOT NULL,
    salt               TEXT NOT NULL,
    request_observer   BOOLEAN NOT NULL DEFAULT FALSE,
    request_meshcore   BOOLEAN NOT NULL DEFAULT FALSE,
    request_meshtastic BOOLEAN NOT NULL DEFAULT FALSE,
    allow_observer     BOOLEAN NOT NULL DEFAULT FALSE,
    allow_meshcore     BOOLEAN NOT NULL DEFAULT FALSE,
    allow_meshtastic   BOOLEAN NOT NULL DEFAULT FALSE,
    reviewed_by        INT NULL REFERENCES users(id) ON DELETE SET NULL,
    reviewed_at        TIMESTAMPTZ NULL,
    created            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_mqtt_bridges_user_id ON mqtt_bridges (user_id);
