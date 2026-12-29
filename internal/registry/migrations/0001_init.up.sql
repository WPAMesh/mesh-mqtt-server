-- Everything the node registry owns lives in the "registry" schema. It only
-- reads public.users and public.observer_claims, which belong to the MQTT server.
CREATE TABLE registry.radios (
    id                  BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    protocol            TEXT NOT NULL CHECK (protocol IN ('meshcore', 'meshtastic')),
    node_key            TEXT NOT NULL CHECK (node_key ~ '^[0-9a-f]+$'),
    name                TEXT NOT NULL DEFAULT '',
    role                TEXT NOT NULL DEFAULT '',
    advert_lat          DOUBLE PRECISION NULL,
    advert_lon          DOUBLE PRECISION NULL,
    last_heard          TIMESTAMPTZ NULL,
    has_links           TEXT NOT NULL DEFAULT '' CHECK (has_links IN ('', 'no', 'yes', 'unsure')),
    position_visibility TEXT NOT NULL DEFAULT 'county' CHECK (position_visibility IN ('county', 'rounded', 'exact')),
    created             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (protocol, node_key)
);

-- A claim is pending until confirmed_at is set: by hearing the code in the
-- radio's name, by an admin, or by an observer claim on the MQTT server.
CREATE TABLE registry.claims (
    id            BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    radio_id      BIGINT NOT NULL REFERENCES registry.radios(id) ON DELETE CASCADE,
    user_id       INT NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    code          TEXT NOT NULL DEFAULT '',
    ask_admin     BOOLEAN NOT NULL DEFAULT FALSE,
    confirmed_at  TIMESTAMPTZ NULL,
    confirmed_how TEXT NOT NULL DEFAULT '' CHECK (confirmed_how IN ('', 'code', 'admin', 'observer')),
    created       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (radio_id, user_id)
);
CREATE UNIQUE INDEX claims_one_owner ON registry.claims (radio_id) WHERE confirmed_at IS NOT NULL;
CREATE INDEX claims_user ON registry.claims (user_id);

-- One row per state of the hardware. Correcting details updates the latest
-- row; changing the build adds one. effective_from is NULL when nobody has
-- said when the first build went up. Empty text and NULL numbers mean unknown.
CREATE TABLE registry.builds (
    id                BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    radio_id          BIGINT NOT NULL REFERENCES registry.radios(id) ON DELETE CASCADE,
    effective_from    DATE NULL,
    note              TEXT NOT NULL DEFAULT '',
    status            TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'planned', 'seasonal', 'mobile', 'retired')),
    hardware          TEXT NOT NULL DEFAULT '',
    antenna           TEXT NOT NULL DEFAULT '',
    gain_dbi          DOUBLE PRECISION NULL CHECK (gain_dbi BETWEEN -20 AND 40),
    height_ft         DOUBLE PRECISION NULL CHECK (height_ft BETWEEN 0 AND 2500),
    placement         TEXT NOT NULL DEFAULT '' CHECK (placement IN ('', 'outdoors', 'attic', 'indoors')),
    power             TEXT NOT NULL DEFAULT '' CHECK (power IN ('', 'mains', 'solar', 'poe', 'battery', 'unsure')),
    panel_w           DOUBLE PRECISION NULL CHECK (panel_w BETWEEN 0 AND 5000),
    battery_mah       DOUBLE PRECISION NULL CHECK (battery_mah BETWEEN 0 AND 10000000),
    tilt_deg          DOUBLE PRECISION NULL CHECK (tilt_deg BETWEEN 0 AND 90),
    facing            TEXT NOT NULL DEFAULT '' CHECK (facing IN ('', 'N', 'NE', 'E', 'SE', 'S', 'SW', 'W', 'NW')),
    shade             TEXT NOT NULL DEFAULT '' CHECK (shade IN ('', 'none', 'some', 'lots', 'unsure')),
    lat               DOUBLE PRECISION NULL CHECK (lat BETWEEN -90 AND 90),
    lon               DOUBLE PRECISION NULL CHECK (lon BETWEEN -180 AND 180),
    cable             TEXT NOT NULL DEFAULT '',
    filter            TEXT NOT NULL DEFAULT '',
    antenna_direction TEXT NOT NULL DEFAULT '',
    tx_power          TEXT NOT NULL DEFAULT '',
    updated_by        INT NULL REFERENCES public.users(id) ON DELETE SET NULL,
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK ((lat IS NULL) = (lon IS NULL))
);
CREATE INDEX builds_radio ON registry.builds (radio_id, effective_from);

-- A possible non-RF link between two radios, whether the weekly report
-- suspects it or an operator declared it.
CREATE TABLE registry.links (
    id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    radio_a      BIGINT NOT NULL REFERENCES registry.radios(id) ON DELETE CASCADE,
    radio_b      BIGINT NOT NULL REFERENCES registry.radios(id) ON DELETE CASCADE,
    suspected_at TIMESTAMPTZ NULL,
    created      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (radio_a < radio_b),
    UNIQUE (radio_a, radio_b)
);

-- What the operator of each end says. non_rf NULL means they aren't sure.
CREATE TABLE registry.link_answers (
    link_id     BIGINT NOT NULL REFERENCES registry.links(id) ON DELETE CASCADE,
    radio_id    BIGINT NOT NULL REFERENCES registry.radios(id) ON DELETE CASCADE,
    non_rf      BOOLEAN NULL,
    radio       TEXT NOT NULL DEFAULT 'unsure' CHECK (radio IN ('never', 'sometimes', 'usually', 'unsure')),
    how         TEXT NOT NULL DEFAULT '',
    publish     BOOLEAN NOT NULL DEFAULT FALSE,
    answered_by INT NULL REFERENCES public.users(id) ON DELETE SET NULL,
    answered_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (link_id, radio_id)
);
