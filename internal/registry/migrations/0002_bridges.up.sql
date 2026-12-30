-- Links are point to point. A bridge is one connection that several nodes
-- share, so each node joins once instead of being linked to every other.
ALTER TABLE registry.links ADD COLUMN since DATE NULL, ADD COLUMN until DATE NULL, ADD CHECK (until >= since);

CREATE TABLE registry.bridges (
    id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- Only members and admins see the name: it often says how the bridge works
    name       TEXT NOT NULL CHECK (name <> ''),
    join_token TEXT NULL UNIQUE,
    -- Set for bridges on the MQTT server, whose members come from
    -- public.mc_bridge_nodes. All of them use that server's bridge secret.
    auto_topic TEXT NULL UNIQUE,
    created_by INT NULL REFERENCES public.users(id) ON DELETE SET NULL,
    created    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE registry.bridge_members (
    bridge_id  BIGINT NOT NULL REFERENCES registry.bridges(id) ON DELETE CASCADE,
    radio_id   BIGINT NOT NULL REFERENCES registry.radios(id) ON DELETE CASCADE,
    -- ask: the MQTT server isn't sure, so the owner is asked. out: someone said
    -- it isn't a member, and automatic updates must not bring it back.
    state      TEXT NOT NULL CHECK (state IN ('in', 'ask', 'out')),
    sends      BOOLEAN NOT NULL DEFAULT TRUE,
    receives   BOOLEAN NOT NULL DEFAULT TRUE,
    publish    BOOLEAN NOT NULL DEFAULT FALSE,
    since      DATE NULL,
    until      DATE NULL,
    -- auto rows are kept current by the MQTT server; the others are left alone
    source     TEXT NOT NULL CHECK (source IN ('person', 'auto')),
    updated_by INT NULL REFERENCES public.users(id) ON DELETE SET NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (bridge_id, radio_id),
    CHECK (sends OR receives),
    CHECK (until >= since)
);
CREATE INDEX bridge_members_radio ON registry.bridge_members (radio_id);
