-- MeshCore repeaters and room servers seen sending on one of our bridge topics.
-- Every row was decoded with this server's bridge secret, so nodes that share a
-- topic but use another key never appear. The node registry reads this table.
CREATE TABLE mc_bridge_nodes (
    pub_key    TEXT NOT NULL CHECK (pub_key ~ '^[0-9a-f]{64}$'),
    topic      TEXT NOT NULL,
    -- The client ID holds the node's key. Otherwise the node may only have been
    -- heard over the air by a bridge that forwards what it receives.
    certain    BOOLEAN NOT NULL,
    receives   BOOLEAN NOT NULL,
    first_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (pub_key, topic)
);
