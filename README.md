# Mesh MQTT Server

A Meshtastic-aware MQTT server designed for the Western PA Mesh network. This server provides enhanced MQTT capabilities with Meshtastic protocol support, user authentication, and a web interface for mesh network management.

## Features

- **Meshtastic Protocol Support**: Native support for Meshtastic mesh networking protocol
- **MQTT Broker**: Built-in MQTT broker with custom hooks for mesh packet processing
- **User Authentication**: OAuth2 integration (Discord) with session management
- **Web Interface**: Dashboard for viewing nodes and network status
- **PostgreSQL Backend**: Persistent storage for nodes, users, and OAuth tokens
- **Packet Encryption**: AES-CTR (PSK) and AES-CCM with Curve25519 (PKI) encryption
- **Node Management**: Automatic node detection, tracking, and database persistence
- **Gateway Support**: Advanced gateway topic handling with permission-based access control
- **Downlink Verification**: Validates bidirectional communication with mesh nodes

## Requirements

- Go 1.24.3 or later
- PostgreSQL database
- Discord OAuth application (for authentication)

## Configuration

Create a `config.yml` file with the following structure:

```yaml
ListenAddr: ":8080"
SessionSecret: "your-session-secret-here"
BaseURL: "https://your-domain.com"

OAuth:
  Discord:
    ClientID: "your-discord-client-id"
    ClientSecret: "your-discord-client-secret"
    Endpoint:
      AuthURL: "https://discord.com/api/oauth2/authorize"
      TokenURL: "https://discord.com/api/oauth2/token"
    RedirectURL: "https://your-domain.com/auth/discord/callback"
    Scopes:
      - identify

MeshSettings:
  MqttRoot: "msh/US/2/e/"
  Channels:
    - Name: "LongFast"
      Key: "AQ=="  # Base64 encoded channel key
      Export: true  # Include this channel in exported configs
  VerificationChannels:  # Channels to try for downlink verification (in order)
    - "LongFast"
  SelfNode:
    NodeID: "!12345678"
    LongName: "Western PA Mesh Server"
    ShortName: "WPAMesh"

# Optional: Forward packets to external MQTT servers
Forwarding:
  Enabled: false
  Targets:
    - Name: "meshtastic-public"
      Address: "mqtt.meshtastic.org:1883"
      Username: "meshdev"
      Password: "large4cats"
      UseTLS: false
      Topics:
        - "msh/#"
      TopicRewrites:
        "msh/US/2/e": "msh/US/PA/WPAmesh/2/e"

Database:
  User: "postgres"
  Password: "your-db-password"
  Host: "localhost:5432"
  DB: "mesh_mqtt"
```

## Installation

1. Clone the repository:
```bash
git clone git@github.com:kabili207/mesh-mqtt-server.git
cd mesh-mqtt-server
```

2. Install dependencies:
```bash
go mod download
```

3. Set up your PostgreSQL database and update the configuration file

4. Build the server:
```bash
go build -o mesh-mqtt-server ./cmd/server
```

## Usage

Run the server with the default config file:
```bash
./mesh-mqtt-server
```

Or specify a custom config file:
```bash
./mesh-mqtt-server -c /path/to/config.yml
```

The server will:
- Start the MQTT broker on port 1883
- Start the web interface on the configured `ListenAddr`
- Automatically run database migrations
- Begin processing mesh packets

## MQTT Connection

Connect to the MQTT broker at `localhost:1883` (or your configured address). The server supports standard MQTT clients and includes Meshtastic-specific packet handling.

## Web Interface

Access the web interface at your configured `BaseURL` to:
- View all mesh nodes
- See your registered nodes
- Monitor network activity

## Advanced Features

### Gateway Topic Support

The server implements intelligent gateway topic handling designed to maintain a healthy, LoRa-first mesh network while still providing MQTT connectivity for isolated users.

**Why Restrict Gateway Access?**

Unlike the public Meshtastic MQTT network (which uses a zero-hop strategy to prevent MQTT from overwhelming the mesh), the Western PA Mesh's challenging, hilly geography requires a different approach:

- **LoRa-First Priority**: The mesh should primarily operate over LoRa radio, not depend on internet connectivity
- **Hop Preservation**: Packets must traverse the mesh without hop count modification to reach isolated users across difficult terrain
- **Routing Stability**: Unrestricted MQTT access can create routing issues, especially when uplink and downlink paths aren't symmetrical
- **Strategic Gateway Placement**: By carefully limiting which nodes can act as gateways, we bridge larger city/county regions to isolated nodes without creating a mesh dependent on internet backhaul

**Gateway vs Non-Gateway Nodes:**

- **Gateway Nodes**: Authorized to publish packets that will be relayed over LoRa with preserved hop counts. These are strategically placed to connect regions while maintaining mesh health.
- **Non-Gateway Nodes**: Can still connect via MQTT for monitoring and network mapping, but their messages won't be relayed to LoRa. This helps visualize the full network without creating routing issues.

**Topic Format:**
```
msh/region/Gateway/2/e/channel/nodeID  # Gateway-enabled nodes
msh/region/2/e/channel/nodeID          # Standard topic (auto-rewritten for non-gateway)
```

**Permission System:**
- Gateway access is permission-based and stored in the database
- Users without gateway permission have their topics automatically rewritten to standard format
- The server validates both user permissions and node roles before allowing gateway features
- Prevents asymmetric routing scenarios that can destabilize mesh connectivity

### Downlink Verification

The server includes a downlink verification system to ensure bidirectional communication with mesh nodes, which is critical for gateway-enabled nodes:

**How It Works:**
1. When a node subscribes to a gateway topic, the server sends a NodeInfo request packet
2. The server tries channels from `VerificationChannels` in order, waiting 60 seconds per channel
3. When the node responds, its primary channel is recorded and used for future verifications
4. Verification is valid for 3 days; re-verification triggers automatically after 1 day

**Multi-Channel Verification:**

Nodes may be configured for different channels (LongFast, MediumSlow, etc.). The server handles this by:
- Trying each channel in the `VerificationChannels` list sequentially
- Waiting 60 seconds per channel before trying the next
- Recording whichever channel successfully receives a response as the node's "primary channel"
- Using the primary channel directly for future re-verifications

**Timing:**
- Per-channel timeout: 60 seconds
- Overall verification window: 15 minutes
- Verification validity: 3 days
- Re-verification threshold: 1 day (triggers early renewal)
- Periodic check interval: 1 hour

**Why This Matters:**
- Confirms the node can receive downlink messages (not just send uplink)
- Validates that gateway-enabled nodes have symmetric routing before allowing them to inject packets into the LoRa mesh
- Helps identify nodes with asymmetric connectivity that could cause routing issues
- Prevents misconfigured clients from disrupting mesh operations

**Configuration:**
Verification happens automatically for nodes using gateway topics. Configure `VerificationChannels` in the config to specify which channels to try and in what order. The server sends packets as its configured `SelfNode` identity with the CLIENT_MUTE role to avoid interfering with normal mesh operations.

### MQTT Forwarding

The server can forward packets to external MQTT servers, useful for bridging to the public Meshtastic network or other infrastructure:

**Features:**
- Forward to multiple targets simultaneously
- Topic pattern filtering (e.g., only forward `msh/#`)
- Topic rewriting rules to transform topics before forwarding
- TLS support for secure connections
- Automatic reconnection on failure

**Configuration:**
```yaml
Forwarding:
  Enabled: true
  Targets:
    - Name: "meshtastic-public"
      Address: "mqtt.meshtastic.org:1883"
      Username: "meshdev"
      Password: "large4cats"
      UseTLS: false
      Topics:
        - "msh/#"
      TopicRewrites:
        "msh/US/2/e": "msh/US/PA/WPAmesh/2/e"
```

**Use Cases:**
- Bridge local mesh traffic to the public Meshtastic MQTT server
- Rewrite topics to place your network under a regional hierarchy
- Forward to multiple servers for redundancy or different purposes

### Inbound Bridges

Users who run their own broker (for example to collect MeshCore observers or Meshtastic gateways for a local map) can forward that traffic here with a bridge credential. A user requests one from the Bridges section of My Nodes, picks the kinds of traffic it will carry, and gets a generated `bridge_xxxxxxxx` username and password. The bridge can't connect until an admin grants at least one permission on the Bridges admin page.

| Grant | Allows |
|-------|--------|
| Meshtastic gateways | Read/write `msh/...`. Gateway-topic packets are trusted like a validated gateway's, so other validated gateways (and other bridges) receive them and they reach RF. |
| MeshCore bridge | Read/write the configured `meshCore.bridgeTopic`, `meshCore.topic`, or `{topicPrefix}/{mesh_id}` topics. |
| MeshCore observers | Write `{prefix}/{IATA}/{PUBKEY}/{status,packets}` for any observer key, without per-observer signatures. |

Some rules worth knowing:

- A bridge never receives traffic it published itself (tracked per gateway ID and per observer feed), so a two-way bridge can't loop.
- A bridge can't publish as the server's own node or as a node that is connected directly.
- Like validated gateways, bridges get no concrete traffic on non-gateway Meshtastic topics.
- Nodes heard through a bridge are recorded as overheard and aren't assigned to the bridge's owner.
- Changing a bridge's grants, resetting its password, or deleting it drops its live sessions immediately.

Example Mosquitto bridge on the user's broker:

```
connection wpamesh
address mqtt.example.com:1883
remote_username bridge_1a2b3c4d
remote_password <password>
remote_clientid mybroker-wpamesh
cleansession true
# The server doesn't understand Mosquitto's private bridge handshake
try_private false
# Bridges may not publish to $SYS
notifications false

# Meshtastic gateway traffic, both directions. Only protobuf (2/e) topics are
# accepted under msh/, so don't bridge the json tree.
topic msh/US/Gateway/2/e/# both 0

# MeshCore observer feeds, forwarded one way
topic meshcore/+/+/packets out 0
topic meshcore/+/+/status out 0
```

### Access Control

The server implements role-based access control (ACL) for all MQTT operations:

- **Bridges**: Only the topics their admin-approved grants allow (see Inbound Bridges)

- **Superusers**: Full access to all topics including `$SYS` system topics
- **Gateway-Enabled Mesh Devices**: Can publish packets that will be relayed over LoRa (requires permission + verification)
- **Non-Gateway Mesh Devices**: Can publish for monitoring/mapping purposes; messages not relayed to LoRa
- **Non-Mesh Clients**: Read-only access (useful for monitoring applications and network visualization)
- **Permission Caching**: Permissions are cached with TTL to reduce database load

## Development

### Project Structure

- `cmd/server/` - Main server application
- `pkg/meshtastic/` - Meshtastic protocol implementation
- `pkg/hooks/` - MQTT server hooks for mesh packet processing
- `pkg/routes/` - Web interface routes
- `pkg/store/` - Database layer
- `pkg/auth/` - Authentication and authorization
- `internal/web/` - Web templates and static files

### Updating Meshtastic Protobufs

To update the Meshtastic protocol definitions:
```bash
go generate ./...
```

## License

[License information to be added]

## Contributing

Contributions are welcome! Please open an issue or submit a pull request.

## Support

For issues and questions specific to the Western PA Mesh network, please contact the network administrators.

## Node registry

`cmd/registry` is a second program, for nodes.wpamesh.net. Members claim the nodes they run and record how
they're built (antenna, height, power, solar panel, non-RF links) for the weekly report. It shares this repo's
login, members and page components, but never imports the broker code, and it's deployed on its own.

```bash
go build -o registry ./cmd/registry
cp registry.example.yml registry.yml      # then fill it in
./registry -import-roster core_roster.csv # once, from the weekly-reporting repo
./registry
```

In Docker, build it with `docker build --target registry .`

It uses the MQTT server's database, with its own tables in the `registry` schema and its own migration
history. Start the MQTT server at least once first, so `users` and `observer_claims` exist. Give the registry
its own account, which can't read MQTT passwords or Discord tokens:

```sql
CREATE ROLE node_registry LOGIN PASSWORD '...';
CREATE SCHEMA registry AUTHORIZATION node_registry;
GRANT USAGE ON SCHEMA public TO node_registry;
GRANT SELECT (id, display_name, discord_id, mqtt_user, is_superuser, is_admin), REFERENCES (id) ON users TO node_registry;
GRANT INSERT (display_name, discord_id, mqtt_user, password_hash, salt), UPDATE (is_admin) ON users TO node_registry;
GRANT SELECT ON observer_claims, mc_bridge_nodes TO node_registry;
```

A claim is proved by putting a code in the node's name and sending an advert. Adverts are signed, and
CoreScope drops ones with a bad signature, so only someone holding the node's key can change its name there.

Non-RF links come in two kinds. A link joins two nodes, like a cable, and each operator confirms their own
end. A shared bridge has any number of nodes, and each joins once through a join link. Bridges on the MQTT
server fill themselves in from `mc_bridge_nodes`, where that server records the repeaters and room servers whose
packets it could decode. A node using another key on the same topic can't be decoded, so it's never put on the
bridge. If a node's client ID doesn't contain its public key, its owner is asked first, because a bridge with
`bridge.source` set to `logRx` also passes on adverts it only heard. This needs the MQTT server at migration 16
or later; until then the registry logs a warning and skips it.

With `reportToken` set, the weekly report can read `GET /api/export` and post pairs it suspects of a non-RF
link to `POST /api/suspected-links` as `[{"a": "<key>", "b": "<key>"}]`. Both take
`Authorization: Bearer <reportToken>`. `links` holds what operators
said about each pair, and `bridge_paths` says which nodes can reach each other over a shared bridge, in each
direction, and when. The export never includes bridge names, how a link is made or transmit power, and
anything in `position_private` must not be published.
