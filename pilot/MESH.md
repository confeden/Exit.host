# Replicating the FREE gateway catalog

The pilot exchanges small public records in a ring. Each node polls two
fixed neighbors. A connected part of the ring can accept an update from
any member holding the exact offline-signed record. No website, leader or
phone is needed for replication. A partition can delay an update until
the peers can reach each other again.

## Trust and scope

- The replication process runs separately from the gateway. It has its
  own TLS key. It never needs a device credential, the offline signing key,
  a gateway private key, an IP forwarding stack or a list of clients.
- Neighbor identities and IP addresses are fixed by the operator. Each
  connection uses [mutual TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.4.2).
  The listener selects a neighbor by source address, then verifies its
  exact leaf. The caller verifies the configured peer name and leaf.
  Certificate names end in `.mesh.invalid` and never go to DNS.
- The only resource is `GET /v1/catalog/<sha256-of-public-root>`.
  An empty cache returns 204. A matching SHA-256 ETag returns 304. A new
  body must fit in 1,024 bytes and pass the gateway catalog verifier.
  No redirects, writes, discovery requests or application data are served.
- Each root has an initial revision and exact digest provisioned out of
  band. Each higher revision needs a valid signature for the same region
  and tier. A different record at the same revision is rejected. Signed
  empty lists propagate like any other update. Expired records retain
  their authenticated revision floor across process restarts but are
  never served.
- The gateway reads one root-owned local copy and one read-only replica.
  It verifies both using its independently provisioned public root. It
  keeps the highest verified revision in memory. An invalid or missing
  replica cannot replace a valid record. The process reports changes in
  source availability without logging catalog contents.

## Provisioning a private ring

Build `./cmd/catalogmesh` from the pilot directory. On each host choose a
different name and an empty operator-owned state directory. Generate the
identity once with `catalogmesh -state "$STATE" -init a.mesh.invalid`.
Distribute only the public certificate to the adjacent hosts. Configure
the following fields in `$STATE/mesh.json` using ordinary JSON.

| Field | Value |
|---|---|
| `Listen` | One literal unicast address and nonzero TCP port |
| `Region` | The region pinned at enrollment |
| `Peers` | One to four objects containing `Address` and `Certificate`, the peer's base64 DER leaf |
| `Anchors` | One to eight objects containing `Root`, the base64 raw Ed25519 public key, `Revision` and `Digest`, the lowercase hex SHA-256 of that exact snapshot |

Use separate writable cache and read-only state directories. The cache
must be a real directory. Supply the private key using the service's
credential directory or a private `peer.key` in the state directory.
Keep `peer.crt`, `mesh.json` and the optional `seeds/` readable by the
service. Limit both source and destination IPs to the configured peers.
The [systemd resource controls](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html)
used in the four-host trial included address filtering, IP accounting,
a 40 MiB memory limit and a 24-task limit. Verify enforcement on each
target system.

Run `catalogmesh -state "$STATE" -cache "$CACHE" -check` before starting
the same command without `-check`. The process checks seeds on startup
and then every 110–130 seconds. Each neighbor has a reusable HTTPS
connection with a seven-second request limit. A slow neighbor does not
block the other neighbor's worker. SIGHUP requests an earlier check.

Install the exact signed bytes as `$STATE/seeds/<root-hash>.pool` on
one node using atomic replacement. Compare the digest on every replica.
Mount just the export directory read-only inside each gateway, and use
`edge -state "$GATEWAY" -mesh-cache "$EXPORT" -check-directory` to
verify that view. Remove `-check-directory` for normal operation.
Retain an independently verified local `directory.json` on each gateway
before publishing the matching TXT.

## Failure boundaries

The trial uses volatile runtime directories. A reboot or loss of both
copies can destroy the highest locally observed revision. Restore the
latest trusted snapshot and update the provisioning floor before
replacing a node. Persistent storage and coordinated recovery still need
validation. An isolated node cannot invent a renewal. A valid snapshot
can authorize service only until its signed expiry on cooperating clients.
Enforce an immediate device withdrawal on the gateway itself.

The ring replicates catalogs only. It never copies operating system
sockets, virtual interfaces, packet payloads or live forwarding state.
See the [field report](TESTING.md) for measured costs and limits.
