# Exit.host FREE transport pilot

The [community gateway](cmd/community/main.go) accepts registered devices
on shared listeners. Each signed device identity gets an independent hub,
virtual network and transfer budget. The [account service](../access/)
handles Telegram confirmation and admission across nodes. The original
`cmd/edge` remains a private, single-device laboratory gateway. Its
forwarding stack must never be shared between different device keys.

See the [measured results and limits](TESTING.md) for the Android field
trials and the protocols used in each test. The [catalog mesh guide](MESH.md)
describes the independent exchange of signed lists between gateway hosts.
The [FREE policy](FREE.md) describes heavy transfers, recognizable
BitTorrent traffic and the limits of encrypted traffic classification.

## What survives a transition

The Android client owns a persistent TUN. It binds the outer sockets to
specific physical networks and lets one Go event loop choose the path. The
gateway owns the TCP and UDP flows independently of those outer sockets.

| Event | Behavior |
|---|---|
| Android app exceptions change | Replace the local VPN interface and keep the transport owner. Android can invalidate existing application sockets. Manual edits are batched when leaving settings. |
| An additional network becomes preferable | Keep the current link while checking the new one. Attempt [QUIC path migration](https://www.rfc-editor.org/rfc/rfc9000.html#section-9) on a live HTTP/3 connection. An elective handoff can only select the same authenticated exit. |
| QUIC is unavailable | Try an authenticated binary WebSocket over TLS 1.3. The normal datagram transport uses [CONNECT-IP](https://www.rfc-editor.org/rfc/rfc9484.html) over HTTP/3. |
| A candidate completes TLS | Check a 1,280-byte packet and encrypted DNS before allowing promotion. A probe cannot take ownership. |
| A route wins | Activate it with a fresh random token. [QUIC DATAGRAM](https://www.rfc-editor.org/rfc/rfc9221.html#section-5.2) activation permits one identical retry. Only the current owner can receive a repeated acknowledgement. Give its predecessor up to 350 ms to deliver in-flight packets on the same gateway. |
| Packets stop arriving | Use demand-triggered small and full-size probes. Hold up to 192 packets, at most 240 KiB of payload, for up to four seconds during recovery. Never retry an ambiguous application UDP write. |
| Android reports neither radio | Keep fresh unsent packets for up to four seconds after a working session. Retain the authenticated QUIC session for up to 2.5 seconds without application writes. Idle radio changes alone do not start a new handshake. |
| Throughput degrades | Two poor four-second windows trigger a comparison. Require two slow probes and two materially better alternative probes on the same exit. No periodic speed test runs. |
| A path connects and then stalls | Lower its priority for 90 seconds on that network. Keep it as a last resort. Attempts use jittered backoff and eventually park without demand. |
| A DNS query goes missing | Track up to eight outstanding standard UDP queries. Retry each missing question via the other virtual resolver after 1.5 s. Recent unanswered questions can follow one replacement route within four seconds. Preserve the socket, question, ID and expected source. An isolated failed name with other successful answers does not displace the path. |
| An address changes | Resolve the signed host over network-bound DoH. A failed address can trigger the other family and a fresh lookup. A legacy profile tries its signed literal before resolving the exact certificate name within that family. |
| A signed profile expires or is revoked | Stop forwarding and leave the guard interface installed. An expired profile cannot authorize a connection. A newer signed TXT can bootstrap the enrolled app. An empty profile has no gateway origins. Dynamic signed catalogs support up to 64 paths (4,096 bytes) so gateways can be added or removed without releasing a new APK. |
| Active prober or DPI inspects a community gateway | Community discovery queries `_s.in322.bond` first and falls back to `_exit-community.nova-vpn.fun`. Named pool paths use Chrome uTLS over TCP (ALPN `http/1.1`) and prove device possession in-band via a TLS 1.3 exporter signature (`EXPORTER-exit-device-v1`) with no client certificate on the wire. Legacy mTLS clients (`0.5.1`–`0.5.4`) remain accepted on the same listener. Unauthenticated requests receive neutral static HTML on `/` and `/index.html`, `robots.txt`, and `404` on private paths. |

At most two connection attempts race. A normal FREE cold start with more
than two choices starts its second attempt after 180 ms. Unknown paths
get two seconds, with a five-second retry after the other choices if the
first attempt timed out. A previous owner and learned slow links keep
five seconds from the outset. Other ordinary races use 300 ms and five
seconds. Low first-hop bandwidth estimates allow 1.2 s and 12 s. Socket
protection or binding failure aborts that attempt.

For each radio class, the app ranks signed paths by recent reliability
and setup time. A failed path moves behind fresh choices for ten minutes.
The first round spreads attempts across gateways and alternates available
transports. Ties use a stable per-device gateway order, independent of how
many ports each gateway has. On a busy gateway the app can wait up to
120 ms for a less loaded, already running contender on the same radio.
A recent success or package-update hint skips that wait. Load alone never
moves a live connection. A short offline interval can retain the previous
exit as a preference.

On a cold start, adding a radio keeps the first connection attempts alive.
The next free slot can try the new radio without waiting behind every path
on the first one. A removed radio still invalidates its race. A shared
two-slot limit covers overlapping socket opens during cancellation. After
immediate transport failures, the initial retry delay is capped at four
seconds for the first twenty seconds. Admission failures, longer outages
and active handoffs keep their normal backoff.

On an ordered WebSocket the client sends the full-size challenge and the
fixed DNS question in consecutive frames. The gateway handles them in
order. The client verifies both replies before activation and measures
the challenge RTT separately. This also applies to the inner WebSocket
through an HTTP/3 entry. A direct QUIC DATAGRAM path waits for the
challenge reply before sending DNS, since delivery order can change.

On a fast, silent route the normal demand timer allows 850 ms of quiet and
two 550 ms probes. Authenticated round trips increase this tolerance on
slower links. An inner TCP retransmission can advance the first check. It
cannot trigger a switch by itself. Ambiguous activation retries never train
the delay estimator. After a missed probe the client can begin one spare
handshake on the same network and gateway, only on an unconstrained link.
It counts against the two-attempt limit. Traffic waits in order during the
final check. A late good reply closes the spare. A confirmed loss allows
the normal race to claim it once.

Readers share up to 16 cleared packet buffers per client. The event loop
returns a buffer only after the current writes finish. A queued packet or
tracked DNS question owns a separate copy. WebSocket fragments are read
directly into the destination buffer, with one complete binary message per
packet and the same 1,280-byte limit.

On direct QUIC the client remembers the headers of up to four recent
TCP downloads. Four advancing segments of at least 900 bytes, less than
three seconds apart, qualify a connection. A new request acknowledging
that data within ten seconds can use the existing full-size check. Short
replies on other sockets, pure ACKs and data beyond a gap still reach
Android without canceling the deadline. A large packet on any flow, or
in-order data, FIN or a reset on the original connection clears the wait.
The extra check shares the 30-second sampling limit. Receiving a download
alone never schedules it. This heuristic does not cover every transfer,
including the first response on a new socket.

The normal interval between speculative attempts is one minute. If that
exact early connection becomes the authenticated secondary entry, a new
attempt is eligible from its first direct review after 20 seconds. This
helps keep a second Wi-Fi outage on Wi-Fi when the entry still works.
Unused attempts, failed activations and backups prepared during radio
migration leave the original interval intact. No timer starts a handshake
without demand.

For sustained degradation the client compares paths on the same radio and
exit at most once every two minutes. Two authenticated 1,280-byte replies
must each take at least 350 ms. Both measurements on the candidate must
be at least 150 ms faster and take at most half the shorter incumbent
time. The active connection continues serving traffic during the checks.
The client checks up to two direct alternatives followed by one approved
entry into the same exit. The checks run sequentially within one five-second
setup budget. Each takes at most its share of the remaining time. An early
failure leaves extra time for the rest. The first clear improvement ends
the comparison. Constrained links check just one direct alternative within
their normal twelve-second budget. Later checks rotate direct ports and
entry transports independently, skipping recently failed sessions. A
management timer alone never starts a comparison.

After an entry wins this comparison, application replies can prompt a
direct return check after two minutes. Both full-size replies from the
direct path must take at most half the original slow baseline, capped at
250 ms each. A failed return leaves traffic on the entry. This review
shares the two-minute comparison interval. Emergency failover retains
the shorter return delay described below.

After migration the initial timeout is provisional. The first unambiguous
authenticated reply on the new radio replaces that estimate. During a
one-way outage a delayed TCP segment may acknowledge only older data. The
client still delivers it to the TUN, but keeps checking the unanswered
payload until the acknowledgement advances or the path proves its health.
Only header signatures live in memory. Debug counters contain no endpoints,
sequence numbers or packet contents.

After both probes time out, a silent QUIC session gets up to 2.5 seconds
to validate a different radio while normal recovery proceeds. No more
application writes go to the interrupted route. The replacement path must
pass QUIC validation and an authenticated full-size check before the queue
can drain. A hard transport error, revocation or expiry closes this window.

The same bounded retention applies when the old network disappears before
Android reports the new one. A new callback cannot extend the retention
deadline. Direct HTTP/3 and the HTTP/3 stream through a second ingress can
both migrate. A failed migration can fall back to a newly authenticated
route. The client keeps at most two protected UDP sockets per connection.

After a confirmed loss, the first attempt can recover the same hub while
the second tries a different gateway, preferably on another transport.
For unacknowledged TCP payload with no pending DNS question the verified
reserve may wait for the previous hub until four seconds from the first
unanswered request. An explicit failure releases it immediately. New DNS
questions and TCP connection attempts do not have this preference. A
standby never carries application traffic before activation.

Switching between addresses that terminate on the **same running hub** can
preserve an inner TCP connection. A different gateway, a gateway restart
or a lost upstream TCP connection can require the application to reconnect.
Two hosts sharing a certificate do not magically share TCP state. The pilot
uses distinct server keys per independent exit. A fixed ingress can pass
the end-to-end TLS stream to the same hub without holding its private key.

## Keeping a running exit through a second ingress

The pilot can keep the same exit when the phone loses its direct path.
The separate [catalog ring](MESH.md) carries signed metadata only. User
traffic never enters the catalog service.

### Community gateways

The shared gateway supports an operator-provisioned peer set. Give each
node an independent peer client identity. The optional `-mesh` directory
contains `peer.crt` and `neighbors.json`. The credential directory supplies
`peer.key` alongside the gateway credentials. Configure one local signed
WebSocket ID and a fixed address, signed path ID and peer certificate
digest for each neighbor. The matching HTTP/3 path must be present.
See [MeshConfig](gateway/community_mesh.go) for the schema.

Over the existing TLS listeners, each gateway checks peer reachability
and a coarse load indicator. Each side validates a separate credential.
A neighbor must pass checks in both directions within 40 seconds. An
unavailable or withdrawn neighbor drops out of new offers. Recovery
can nominate up to two eligible entries. A phone can reach only the
original signed owner through an approved pair. Each device gets one
bridge per entry, with repeated enrollment checks. The exit owns the
only forwarding lease and the upstream sockets.

Optional registry backups are directional. Each trusted relay has a
single operator-set HTTPS destination. The requesting gateway still
verifies the registry certificate inside the authenticated peer stream.
Switching occurs only while opening a connection, before sending a
signed request. An active session can still expire if all registry
paths are unavailable.

There is no shared online-device quota. New admission checks the node's
renewal demand against its paced registry budget and checks Linux cgroup
memory and file descriptors. At 80 percent of either resource, admission
pauses for new devices. Existing owners can renew and change paths.
Actual capacity depends on traffic, available resources and the registry.

### Private single-device pairs

In the original field trials C owned the upstream connections and D was
the alternate ingress. For this pairing mode, use the following flags.

1. Configure the same `-continuity-pair` on both gateways. Its value has
   the form `c-wss-8443/d-wss-8443`. Both IDs must name distinct signed
   WebSocket endpoints under the same enrolled root. The first gateway
   advertises those IDs in an authenticated HTTP/3 or WebSocket response.
   The phone checks the first identity against its current exit.
   Optionally set `-continuity-h3 d-h3-8443` on both gateways. This
   third ID must identify an HTTP/3 path with the same signed name,
   certificate pin and port as the WebSocket entry. An ambiguous offer
   or a missing primary pair cannot authorize the additional transport.
2. On D only, set `-continuity-to` to the operator-approved public socket
   of C. Its port must match the first signed path. Validate both processes
   with `-check-directory` and their normal flags before starting them.
   The phone cannot provide a destination address. A change to C's IP
   requires updating this fixed operator setting even when direct clients
   have already learned the new address through DNS.
3. D accepts one authenticated connection for the pair on the listed
   port. The phone uses either a binary TLS WebSocket or one bidirectional
   [HTTP/3 extended CONNECT stream](https://www.rfc-editor.org/rfc/rfc9220.html)
   with the private protocol `exit-continuity-v1`. Both require the exact
   pair on `/continuity`. The latter runs on its own protected QUIC socket
   with no periodic keepalive. An inner TLS connection verifies C again, and C
   authenticates the device. D sees the connection metadata, byte counts
   and timing. It has neither the original exit key nor plaintext IP
   packets. The client permits only one additional hop.
4. An alternate ingress must pass the same packet-size, DNS and activation
   checks as a direct path. Changing or removing either signed endpoint
   invalidates the combined path. D rechecks its snapshot every 15 seconds
   and closes the stream by the original signed deadline or after two
   minutes without traffic, subject to the check interval.

An unacknowledged TCP write can start one extra handshake during the last
health check. It uses one of the two attempt slots. In emergency recovery
the entry has at most 1.5 seconds to prepare. The independent fallback
keeps its place and the four-second preference deadline still applies.
When the old network is usable, a planned handoff permits the normal
five-second setup on the new network. After a QUIC migration attempt,
the first two dial slots can check a direct TLS path and an HTTP/3
entry in parallel. The TLS entry remains eligible if HTTP/3 fails.
The old route continues serving traffic until activation.

On the failed radio the client tries a direct path and one alternate
entry, preferring a different outer transport. When a replacement radio
arrives during an active TCP recovery, direct QUIC migration runs alone
for up to 300 ms. A slow probe can overlap one entry handshake during
the following 300 ms. Successful migration cancels that attempt. If the
probe fails, the freed slot can check the second advertised entry
transport immediately. Both entries share the original four-second
deadline and each has a 1.5-second cap. The next free slot checks an
independent exit. These extra attempts are disabled on constrained links.
Switching entries on a borrowed cellular network preserves the original
Wi-Fi review time, 30 seconds from the first working cellular session.

On Android the usual reserve request after interruption of a recent
Wi-Fi transfer is due after 650 ms. At that instant the client can grant
one extra interval of up to 350 ms when the approved entry has already
accepted a mutually authenticated stream on that Wi-Fi network. The
interval is limited to the time remaining in the original 1.5 s entry
attempt. Silent paths, failed attempts, another radio and migration
backups do not qualify. Success cancels the queued request. Failure to
finish releases it without another extension. The exit still has to pass
its own TLS, packet-size, DNS and activation checks before it can carry
traffic.

If Android removes the old network first, the phone retains the checked
offer across a short callback gap. The preference expires four seconds
after the outstanding write or recent established TCP payload. A later
callback cannot extend it. A pending DNS query or a new connection does
not start this wait. After a handoff or a lost path, actual replies on
the second ingress can trigger a direct check after 20 seconds. Failed
checks rotate through the exit's signed transports and ports at intervals
of at least 90 seconds.
No timer wakes a radio solely to return to a direct path.

If the entry itself fails after a switch, the client can immediately
retry the last successful direct path on another eligible network.
This only reorders an exact path from the current signed catalog. A
changed key, a withdrawn route or a recent failure excludes this hint.

When the radio changes again while an HTTP/3 entry is carrying traffic,
the phone can move its outer QUIC connection. The inner TLS stream and
the entry-to-exit socket stay in place. If the old radio still works
and the target radio has a known direct path to this exit, the client
first allows that path up to 900 ms for verification. A constrained
network or a lost old radio skips this extra attempt. A TLS WebSocket
entry has no equivalent QUIC path to migrate.

The pair adds another network leg and TLS framing. Its benefit depends on
the original exit and its upstream sockets remaining alive. Independent
exit failover can restore new connections but cannot recover a terminated
TCP socket.

## DNS, traffic boundaries and privacy

The gateway uses gVisor netstack in userspace. No host TUN, kernel forwarding
or NAT is needed. It forwards IPv4 TCP and UDP. The only internal destinations
are the two virtual resolvers and a private echo diagnostic limited to 64 KiB
and 60 seconds. Local interfaces, private ranges, link-local and metadata
addresses, multicast and several abuse-prone ports are denied. IPv4 options,
fragments and oversized packets are rejected. Application IPv6 is blocked by
the Android configuration. The outer connection supports either IP family.

Both virtual resolvers accept TCP and UDP. [Cloudflare](https://developers.cloudflare.com/1.1.1.1/ip-addresses/)
and [Quad9](https://docs.quad9.net/services/) DoH use separate IPv4 and
IPv6 literals and verified TLS hostnames. Within a provider the second
address family starts after a failed TLS handshake or 250 ms of silence.
Only the winning TLS connection carries the query. A provider failure or
400 ms delay can start a request to the other provider. A valid NXDOMAIN
completes an ordinary application query. For the operator's catalog and
gateway names, an unusable or negative response triggers the other provider.
The DNS providers can see the queries sent to them. There is no plaintext
system DNS fallback. Outside the tunnel the discovery client requests only
the catalog and enrolled names using protected, network-bound DoH sockets.

The gateway does not log packet contents, DNS queries or client addresses.
The debug application records selected route IDs, phases, elapsed times,
control-byte counts and test outcomes. These counters exclude outer TLS,
QUIC, TCP and network headers. This experiment provides no independent
privacy audit or evidence about provider-side retention.

## Signed FREE server catalog

The release reads `_exit-community.nova-vpn.fun` and the private pilot reads
`_exit-free.nova-vpn.fun` as DNS TXT over
[DoH](https://www.rfc-editor.org/rfc/rfc8484.html). The website is
independent. Each signing authority publishes one complete record. Join
the [character strings within one TXT record](https://www.rfc-editor.org/rfc/rfc1035.html#section-3.3.14)
without adding spaces. Never concatenate records. Multiple authorities can
share the owner name. The device trusts only its previously installed root.

The compact ASCII format is `exit1|FREE|region|revision|expiry|server…|signature`.
Expiry is Unix time in seconds. Each server field contains an ID, exact
DNS name, SHA-256 digest of the DER leaf and one or two ports, separated
by commas. Digests and Ed25519 signatures use unpadded base64url. The
signature covers every byte before the final separator. Each port supports
both HTTP/3 and TLS WebSocket. The limits are 1,024 bytes and 16 paths.
No address, device identifier, account or private key belongs in the record.
The DNS data is public. Device enrollment and gateway authentication are
separate from catalog publication.

The client chooses the highest valid revision in one answer and rejects
conflicting snapshots at that revision. It checks the FREE tier, region,
expiry, revision floor and the exact installed digest at equal revision.
A public A or AAAA result supplies a dial address only. The TLS 1.3
handshake requires the signed leaf digest, precise SAN, certificate
validity, server usage and proof of the enrolled client key. A spoofed
address can disrupt service but cannot enroll a new gateway.

Name lookups are coalesced per network and family. Resolver connections
are reused for a short burst with a five-second idle timeout. Address TTLs
are bounded to 15–300 seconds, with a 20-second negative cache. The phone
keeps public addresses of previously authenticated gateways in private
no-backup storage, keyed by leaf digest. A recent hint can avoid a cold
lookup for two minutes. During DNS failure a hint younger than seven days
can be retried under the currently valid signature and the same TLS checks.
Changing the signed identity makes the old hint inapplicable.

Without an authenticated address hint, an Android network with global
IPv6 and a default IPv6 route gives the AAAA lookup a 120 ms head start.
An empty result starts A immediately. If AAAA is slow, the first usable
answer wins and the other lookup is canceled. Only DNS questions overlap
within that attempt. The two-connection limit and TLS checks still apply.
After a dial failure the next attempt prefers the other address family.
If both have failed recently, the older failure is retried first. A failed
positive address is refreshed once and, if it keeps failing, its new cache
entry lasts at most another minute. Negative responses retain their short TTL.

When TXT fails, or confirms a snapshot within six hours of expiry, the
client can read `/directory` on a pinned gateway over HTTP/3 or HTTPS.
It prefers the active path and limits concurrent requests to two. Normal
checks support ETags. An explicit mirror check requests the complete body
from the selected endpoint and verifies it again. A new signed snapshot
can replace a legacy literal profile without reopening an authenticated
socket if the exact certificate, name, port and protocol still match.
If both DoH providers and all known addresses are unreachable, a client
with no usable cache cannot discover a new address.
