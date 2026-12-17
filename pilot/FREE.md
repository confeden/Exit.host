# FREE access and gateway policy

## Access and capacity

[Account activation](../access/) is permanent and recoverable through the
same Telegram account. The number of accounts is unrestricted. A person
can link five devices and must explicitly choose a device to replace
before adding a sixth. All five may connect simultaneously. The registry
has no pool-wide device ceiling. A gateway can still be busy. Sign-in and
preflight do not acquire a forwarding lease. PAID is not on sale.

Each community gateway allocates a separate [hub and forwarding
stack](gateway/community.go) for each admitted device. A valid lease is
required before handling application data. The old private operator-paired
gateway still has only one stack per process. Both shipping constructors
use the [FREE policy](gateway/free.go). Only a local benchmark can omit it.

The [gateway](gateway/community.go) shares its registry request budget
across devices. A short burst can start immediately. A larger set of
renewals or releases is spread out before signing. An orderly shutdown
waits for releases already in progress, including those for devices
removed from the active map. If the registry is unreachable, outstanding
reservations still expire. Restarting a gateway can interrupt open sockets.

## Sustained transfers

The implementation measures bytes without decrypting an application
stream. It estimates sustained use and cannot tell the exact size of a
file, separate every request on a multiplexed connection, or reliably
recognize a particular video site.

Each device has a bounded packet queue. Its [active TCP downloads](gateway/send_window.go)
share a send window. A socket joins after 64 KiB of downstream data.
The byte count starts over after a second of inactivity.
The window is recalculated from recent writes without a timer per socket.
An idle download gives up its share on the next sweep. This controls
how much data can accumulate before transmission. The sustained-use
policy below accounts for bytes separately.

| Resource | Enforced behavior |
|---|---|
| Small requests | Upload and download accounting are separate. A short new request gets priority even if another flow to the same address is already busy. |
| Large and segmented transfers | Sustained bytes above approximately 10 MiB use a shared device budget. Flow and destination windows reset after 15 seconds of inactivity. An uninterrupted stream retains its own window even if an aggregate entry is evicted. |
| Concurrent use | Concurrent heavy TCP and UDP flows at one running exit share a [token bucket](https://pkg.go.dev/golang.org/x/time/rate#Limiter). A transport change on that exit retains its state. An independent exit or process restart begins with new counters. |
| State | Each direction has 128 bounded, keyed hash entries in memory. Different origins may evict each other's aggregate state. No file names, URLs, persistent destination histories or app names are needed. |
| Control path | Authenticated tunnel maintenance, internal DNS and the bounded diagnostic echo are separate. Outer framing and retransmission costs are additional. |

## Recognizable peer traffic

The pilot denies public destination ports 6881–6889, 6969 and 51413.
These defaults can affect unrelated software on the same ports. It also
rejects recognizable [peer handshakes and visible tracker requests](https://www.bittorrent.org/beps/bep_0003.html),
[UDP tracker setup](https://www.bittorrent.org/beps/bep_0015.html),
[common DHT queries](https://www.bittorrent.org/beps/bep_0005.html)
and a clear peer greeting in a [uTP data packet](https://www.bittorrent.org/beps/bep_0029.html).
The stream check tracks how many initial greeting bytes matched. An
incomplete prefix can pass before the final matching chunk is rejected.
The HTTP check sees only an identifiable request in the first chunk.
There is no TLS interception, packet capture or payload logging in the rule.
Encrypted or otherwise unrecognizable P2P can pass under the common limit.
Do not promise a complete torrent ban, service-specific throttling or a
separate unrestricted web channel.

The [tests](gateway/free_test.go) cover fragmented messages, benign input,
flow cleanup, burst credit, cancellation and mixed traffic. Two simultaneous
inner TCP downloads also cross each real encrypted transport using a local
origin. The [field report](TESTING.md) separates historical lab and handset results.
