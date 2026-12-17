# Community pilot verification

## Community pilot on 17 December 2026

The signed directory and its five mirrors agreed on five independent
gateways with eight listening endpoints and 16 transport choices. All
five services reported four mutually verified neighbors. In separate
field tests a test client lost its direct path, reached the same exit
through another gateway and returned to the direct path. The second test
used an HTTP/3 entry to a WebSocket exit. Each verified eight HTTPS
responses on one upstream socket across a lease renewal and both
transitions. No queued packets were dropped. Losing the exit process
itself would also lose its upstream state.

On a Mi A1 running Android 9, the 0.5.4 debug build used its real Android
network binding and native library with temporary enrollment on Wi-Fi.
Activation took 4,801 ms cold and 451 ms after recreating the engine
and restoring both address and route history. The same signed path won
twice. This single pair of measurements excludes Android interface setup.
The test did not change the default route or install a production update.
The device also passed the screen, animation and update schedule tests.

A loopback load test used a separate gateway process pinned to one CPU,
a local registry fixture and an in-memory final hop. All 64 concurrent
sessions renewed and released. The clients verified 2,176 short exchanges,
256 DNS answers and 160 MiB of bulk traffic on 64 flows. The gateway's
peak resident set was 106.16 MiB. Draining the 64 leases took 14.165 s.
This exercise does not predict Internet throughput or total pool capacity.

With 5,000 synthetic device identities and no prior successes, the five
first-choice counts ranged from 982 to 1,027. Each first round visited
all five gateways. A simulated ordinary single-radio start reached a
four-second path on a full retry with 15 silent alternatives and still
had time for activation within the 22-second manual start window.
These are controlled tests. Actual distribution depends on reachability,
client versions, connection history and ongoing sessions.

## Community pilot on 14 December 2026

The separate Android release was installed and opened on a Mi A1 running
Android 9. The package matched the published APK byte for byte. The phone
resolved a verified return link to the release. A link with no receipt
could not finish sign-in. The debug test package no longer competes for
that link. The debug UI suite exercised the two plan cards, return to Home,
orientation changes, 13 user apps, 171 system apps and uppercase search.
This did not involve signing in to a personal Telegram account.

Eleven account tests covered unique claims, replay protection, cross-device
return links, concurrent replacements, account switching, renewal and a
shared pool. Seven independent accounts each held five device keys at the
same time. A re-login reused the same slot. Two gateway identities with
twenty total live devices rejected an additional one. A stale release did
not make room for another device. The storefront's 185 tests also passed.

The Go race suite exercised separate virtual stacks, both transport types,
revocation, expiry, loss, handoff and concurrent heavy transfers. Production
trials used temporary non-customer identities. With both servers in the
signed directory a home link chose a working fallback, verified DNS and a
mirror, then read six identical 24,789-byte responses on one TLS socket
across a lease renewal. Individual datagram paths failed on that line.
All four server/port combinations in that family passed from a second
network, each with two HTTPS responses. This does not identify a cause for
the difference or demonstrate seamless TCP migration between independent
exits.

## Release checks on 15 December 2026

The Mi A1 on Android 9 received a quiet notification and an in-app
offer after a manually triggered check. The owner granted Android's
per-source permission and confirmed the update from a signed release
candidate to 0.5.1. Android identified Exit.host as the installer. The
installed package matched the published APK, the cached copy was removed
and one periodic check remained. No active tunnel was replaced in this test.
The SHA-256 digest matched GitHub and both Nova stores. The three sources
also returned the same final 4096 bytes in response to a range request.

In a separate timing check the system scheduled a three-hour period.
Android deferred execution in standby. The next successful background
check came 4 hours 34 minutes after the last successful foreground check.
Android recorded 0.42 seconds of job runtime. The app's Wi-Fi counters
increased by 9957 bytes in both directions combined over the observation.
The screen was briefly awakened during the interval. This is a single
device observation and cannot establish a battery cost or delivery bound.

On the next interval with 0.5.1 the screen was briefly awakened again.
After eight hours the job was still waiting in deep idle. At 8 h 8 min
58 s Android started it in a maintenance window, then stopped it 365 ms
later because its constraints were no longer met. No successful check
was recorded. The app's Wi-Fi totals increased by 15977 bytes. Opening
Home nine minutes later left the attempt time and byte counters unchanged.
After the 15-minute retry delay, a second foreground visit coincided with
a successful job. The successful checks were 8 h 24 min 54 s apart.
The scheduler's requested interval is not a delivery guarantee.

For 0.5.2 a regression test reproduced the missed foreground check with
the previous scheduling policy. After the change, Home can try the other
primary source once when a scheduled attempt failed and the last success
is stale. The Mi A1 debug test exercised the real preference writes with
a synthetic clock. It verified the source change, suppression of repeated
opens and normal backoff without modifying the release job. The 22 JVM
tests, debug and release lint, screen checks and signature checks against
the three existing 0.5.1 feeds passed. This does not change when Android
allows a sleeping phone to use the network.

Local gateway tests simulate lost acknowledgements, explicit denials,
expiring reservations and a registry outage. They bound the release
retry to a single additional attempt. The registry test recreates a
device reservation before the delayed release and verifies that the new
reservation can still renew.

## Private Android 0.5.3 update and UI checks

A Pixel 10a on Android 17 started with the signed 0.5.2 release. Two
private installers supplied a local, signed APK to the in-app installer.
Each installer was first installed over USB with data preserved, then
connected on Wi-Fi. The timed step began when Android stopped that
installer for package replacement. Neither step needed a manual reconnect.
The second installer wrote the same reconnect fields as 0.5.2.

| Private update | New default VPN | DNS lookup complete | HTTPS 200 with body |
|---|---:|---:|---:|
| rc1 to rc2, previous exit recorded | 579 ms | 1,168 ms | 1,679 ms |
| rc3 to rc4, no previous exit recorded | 637 ms | 1,361 ms | 1,911 ms |

The separate RouteCheck UID waited for a new VPN before sending traffic.
It checked the DNS pair, system resolution, TCP and HTTPS on the default
network. The physical Wi-Fi network stayed the same in both runs. These
two observations exclude download time and do not test existing sockets
or rule out a brief direct route while Android replaces the app. A local
test reproduced a cold activation retry on two ports of the wrong gateway.
It passed 100 race-enabled runs after preferring an independent gateway
on the first rejected activation. The cause of the original field incident
could not be isolated from the phone's logs alone.

On the Mi A1, a second Home instance stopped receiving connection updates
after the older instance stopped. The same test passed after each instance
removed only its own observer. Ten offline account scenarios used synthetic
responses, including returning from the group, rotation, explicit device
replacement and cancellation. No personal Telegram login was used.

The compositor reported 29.91 fps in five Mi A1 samples over 50 seconds
and 29.98–29.99 fps in three Pixel samples. The Mi A1 debug process used
5,049 ms of CPU during 30,001 ms of simulated online animation and less
than one measurable millisecond in 12 seconds off screen. This measures
rendering cost in the test process, with no live tunnel or battery estimate.

## Shared admission and concurrent transfers

The earlier registry admitted forty simultaneous devices across the pool.
Five linked devices per account remain independent of admission. In an
isolated database, two issuers submitted 49 competing requests. Forty
were admitted and nine were refused. Renewal, repeated release, expiry
and reuse of a returned slot passed. All twelve access tests and 187
storefront tests passed. In a 20-minute production observation the pool
had 20 to 24 occupied slots. In 113 of 121 snapshots it exceeded the old
limit of twenty. No synthetic accounts were used to fill the live pool.

The Go race suite passed. A separate Linux loopback test kept forty
independent client stacks connected over a mixture of both transports.
Each client verified eight parallel downloads totalling 20 MiB, 34 small
TCP exchanges on a persistent connection and four synthetic DNS replies.
Two runs each verified 800 MiB, 1360 exchanges, 160 DNS answers and all
forty renewals and releases. An in-memory pipe replaced each origin.
Neither run lost packets at the measured virtual interfaces. Inner TCP
retransmissions still occurred. These are local results with a simulated
registry, not measurements of mobile or public server throughput.

We also ran the gateway in a separate process pinned to one CPU. An
initial mixed run with 40 clients and 320 parallel downloads reached
100% of that CPU. One client's batch was 4384 bytes short at the
60-second deadline. All forty leases still renewed and were released.
Four subsequent runs of the same load with extra counters passed, two
mixed and one per transport. Peak process RSS ranged from 233 to 235 MiB.
Three of the four runs recorded drops at the gateway's virtual interface.
Forty available places do not imply that forty simultaneous heavy users
will have the same performance as a lightly loaded pool.

With the same CPU allocation, we kept all forty clients connected.
Eight clients started eight downloads each. All three runs
(mixed and one per transport) verified 160 MiB each, 1360 short exchanges,
160 DNS responses and forty renewals and releases. During transfers and
keepalives the gateway averaged 11–14% of one CPU with one-second peaks
near 93%. Its peak RSS was 83–110 MiB. The 95th percentile of short
exchange times ranged from 1.13 to 5.23 ms on loopback.

In the shutdown fixture forty simultaneous releases previously started
at once. A second test reproduced shutdown returning before a detached
release finished. With request pacing, the forty releases completed in
8.1 seconds with at most eight requests outstanding and a simulated
100 ms response time. The outage fixture checked bounded shutdown. The
test clock also covered simultaneous renewal and cancellation in the queue.
