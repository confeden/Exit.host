# Community pilot verification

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

Local gateway tests simulate lost acknowledgements, explicit denials,
expiring reservations and a registry outage. They bound the release
retry to a single additional attempt. The registry test recreates a
device reservation before the delayed release and verifies that the new
reservation can still renew.
