# Exit.host account service

The Android release, the group bot and the shop bot share the existing
storefront's numeric Telegram identity. A username is a display hint and
may change. The storefront catalog does not list FREE, and activating it
never creates an order. Exit.host PAID is reserved for a future, separate
product. Existing AI Unlocker orders do not enable Exit.host.

## What the user can do

- Claim permanent FREE from the [pinned invitation](https://t.me/nova_txt/573734/732301).
  It shows a count of distinct activations. The personal reply is visible
  only to the person who pressed the button.
- Start from the [Android app](https://exit.host/android) instead. Sign
  in through the storefront bot, confirm the account on the phone and
  open the invitation if that Telegram account has no entitlement yet.
- Use the same Telegram account after reinstalling. Up to five devices can
  be linked. At capacity, choose an old device and confirm replacement.
  An already linked phone reuses its slot.

## Server boundaries

Component | Trust boundary
--- | ---
[Group adapter](exit_room.py) | A member clicks the original message in the configured forum topic. The bot checks membership, signs the exact origin and actor, then batches counter edits. A forwarded message is insufficient.
[Storefront adapter](exit_store.py) | Only a verified private Telegram start event can identify the account. The public HTTP routes accept small signed envelopes, without browser cookies or a customer-supplied Telegram ID.
[Account registry](exit_accounts.py) | Uses the existing storefront transaction and user lookup. Claims are idempotent and have no expiry. Roster changes, one-time confirmation and lease operations use serialized writes.
[Android client](../android/src/main/java/host/exit/pilot/AccessApi.kt) | The phone signs with AndroidKeyStore and keeps a random verifier locally. Only the original device can finish the request.
[Community gateway](../pilot/gateway/community.go) | Separate virtual stack, DNS sockets, flow state and transfer budget per device. The gateway receives no Telegram identity, usernames or orders.

The start request expires in ten minutes. The bot returns an HTTPS
[App Link](https://developer.android.com/training/app-links) with a
single-use receipt in the URL fragment. [The fallback page](open.html)
removes the fragment from browser history and targets only the release
package. The web server never needs the fragment. No secret is put on the
clipboard. Confirming a changed roster requires fresh sign-in. Account
recovery still depends on control of the Telegram account.

There is **no account-count or pool-wide online ceiling**. Each account
can link five devices and use all five at once. A device has one active
owner at a time. Gateways can decline new work under resource pressure.
Preflight does not reserve a place. A lease is obtained
on activation and renewed while the device is online. A stale release
cannot remove a later lease. Normal disconnects release after a short
grace period. The gateway retries a temporary release failure once if
enough time remains. Each request is signed separately and names the
original reservation. A registry outage can still delay reconnection
until the lease expires, up to 90 seconds. A device removal takes effect on the
next authorization check or lease expiry.

The registry stores the Telegram account ID, claim time, bound public-key
digests, device labels, opaque handles and link dates. Sign-in transactions,
replay data and leases have short validity windows and are pruned on
subsequent requests. Installed app inventory and routing preferences remain
local. The existing storefront separately manages the Telegram profile and
its own customer records. This is a description of the implementation, not
an independent audit or a promise about third-party retention.

## Review and verification

The public source includes the Exit.host adapters. The separate storefront,
group administration code, service credentials, private signing keys, data
and deployment configuration are excluded. The deployed Android App Links
file pins only the release certificate. Never add a development certificate
to the public domain.

The registry tests use an in-memory SQLite adapter with a serialized
transaction. The optional integration suite needs the linked storefront
checkout, its test dependencies and a temporary database. All Telegram
events in these tests are synthetic. The test suite sends no messages.
The [gateway tests](../pilot/gateway/community_test.go) cover isolation,
unknown keys, revocation and bounded behavior during a registry outage.
