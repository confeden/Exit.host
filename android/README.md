# Exit.host for Android

The application uses Android [VpnService](https://developer.android.com/develop/connectivity/vpn)
and a Go transport library. The normal connection covers the device with
explicit application exceptions. Android requires VPN consent and can
replace another VPN. No root access is required. The app offers only FREE.
The release package `host.exit` signs in through the [Telegram account
service](../access/). The separate debug package `host.exit.pilot` also
supports a private USB enrollment. See the [gateway policy](../pilot/FREE.md).

Home shows the Exit.host mark, account badge, connection state, one primary action and
**Настройки** at the bottom. The closed mark spins once every two seconds
while checking access, connecting or recovering. It stays empty until
activation. The rim then stops in place and opens into a moving star field
with two outer orbits. A failed check returns the empty mark to rest.
The moving layer targets 30 fps throughout the flight.
On Android 7+ it uses a separate 360 × 360 transparent surface. Android 6
and devices without a working surface use a regular View. Hidden, parked
and power-saving states have no continuous animation. The app also respects
disabled system animations.

On a normal return from Telegram, **Да, это я** confirms the displayed
account. Active access returns directly to Home. An account switch or
replacement of an existing device still needs explicit confirmation.
If the group claim is pending, the app checks it on return. Tap **FREE**
on Home to manage devices or view the future PAID option.

## Settings

The first row opens the system battery controls for Exit.host only after
a tap. HyperOS can expose a separate activity control even when Android
reports that battery optimization is active. The app checks for the system
handler and explains which setting to choose. It never infers the vendor
setting from the Android allowlist, device brand, or a previous tap.
On Android One and stock Android, returning from the system screen refreshes
the allowlist status. The user can leave all system defaults in place.

The fixed footer opens [Благодарности](https://nova.gratis/donate/) and
the [Telegram discussion](https://t.me/nova_txt/573734). No network request
is made for these links until the user selects one.

### Direct applications

Below battery settings, select which installed applications connect directly.
**Готовые исключения** starts enabled and uses the exact 132-package union
of `BANKING` and `OTHER` in Nova Android's `RussianDirectApps.kt`.
The four explicit exclusions are absent. A unit test pins the sorted
package digest. Package names are case-sensitive for routing. Shared Android
UIDs move as one group. An override survives replacement and reinstallation.
Turning off the preset keeps independent manual selections.

The normal view contains user apps. **Системные** selects system apps only,
including updated system packages. Case-insensitive search matches the local
label, package name, signing organization when available, and offline
publisher synonyms. Android provides no universal store publisher field.
Signer metadata and search synonyms are discovery hints only.

The inventory runs on a background-priority thread. On the first load,
installed IDs and UIDs are ready for routing before label and signer work
finishes. Private no-backup storage holds the atomic index. Icons load for
visible rows on a separate low-priority worker with a 4 MiB memory limit.
On API 26+ the [package change counter](https://developer.android.com/reference/android/content/pm/PackageManager#getChangedPackages(int))
is valid only within a boot. A reboot or an older Android version requires
an inventory comparison. An unchanged row keeps its cached metadata.
Locale changes refresh labels. Package events handle live installations.
No polling timer or remote app inventory service is used.

Android requires a replacement interface for [per-app list changes](https://developer.android.com/develop/connectivity/vpn#per-app).
With an active VPN, switching rows saves each preference immediately and
applies the final set once when leaving settings. Returning to the original
set causes no interface change. A new install still uses the active rules
while editing. The same service and Go transport own the replacement,
but Android can terminate open app sockets when it changes the VPN network.
New connections then use the updated routes.

The manifest requests broad package visibility to include non-launchable
and system apps. Inventory data stays on the device. Review [Google Play's
visibility rules](https://support.google.com/googleplay/android-developer/answer/10158779?hl=en)
before any public submission.

The [test report](../pilot/TESTING.md) distinguishes handset results,
on-device simulated losses and historical lab checks.

## App updates

Install the first version with in-app updates from the
[Android download](https://exit.host/android) or [GitHub Releases](https://github.com/confeden/Exit.host/releases/latest).
Use 0.5.1 or later. Some Android versions do not return APK signing details
to the updater in 0.5.0. If affected, install the current APK over it once.
**Обновить приложение** appears on Home when a newer signed
release is available. If notifications are enabled, a quiet notification
can also start the update. Only a tap starts the APK download.

One persisted, network-constrained Android job requests a check every
three hours. Opening Home can catch up on a missed check. From 0.5.2,
if a scheduled attempt failed or was interrupted and the last success
is stale, Home can retry immediately with the other primary source.
Further opens share the usual 15-minute retry delay. Android can delay
jobs during sleep, after a force stop or under manufacturer restrictions.
There is no exact alarm, permanent update service or hard delivery deadline.
The release asset and Nova catalog alternate as the first source. The
GitHub API is the last fallback. A check sends no account or app inventory.

The installed signing certificate verifies a copy of the same signed
record in each source. It binds the package, version code, version name,
length and SHA-256 digest. The app builds download URLs locally and accepts
only HTTPS redirects to known distribution hosts. It can resume a partial
transfer from the other source. Before handing the APK to Android it checks
the whole file, a higher version code, the package and its signer.
Android may ask the user to allow installs from Exit.host or confirm the
installation. Replacing the app interrupts a running connection. The app
can resume once after an in-app update to the expected version within 15
minutes, if the connection was running and permission is still available.
A manual stop or revocation cancels the request. The previous exit can
only reorder existing entries in the verified directory. During startup
the service reports the selected physical network to Android as soon as it
is available. A package replacement can still interrupt existing sockets.

## Catalog and recovery

The release includes a public verification key and an initial signed
directory. A valid FREE binding is still required by the server.
The app supports a [signed DNS catalog](../pilot/README.md#signed-free-server-catalog)
and older signed JSON profiles. Discovery and verified server mirrors run
internally. The app never presents a server list, transport selector or
profile details in its normal UI. No update may replace a pinned trust
root or move the stored revision backwards.

The service checks while active, normally every six hours or halfway to
expiry if sooner, with a one-minute minimum delay. Failed background
checks normally retry after 15 minutes. Persistent recovery can trigger
an earlier check at most once per minute. Handler callbacks do not wake
a sleeping phone. A failed check cannot extend validity. After expiry
the separately enrolled root can verify a higher DNS revision. The phone
also stores bounded address hints for previously authenticated gateways
under its own no-backup directory. They never bypass certificate checks.

FREE remembers successful port and transport combinations separately for
Wi-Fi, cellular and other connections. The bounded history stays in the
same private no-backup directory. It contains hashed signed endpoint keys,
timestamps, setup times and reliability scores. Network handles, Wi-Fi
names and browsing destinations are excluded. Entries expire after seven
days and are filtered against the verified directory on reload. Only a
completed activation counts as a success. Canceled attempts do not count
against a route. The signed catalog remains the source of allowed paths.
