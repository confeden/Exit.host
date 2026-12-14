# Exit.host

[Download for Android](https://exit.host/android) · [Nova downloads](https://nova.gratis/download/#exit-host) · [Get FREE in Nova](https://t.me/nova_txt/573734/732301) · [Discussion](https://t.me/nova_txt/573734)

Exit.host is an Android connectivity app in public testing. FREE stays
with your Telegram account and supports up to five linked devices.
Reinstalling the app does not cancel your access. Sign in again with
the same Telegram account and choose which phone to replace if needed.
Paid subscriptions are not on sale.

One Android package supports ARM64 and ARMv7. Android 6 is the minimum
declared version. Device and TV firmware compatibility varies. The app
can keep selected applications on their usual connection. The app list
and routing preferences stay on the device.

Install 0.5.0 or later over an older copy once. Future releases appear
on the home screen as **Обновить приложение**. Downloads start only on a
tap. Android may ask for installation permission or confirmation.
See [how updates are checked](android/README.md#app-updates) and the
[latest release](https://github.com/confeden/Exit.host/releases/latest).

## Source review

| Area | Contents |
| --- | --- |
| [Android](android/) | User interface, device identity, per-app routing and connection lifecycle |
| [Accounts](access/) | Group activation, private confirmation, device management and admission |
| [Network core](pilot/) | Connection recovery, signed server directory, gateways and tests |

This repository contains the Exit.host implementation for inspection.
Deployment credentials, private keys, live data and unrelated products are
excluded. The service is in testing. Availability and connection continuity
depend on the user's network and on the active server.

The [Exit.host Source Review License](LICENSE) permits viewing and private
analysis. It reserves modification, distribution, reuse and AI training
for prior written permission, subject to existing rights and platform
terms. Third-party components retain their own licenses. See the bundled
[notices](android/src/main/assets/ThirdPartyNotices.txt) and
[Manrope license](android/src/main/assets/Manrope-OFL.txt).
