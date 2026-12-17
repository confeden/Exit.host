package host.exit.pilot

// Inputs are for eligible, non-VPN networks only. A successful tunnel is
// direct evidence that this Wi-Fi can reach our gateway. Android's unrelated
// validation check can change during handoff without any loss of service.
internal object NetworkPolicy {
    const val FIRST_WIFI_REVIEW_MS = 30000L
    // Cover a 5 s attempt already running on Wi-Fi, a 12 s constrained
    // radio attempt and its 3.5 s activation. Never renew on a callback.
    const val FIRST_CONNECTION_MS = 22000L

    // Android 7 through 9 support always-on but do not expose its state
    // to the service. Keep the existing guard on those releases.
    fun prepareBeforeRouting(manual: Boolean, sdk: Int, alwaysOn: Boolean, lockdown: Boolean) =
        manual && sdk !in 24..28 && !alwaysOn && !lockdown

    fun rank(wifi: Boolean, cellular: Boolean, validated: Boolean, unmetered: Boolean,
             selected: Boolean, trial: Boolean, reserve: Boolean): Int =
        (if (trial) 16 else 0) +
            (if (reserve && cellular) 8 else 0) +
            (if (validated || (wifi && selected)) 4 else 0) +
            (if (unmetered) 2 else 0) +
            (if (wifi) 1 else 0)

    fun delayMs(interruptedWifi: Boolean, demandAgeMs: Long): Long =
        if (interruptedWifi && demandAgeMs in 0L until 5000L) 650L else 1800L

    // At most one extra interval for an authenticated entry. A silent
    // Wi-Fi path still gets the original 650 ms reserve timer.
    fun entryWaitMs(remainingMs: Long): Long = remainingMs.coerceIn(0L, 350L)

    // Changing ingress on the same borrowed radio must not buy another
    // full interval of cellular use. Preserve the original review time.
    fun reviewDelayMs(now: Long, deadline: Long): Long =
        (deadline - now).coerceIn(0L, 60000L)
}

// Keep failed cellular requests a minute apart. Once a borrowed radio has
// actually carried the authenticated tunnel, the first scheduled Wi-Fi
// return must not leave the connection without a usable reserve.
internal class ReserveBudget {
    private var earliest = 0L

    fun requested(now: Long) {
        earliest = now + 60000L
    }

    fun confirmed(now: Long) {
        earliest = minOf(earliest, now + NetworkPolicy.FIRST_WIFI_REVIEW_MS)
    }

    fun delayMs(now: Long, interruptedWifi: Boolean, demandAgeMs: Long): Long =
        maxOf(NetworkPolicy.delayMs(interruptedWifi, demandAgeMs), earliest - now)
}
