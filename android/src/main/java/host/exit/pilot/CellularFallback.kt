package host.exit.pilot

import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.Handler
import android.os.SystemClock
import android.telephony.TelephonyManager
import android.util.Log

// Do not hold a cellular request on a Wi-Fi-only box or a phone without
// an active SIM. No device identifier or subscriber permission is needed.
internal fun Context.hasCellularData(): Boolean {
    val feature = if (Build.VERSION.SDK_INT >= 33) PackageManager.FEATURE_TELEPHONY_SUBSCRIPTION
        else PackageManager.FEATURE_TELEPHONY
    if (!packageManager.hasSystemFeature(feature)) return false
    val phone = getSystemService(TelephonyManager::class.java) ?: return false
    return try {
        if (Build.VERSION.SDK_INT < 26) phone.simState == TelephonyManager.SIM_STATE_READY
        else {
            @Suppress("DEPRECATION")
            val count = if (Build.VERSION.SDK_INT >= 30) phone.activeModemCount else phone.phoneCount
            (0 until count).any { phone.getSimState(it) == TelephonyManager.SIM_STATE_READY }
        }
    } catch (e: RuntimeException) {
        Log.w("ExitPilot", "SIM state unavailable: ${e.javaClass.simpleName}")
        false
    }
}

// All state lives on the service's network thread. The OS may keep an LTE
// network visible but unavailable to normal apps while Wi-Fi is preferred.
internal class CellularFallback(
    private val cm: ConnectivityManager,
    private val worker: Handler,
    private val networks: Map<Network, NetworkCapabilities>,
    private val cellularAvailable: () -> Boolean,
    private val demandAge: () -> Long,
    private val pendingEntryMs: () -> Long,
    private val park: () -> Unit,
    private val choose: () -> Unit
) {
    private var state = ViewState()
    private var request: ConnectivityManager.NetworkCallback? = null
    private val budget = ReserveBudget()
    private var retryWifi = NetworkPolicy.FIRST_WIFI_REVIEW_MS
    private var nextWifi = 0L
    private var trial = false
    private var armed = false
    var preferred = false
        private set

    private fun hasWifi() = networks.values.any { it.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) }
    private fun onMobile() = networks.entries.any { (n, caps) ->
        n.networkHandle == state.handle && caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
    }

    private val activate = Runnable {
        armed = false
        if (Build.VERSION.SDK_INT >= 28 && !trial && request == null && hasWifi() &&
            state.phase in listOf("connecting", "waiting") && demandAge() < 20000L && cellularAvailable()) {
            val spec = NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            val callback = object : ConnectivityManager.NetworkCallback() {}
            budget.requested(SystemClock.elapsedRealtime())
            try {
                cm.requestNetwork(spec, callback)
                request = callback
                preferred = true
                worker.postDelayed(review, 25000)
                choose()
            } catch (e: RuntimeException) {
                Log.w("ExitPilot", "Cellular reserve unavailable: ${e.javaClass.simpleName}")
            }
        }
    }

    // Ask once, just before waking the radio. Post the final activation
    // directly so a stream of progress notifications cannot renew the wait.
    private val finishEntry = Runnable {
        val remaining = if (state.phase == "connecting" && !trial && hasWifi())
            NetworkPolicy.entryWaitMs(pendingEntryMs()) else 0L
        if (remaining > 0L && worker.postDelayed(activate, remaining)) {
            if (state.scoped) Log.i("ExitTrial", "cellular_wait_ms=$remaining entry_authenticated=true")
        } else {
            activate.run()
        }
    }

    private fun disarm() {
        armed = false
        worker.removeCallbacks(activate)
        worker.removeCallbacks(finishEntry)
    }

    private val review: Runnable = object : Runnable {
        override fun run() {
            if (request == null) return
            if (hasWifi() && onMobile() && !trial && demandAge() >= 60000L) {
                // Park first. Releasing the radio first would start an
                // unnecessary handover to the previously failed Wi-Fi.
                park()
                worker.postDelayed(this, 5000L)
            } else if (!hasWifi() || !onMobile()) {
                release()
                choose()
            } else if (trial || demandAge() > 15000L || state.phase != "online" ||
                SystemClock.elapsedRealtime() < nextWifi) {
                worker.postDelayed(this, (61000L - demandAge()).coerceIn(2000L, 30000L))
            } else {
                // Try Wi-Fi without discarding the authenticated mobile path.
                // A failed attempt leaves mobile selected and doubles the delay.
                preferred = false
                retryWifi = (retryWifi * 2).coerceAtMost(300000L)
                nextWifi = SystemClock.elapsedRealtime() + retryWifi
                choose()
                worker.postDelayed(this, 30000L)
            }
        }
    }

    fun setTrial(active: Boolean) {
        trial = active
    }

    fun update(next: ViewState) {
        val interruptedWifi = state.phase in listOf("online", "handover") && networks.any { (n, caps) ->
            n.networkHandle == state.handle && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
        }
        state = next
        if (next.phase == "connecting" || next.phase == "waiting") {
            if (!armed && !trial && request == null && hasWifi() && cellularAvailable()) {
                // Schedule the first eligible instant. A one-shot callback
                // fired during the cooldown must not lose the request.
                val delay = budget.delayMs(SystemClock.elapsedRealtime(), interruptedWifi, demandAge())
                armed = worker.postDelayed(if (interruptedWifi) finishEntry else activate, delay)
            }
            return
        }
        disarm()
        if (request == null) return
        if (next.phase == "online" && onMobile()) {
            val now = SystemClock.elapsedRealtime()
            budget.confirmed(now)
            preferred = true
            if (nextWifi == 0L) nextWifi = now + retryWifi
            worker.removeCallbacks(review)
            worker.postDelayed(review, NetworkPolicy.reviewDelayMs(now, nextWifi))
            choose()
        } else if (next.phase != "handover") {
            release()
            choose()
        }
    }

    fun release() {
        disarm()
        worker.removeCallbacks(review)
        preferred = false
        retryWifi = NetworkPolicy.FIRST_WIFI_REVIEW_MS
        nextWifi = 0L
        request?.let {
            try { cm.unregisterNetworkCallback(it) }
            catch (e: IllegalArgumentException) { Log.w("ExitPilot", "Cellular request already released") }
        }
        request = null
    }
}
