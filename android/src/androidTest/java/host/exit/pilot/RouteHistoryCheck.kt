package host.exit.pilot

import android.content.Context
import android.content.ContextWrapper
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Bundle
import android.os.SystemClock
import host.exit.core.mobile.Mobile
import java.io.File
import java.util.UUID
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import org.json.JSONObject

// Explicit, temporary enrollment of the debug key only. Exercise the
// production JNI bridge without creating a VPN or changing a saved profile.
internal fun checkRouteHistory(app: Context, result: Bundle) {
    val directory = File(app.cacheDir, "route-check-" + UUID.randomUUID())
    check(directory.mkdir())
    val scratch = object : ContextWrapper(app) {
        override fun getNoBackupFilesDir() = directory
    }
    try {
        val root = app.assets.open("community.pub").use { it.readBytes() }
        val raw = app.assets.open("community.txt").use { it.readBytes() }
        val revision = Mobile.validate(raw, root, "community", 1L)
        val der = Enrollment.identity(app)
        val manager = app.getSystemService(ConnectivityManager::class.java)
        val network = checkNotNull(manager.activeNetwork)
        val caps = checkNotNull(manager.getNetworkCapabilities(network))
        check(caps.permitsTransport() && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI))
        val handle = network.networkHandle
        fun run(warm: Boolean): String {
            val reports = LinkedBlockingQueue<String>()
            val platform = AndroidPlatform(manager, null) { reports.offer(it) }
            result.putBoolean("wifiIPv6",platform.hasIPv6(handle))
            val engine = Mobile.startPending(raw, root, der, "community", revision, platform)
            try {
                if (warm) {
                    engine.restoreRouteHints(raw, checkNotNull(Enrollment.readRouteHints(scratch)), revision)
                    engine.restoreHints(raw, checkNotNull(Enrollment.readHints(scratch)), revision)
                }
                val start = SystemClock.elapsedRealtime()
                engine.networkClasses(handle, "wifi", 0L, "none")
                while (true) {
                    val left = NetworkPolicy.FIRST_CONNECTION_MS - (SystemClock.elapsedRealtime() - start)
                    check(left > 0) { "route deadline" }
                    val state = JSONObject(checkNotNull(reports.poll(left, TimeUnit.MILLISECONDS)))
                    if (state.optString("Phase") != "online") continue
                    check(state.getBoolean("PublicPath") && state.getLong("Network") == handle)
                    result.putLong(if (warm) "restoredMs" else "coldMs", SystemClock.elapsedRealtime() - start)
                    val path = state.getString("Path")
                    val routes = engine.routeHints()
                    check(routes.size > 2 && !routes.decodeToString().contains(handle.toString()))
                    Enrollment.saveRouteHints(scratch, routes)
                    check(routes.contentEquals(Enrollment.readRouteHints(scratch)))
                    val addresses = engine.hints()
                    Enrollment.saveHints(scratch, addresses)
                    // Report only the family, never the address or device key.
                    val hints = JSONObject(addresses.decodeToString())
                    result.putBoolean(if (warm) "restoredIPv6" else "coldIPv6",
                        hints.keys().asSequence().any { ':' in hints.getJSONObject(it).getString("IP") })
                    check(manager.activeNetwork == network)
                    return path
                }
            } finally {
                engine.close()
            }
        }
        val first = run(false)
        result.putBoolean("samePath", first == run(true))
        result.putString("routeHistory", "verified two signed Wi-Fi activations")
    } finally {
        for (name in listOf("route-hints.json", "gateway-hints.json")) {
            val file = File(directory, name)
            if (file.exists()) check(file.delete())
        }
        check(directory.delete())
    }
}
