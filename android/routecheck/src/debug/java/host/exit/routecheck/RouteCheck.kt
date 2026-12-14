package host.exit.routecheck

import android.app.Activity
import android.app.Instrumentation
import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Bundle
import android.os.SystemClock
import java.io.DataInputStream
import java.io.IOException
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL
import java.security.SecureRandom
import javax.net.ssl.HttpsURLConnection

// Run only on a dedicated test device. This is a separate application with
// its own UID. No socket or process is explicitly bound to a network.
class RouteCheck : Instrumentation() {
    private lateinit var phase: String
    private lateinit var manager: ConnectivityManager
    private var step = "start"

    override fun onCreate(arguments: Bundle?) {
        super.onCreate(arguments)
        phase = arguments?.getString("phase").orEmpty()
        start()
    }

    override fun onStart() {
        val result = Bundle()
        try {
            manager = targetContext.getSystemService(ConnectivityManager::class.java)
            check(phase in listOf("outside", "inside", "stream", "reconfigure", "blocked"))
            val vpn = phase != "outside"
            val initial = network(vpn)
            val prefs = targetContext.getSharedPreferences("checks", Context.MODE_PRIVATE)
            if (phase == "blocked") {
                step = "baseline"
                val ip = checkNotNull(prefs.getString("baseline", null))
                step = "guard"
                val rejected = try {
                    Socket().use { it.connect(InetSocketAddress(ip, 443), 5500) }
                    false
                } catch (e: IOException) {
                    result.putString("blockedBy", e.javaClass.simpleName)
                    true
                }
                check(rejected)
            } else {
                step = "system-dns"
                val resolved = InetAddress.getAllByName("example.com").first { it is Inet4Address }
                step = "reference-tcp"
                // Use the exact same literal before, during and after a loss.
                // The independent Android lookup above still has to work.
                val ip = if (vpn) InetAddress.getByName(checkNotNull(prefs.getString("baseline", null)))
                    else resolved
                Socket().use { it.connect(InetSocketAddress(ip, 443), 6000) }
                if (!vpn) check(prefs.edit().putString("baseline", ip.hostAddress).commit())
                step = "https"
                val web = URL("https://example.com/").openConnection(Proxy.NO_PROXY) as HttpsURLConnection
                try {
                    web.connectTimeout = 7000
                    web.readTimeout = 7000
                    web.instanceFollowRedirects = false
                    web.useCaches = false
                    check(web.responseCode == 200)
                    check(web.inputStream.use { it.read() } >= 0)
                } finally {
                    web.disconnect()
                }
                if (vpn) echo(initial, result)
            }
            val last = network(vpn)
            if (phase != "reconfigure") check(last == initial)
            result.putString("check", "$phase passed")
            finish(Activity.RESULT_OK, result)
        } catch (e: Exception) {
            result.putString("check", "$phase failed at $step (${e.javaClass.simpleName})")
            finish(Activity.RESULT_CANCELED, result)
        }
    }

    private fun network(vpn: Boolean): Network {
        step = "default-network"
        val n = checkNotNull(manager.activeNetwork)
        val caps = checkNotNull(manager.getNetworkCapabilities(n))
        check(caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == vpn)
        if (vpn) {
            step = "vpn-dns"
            val dns = checkNotNull(manager.getLinkProperties(n)).dnsServers.map { it.hostAddress }.toSet()
            check(dns == setOf("10.76.0.53", "10.76.0.54"))
        }
        return n
    }

    private fun echo(initial: Network, result: Bundle) {
        step = "echo"
        Socket().use { socket ->
            socket.soTimeout = 10000
            socket.tcpNoDelay = true
            socket.connect(InetSocketAddress("10.76.0.7", 50443), 6000)
            val input = DataInputStream(socket.getInputStream())
            val random = SecureRandom()
            val request = ByteArray(128)
            val response = ByteArray(128)
            var last = SystemClock.elapsedRealtime()
            val until = last + if (phase == "stream" || phase == "reconfigure") 25000 else 0
            var gap = 0L
            var count = 0
            var current = initial
            var changes = 0
            do {
                if (phase == "reconfigure") {
                    // Establishing a different UID list may replace the
                    // Android Network. Never accept a direct default here.
                    val next = network(true)
                    if (next != current) changes++
                    current = next
                    step = "echo"
                } else check(manager.activeNetwork == initial)
                random.nextBytes(request)
                socket.getOutputStream().write(request)
                input.readFully(response)
                check(request.contentEquals(response))
                val now = SystemClock.elapsedRealtime()
                gap = maxOf(gap, now - last)
                last = now
                count++
                if (count == 1) sendStatus(1, Bundle().apply { putString("flow", "ready") })
                if (last < until) Thread.sleep(150)
            } while (last < until)
            result.putInt("exchanges", count)
            result.putLong("maxGapMs", gap)
            if (phase == "reconfigure") result.putInt("vpnChanges", changes)
        }
    }
}
