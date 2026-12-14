package host.exit.pilot

import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.SystemClock
import android.util.Log
import host.exit.core.mobile.Mobile
import org.json.JSONArray
import java.io.DataInputStream
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL
import java.security.SecureRandom
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.HttpsURLConnection

// Instrumentation only. Never change the system default or Wi-Fi state.
internal class RadioTrial(
    private val cm: ConnectivityManager,
    private val progress: (String) -> Unit
) {
    private class Echo(socket: Socket) {
        private val random = SecureRandom()
        private val reader = DataInputStream(socket.getInputStream())
        private val writer = socket.getOutputStream()

        fun verify(size: Int = 8192) {
            val payload = ByteArray(size).also { random.nextBytes(it) }
            writer.write(payload)
            writer.flush()
            val reply = ByteArray(size)
            reader.readFully(reply)
            check(reply.contentEquals(payload))
        }
    }

    private fun openEcho(vpn: Network, timeout: Int, run: (Echo) -> String): String =
        vpn.socketFactory.createSocket().use { socket ->
            socket.soTimeout = timeout
            socket.tcpNoDelay = true
            socket.connect(InetSocketAddress("10.76.0.7", 50443), 5000)
            run(Echo(socket))
        }

    // Measure an actual loss or natural network change. This test never asks
    // for a radio, selects a path, or reconnects its application socket.
    fun observe(checkWeb: (Network) -> Unit): String {
        val start = Session.state
        val vpn = checkNotNull(cm.activeNetwork)
        check(start.scoped && start.running && start.phase == "online")
        check(cm.getNetworkCapabilities(vpn)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true)
        checkWeb(vpn)
        return openEcho(vpn, 15000) { echo ->
            echo.verify(128)
            val begin = SystemClock.elapsedRealtime()
            var last = begin
            var gap = 0L
            var count = 0
            var changes = 0
            var handle = start.handle
            var recovered = start.recoveries
            Log.i("ExitTrial", "flow=start path=${start.path} network=${start.network} public=${start.publicPath}")
            while (last - begin < 45000L) {
                Thread.sleep(160)
                check(Session.state.running && Session.state.scoped && cm.activeNetwork == vpn)
                echo.verify(128)
                val now = SystemClock.elapsedRealtime()
                gap = maxOf(gap, now - last)
                val current = Session.state
                if (now - last >= 1000L) {
                    Log.i("ExitTrial", "flow=gap ms=${now-last} t_ms=${now-begin} " +
                        "phase=${current.phase} network=${current.network} recoveries=${current.recoveries}")
                }
                if (current.phase == "online") {
                    check(current.publicPath == start.publicPath)
                    if (current.handle != handle || current.recoveries != recovered) {
                        if (current.handle != handle) changes++
                        handle = current.handle
                        recovered = current.recoveries
                        Log.i("ExitTrial", "flow=restored path=${current.path} network=${current.network} gap_ms=${now-last} t_ms=${now-begin}")
                    }
                }
                if ((now - begin) / 1000 != (last - begin) / 1000) {
                    progress("TCP · ${(now-begin)/1000} из 45 с\nМакс. интервал ответов $gap мс")
                }
                count++
                last = now
            }
            checkWeb(vpn)
            val final = Session.state
            check(cm.activeNetwork == vpn && final.phase == "online" && final.publicPath == start.publicPath)
            val switches = final.recoveries - start.recoveries
            Log.i("ExitTrial", "flow=complete samples=$count max_gap_ms=$gap changes=$changes same_vpn=true dns_https=ok " +
                "switches=$switches public=${start.publicPath}")
            val label = if (start.publicPath) "" else "Локальный стенд · "
            "${label}TCP сохранён, переключений — $switches\nМакс. интервал $gap мс · DNS и HTTPS работают"
        }
    }

    private fun <T> cellular(run: (Network) -> T): T {
        val request = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val available = CountDownLatch(1)
        val result = AtomicReference<Network>()
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                result.set(network)
                available.countDown()
            }
            override fun onUnavailable() = available.countDown()
        }
        cm.requestNetwork(request, callback)
        try {
            check(available.await(12, TimeUnit.SECONDS))
            val network = checkNotNull(result.get())
            val end = SystemClock.elapsedRealtime() + 3000
            while (true) {
                val caps = cm.getNetworkCapabilities(network)
                if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) &&
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                    (Build.VERSION.SDK_INT < 28 || (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_FOREGROUND) &&
                        caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_ROAMING)))) break
                check(SystemClock.elapsedRealtime() < end)
                Thread.sleep(100)
            }
            return run(network)
        } finally {
            cm.unregisterNetworkCallback(callback)
        }
    }

    // Explicit, disconnected diagnostics only. A single HEAD request to the
    // existing resolver's literal address requires no plaintext DNS lookup.
    // A verified HTTPS response distinguishes this endpoint from VPN paths.
    private fun referenceHttps(network: Network): Boolean {
        check(!Session.state.running)
        val caps = checkNotNull(cm.getNetworkCapabilities(network))
        check(caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN))
        return try {
            val url = URL("https://1.1.1.1/")
            val request = network.openConnection(url, Proxy.NO_PROXY) as HttpsURLConnection
            try {
                request.connectTimeout = 7000
                request.readTimeout = 5000
                request.requestMethod = "HEAD"
                request.instanceFollowRedirects = false
                request.useCaches = false
                request.setRequestProperty("Connection", "close")
                request.responseCode in 100..599
            } finally { request.disconnect() }
        } catch (e: java.io.IOException) {
            Log.i("ExitTrial", "Reference HTTPS unavailable: ${e.javaClass.simpleName}")
            false
        }
    }

    fun inspect(profile: Profile, tryCellular: Boolean): String {
        fun measure(name: String, network: Network): String {
            check(!Session.state.running)
            val caps = checkNotNull(cm.getNetworkCapabilities(network))
            check(caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN))
            progress("Проверяем " + name)
            val raw = Mobile.inspect(profile.raw, profile.root, profile.device, profile.region,
                profile.revision, network.networkHandle, AndroidPlatform(cm, null) {})
            val data = JSONArray(raw)
            val passed = mutableListOf<String>()
            var local = 0
            var localPassed = 0
            var stalled = 0
            var skipped = 0
            for (i in 0 until data.length()) {
                val item = data.getJSONObject(i)
                val id = item.getString("ID")
                val stage = item.getString("Stage")
                val ms = item.getLong("MS")
                val external = item.optBoolean("PublicPath")
                Log.i("ExitTrial", "network=$name path=$id stage=$stage ms=$ms public=$external")
                if (!external) {
                    local++
                    if (stage == "ok") localPassed++
                } else if (stage == "ok") passed.add("$id · $ms мс")
                else if (stage == "stalled") stalled++
                else if (stage == "skipped") skipped++
            }
            val extra = if (stalled > 0) " · обрывов $stalled" else ""
            val lab = if (local > 0) " · локальный стенд $localPassed/$local" else ""
            val untested = if (skipped > 0) " · пропущено $skipped" else ""
            val tested = data.length() - local - skipped
            val control = if (passed.isEmpty() && tested > 0) {
                progress("$name · проверяем обычный HTTPS")
                val ok = referenceHttps(network)
                Log.i("ExitTrial", "network=$name reference_https=$ok")
                if (ok) "\nКонтрольный HTTPS доступен" else "\nКонтрольный HTTPS не ответил"
            } else ""
            val summary = if (tested == 0) name else "$name  ${passed.size}/$tested  " + passed.joinToString(", ")
            return summary + extra + lab + untested + control
        }

        val default = checkNotNull(cm.activeNetwork)
        val wifi = cm.getNetworkCapabilities(default)?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
        val first = measure(if (wifi) "Wi-Fi" else "Сеть", default)
        if (!wifi || !tryCellular) return first
        progress(first + "\nЗапрашиваем мобильную сеть")
        val second = try {
            cellular { measure("Мобильная сеть", it) }
        } catch (e: Exception) {
            Log.w("ExitTrial", "Cellular trial failed: ${e.javaClass.simpleName}")
            "Мобильная проверка не завершена"
        }
        return first.trim() + "\n" + second.trim()
    }

    fun handover(checkWeb: (Network) -> Unit): String {
        val start = Session.state
        check(start.scoped && start.running && start.phase == "online" && start.handle != 0L)
        val vpn = checkNotNull(cm.activeNetwork)
        check(cm.getNetworkCapabilities(vpn)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true)
        @Suppress("DEPRECATION")
        val wifi = cm.allNetworks.first { it.networkHandle == start.handle }
        check(cm.getNetworkCapabilities(wifi)?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true)
        val select = checkNotNull(Session.trialNetwork)
        var physical = start.publicPath
        val initialRecoveries = start.recoveries
        progress("Открываем тестовый TCP-канал в VPN")
        return cellular { mobile ->
            try {
                openEcho(vpn, 5000) { echo ->
                    fun move(target: Network, label: String): Pair<Long, Long> {
                        // Keep the original TCP stream busy throughout setup.
                        // Distinguish handover duration from the longest gap
                        // between complete replies. Bound the total to <64 KiB.
                        echo.verify(48)
                        val then = SystemClock.elapsedRealtime()
                        var lastReply = then
                        var maxGap = 0L
                        var samples = 0
                        var confirmed = 0
                        progress("Переходим на " + label)
                        select(target.networkHandle)
                        while (confirmed < 2) {
                            val s = Session.state
                            check(s.running && s.scoped && cm.activeNetwork == vpn)
                            check(SystemClock.elapsedRealtime() - then < 14000)
                            check(++samples <= 320)
                            if (s.path.isNotEmpty()) physical = physical && s.publicPath
                            Thread.sleep(45)
                            echo.verify(48)
                            val now = SystemClock.elapsedRealtime()
                            maxGap = maxOf(maxGap, now - lastReply)
                            lastReply = now
                            confirmed = if (s.phase == "online" && s.handle == target.networkHandle) confirmed + 1 else 0
                        }
                        echo.verify()
                        val ms = SystemClock.elapsedRealtime() - then
                        val s = Session.state
                        check(s.phase == "online" && s.handle == target.networkHandle && cm.activeNetwork == vpn)
                        physical = physical && s.publicPath
                        Log.i("ExitTrial", "handover=$label path=${s.path} setup_ms=${s.recoveryMs} echo_ms=$ms " +
                            "max_gap_ms=$maxGap samples=$samples migrations=${s.migrations}")
                        checkWeb(vpn)
                        val final = Session.state
                        check(final.phase == "online" && final.handle == target.networkHandle && cm.activeNetwork == vpn)
                        physical = physical && final.publicPath
                        Log.i("ExitTrial", "handover=$label dns_https=ok same_vpn=true path=${final.path} public=${final.publicPath} recoveries=${final.recoveries}")
                        return s.recoveryMs to maxGap
                    }
                    echo.verify()
                    checkWeb(vpn)
                    val before = Session.state
                    check(before.phase == "online" && before.handle == wifi.networkHandle && cm.activeNetwork == vpn)
                    physical = physical && before.publicPath
                    Log.i("ExitTrial", "handover=start path=${before.path} public=${before.publicPath} recoveries=${before.recoveries}")
                    val out = move(mobile, "мобильную сеть")
                    val back = move(wifi, "Wi-Fi")
                    val retries = (Session.state.recoveries - initialRecoveries - 2).coerceAtLeast(0)
                    val detail = if (retries == 0) "" else "\nДополнительных восстановлений — $retries"
                    if (physical) "TCP сохранён · переходы ${out.first} / ${back.first} мс\n" +
                        "Макс. интервал ответов ${out.second} / ${back.second} мс\nОба DNS и HTTPS работают в обеих сетях$detail"
                    else "Локальный стенд · TCP сохранён\nСмена физических сетей не подтверждена$detail"
                }
            } finally {
                select(0L)
            }
        }
    }
}
