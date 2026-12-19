package host.exit.pilot

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.util.Log
import android.widget.Toast
import host.exit.core.mobile.Engine
import host.exit.core.mobile.Mobile
import org.json.JSONObject
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

internal data class ViewState(
    val phase: String = "stopped",
    val protocol: String = "",
    val network: String = "",
    val recoveries: Int = 0,
    val recoveryMs: Long = 0,
    val scoped: Boolean = false,
    val running: Boolean = false,
    val handle: Long = 0L,
    val path: String = "",
    val migrations: Int = 0,
    val publicPath: Boolean = false,
    val exitPath: String = "",
    val preparing: Boolean = false
) {
    val seeking: Boolean get() = phase == "checking" || phase == "connecting" || phase == "waiting"
    val resumeAfterUpdate: Boolean get() = running && !preparing

    val title: String get() = when (phase) {
        "online" -> "Подключено"
        "handover" -> "Меняем сеть"
        "idle" -> "В ожидании"
        "connecting" -> "Подключаемся"
        "checking" -> "Проверяем доступ"
        "unreachable" -> "Серверы недоступны"
        "wifi-reconnect" -> "Переподключите Wi-Fi"
        "waiting" -> "Восстанавливаем связь"
        "capacity" -> "Все места сейчас заняты"
        "unbound" -> "Войдите заново"
        "offline" -> "Нет доступной сети"
        "revoked" -> "Доступ приостановлен"
        "interface-error" -> "Ошибка подключения"
        "setup-error" -> "Не удалось подключиться"
        "revoked-by-system" -> "Разрешение отозвано"
        else -> "Отключено"
    }

}

internal object Session {
    private val main = Handler(Looper.getMainLooper())
    @Volatile var state = ViewState()
        private set
    @Volatile var trialNetwork: ((Long) -> Unit)? = null
    @Volatile var reloadProfile: (() -> Unit)? = null
    var observer: ((ViewState) -> Unit)? = null
    fun post(next: ViewState) {
        main.post {
            state = next
            observer?.invoke(next)
        }
    }
}

class TunnelService : VpnService() {
    companion object {
        const val START = "host.exit.pilot.START"
        const val STOP = "host.exit.pilot.STOP"
        const val SCOPED = "scope_pilot_only"
        const val MANUAL = "manual_connection"
        const val PREVIOUS_EXIT = "previous_exit"
        private const val CHANNEL = "vpn"
        private const val NOTICE = 7
    }

    private val thread = HandlerThread("exit-network")
    private lateinit var worker: Handler
    private lateinit var manager: ConnectivityManager
    private lateinit var notices: NotificationManager
    private lateinit var reserve: CellularFallback
    private val networks = linkedMapOf<Network, NetworkCapabilities>()
    private val blocked = mutableSetOf<Network>()
    private val downloads = Executors.newSingleThreadExecutor()
    private var nextRefresh = 0L
    private var lastRefresh = 0L
    private var selectedPath = ""
    private var previousExit = ""
    private var lastHints: ByteArray? = null
    private var lastRouteHints: ByteArray? = null
    private var selectedNetwork = 0L
    private var preferredNetwork = 0L
    private var lastUnderlying = 0L
    private var parked = false
    private var trialHandle = 0L
    private val restorePreference = Runnable {
        trialHandle = 0L
        reserve.setTrial(false)
        if (!stopping) selectNetworks()
    }
    private var fetching = false
    private var accessHint: String? = null
    private var checkAfter = 0L
    private var outageChecked = false
    private var tun: ParcelFileDescriptor? = null
    private var engine: Engine? = null
    private var prepareFirst = false
    private val firstDeadline = Runnable {
        if (!stopping && prepareFirst && tun == null) {
            val wifi = networks.any { (network, caps) ->
                network.networkHandle == preferredNetwork && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
            }
            val route = if (wifi && accessHint == null) manager.ipv6Route(preferredNetwork) else null
            shutdown(NetworkPolicy.firstFailure(accessHint, preferredNetwork != 0L, route))
        }
    }
    private var revision = 0L
    private var registered = false
    private var scoped = false
    private var watchingApps = false
    private var desiredApps = emptyMap<String, Int>()
    private var appliedApps = emptyMap<String, Int>()
    private var applyRetries = 0
    private val reapply = Runnable { applyRoutes() }
    private val onApps: (Map<String, Int>?) -> Unit = { routes ->
        worker.post {
            if (!stopping && routes == null && tun == null) {
                shutdown("setup-error")
            } else if (!stopping && routes != null) {
                val next = if (scoped) emptyMap() else routes
                if (tun == null) {
                    desiredApps = next
                    if (engine == null) launch()
                } else if (desiredApps != next) {
                    desiredApps = next
                    applyRetries = 0
                    worker.removeCallbacks(reapply)
                    worker.postDelayed(reapply, 180L)
                }
            }
        }
    }
    @Volatile private var stopping = false
    private val closing = AtomicBoolean()
    private var revoked = false

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            // Before Oreo a newly connected link can arrive without a
            // capabilities event. Take a deferred snapshot on our worker.
            if (Build.VERSION.SDK_INT < 26) worker.post {
                if (stopping || network in networks) return@post
                val caps = manager.getNetworkCapabilities(network) ?: return@post
                if (eligible(caps)) {
                    networks[network] = caps
                    selectNetworks()
                }
            }
        }

        override fun onBlockedStatusChanged(network: Network, blocked: Boolean) {
            worker.post {
                if (stopping) return@post
                val changed = if (blocked) this@TunnelService.blocked.add(network)
                    else this@TunnelService.blocked.remove(network)
                if (changed && network in networks) selectNetworks()
            }
        }

        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            worker.post {
                if (!stopping) {
                    if (eligible(caps)) networks[network] = caps else networks.remove(network)
                    selectNetworks()
                }
            }
        }

        override fun onLost(network: Network) {
            worker.post {
                blocked.remove(network)
                if (!stopping && networks.remove(network) != null) selectNetworks()
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        thread.start()
        worker = Handler(thread.looper)
        manager = getSystemService(ConnectivityManager::class.java)
        reserve = CellularFallback(manager, worker, networks, ::hasCellularData,
            { engine?.demandAgeMS() ?: Long.MAX_VALUE },
            { engine?.entryWaitMS(preferredNetwork) ?: 0L },
            {
                try { engine?.park() }
                catch (e: Exception) { Log.w("ExitPilot", "Engine unavailable during idle release") }
            }, ::selectNetworks)
        notices = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= 26) {
            notices.createNotificationChannel(NotificationChannel(CHANNEL, "Подключение", NotificationManager.IMPORTANCE_LOW))
        }
    }

    private fun notification(text: String, preparing: Boolean = false): Notification {
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getService(this, 1, Intent(this, TunnelService::class.java).setAction(STOP), PendingIntent.FLAG_IMMUTABLE)
        @Suppress("DEPRECATION")
        val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, CHANNEL) else Notification.Builder(this)
        return builder.setSmallIcon(R.drawable.mark).setContentTitle("Exit.host · FREE")
            .setContentText(text).setOngoing(true).setOnlyAlertOnce(true).setContentIntent(open)
            .addAction(Notification.Action.Builder(null, if (preparing) "Отменить" else "Отключить", stop).build()).build()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == STOP) {
            updates.prefs.edit().remove("reconnect").remove("reconnectExit").apply()
            shutdown()
            return START_NOT_STICKY
        }
        if (stopping) return START_NOT_STICKY
        if (!watchingApps && packageName == "host.exit" && AccessApi.tier(this) !in listOf("FREE","PAID")) {
            stopSelf()
            return START_NOT_STICKY
        }
        if (!watchingApps) {
            if (intent?.action == START) previousExit = intent.getStringExtra(PREVIOUS_EXIT).orEmpty()
            val manual = intent?.action == START && intent.getBooleanExtra(MANUAL, false) &&
                !intent.hasExtra(PREVIOUS_EXIT)
            prepareFirst = NetworkPolicy.prepareBeforeRouting(manual, Build.VERSION.SDK_INT,
                Build.VERSION.SDK_INT >= 29 && isAlwaysOn, Build.VERSION.SDK_INT >= 29 && isLockdownEnabled)
            // Only an explicit local instrumentation launch can opt into a
            // single-UID test. Never inherit a scope from the old pilot UI.
            scoped = intent?.action == START && intent.getBooleanExtra(SCOPED, false) &&
                applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE != 0
            val initial = ViewState(if (prepareFirst) "checking" else "connecting",
                running = true, scoped = scoped, preparing = prepareFirst)
            startForeground(NOTICE, notification(initial.title, initial.preparing))
            watchingApps = true
            if (prepareFirst) worker.postDelayed(firstDeadline, NetworkPolicy.FIRST_CONNECTION_MS)
            Session.post(initial)
            catalog.observeRoutes(onApps)
        } else {
            val current = Session.state
            startForeground(NOTICE, notification(current.title, current.preparing))
        }
        return START_STICKY
    }

    // Android interprets an empty array as no physical connection. While the
    // first activation is pending, report the radio carrying the attempt.
    private fun underlying(): Network? {
        fun usable(handle: Long) = networks.entries.firstOrNull { (network, caps) ->
            network.networkHandle == handle && network !in blocked && caps.permitsTransport()
        }?.key
        return usable(selectedNetwork) ?: usable(preferredNetwork)
    }

    private fun updateUnderlying() {
        // A metadata change during intentional sleep triggers Android DNS
        // validation, which would immediately wake the parked tunnel.
        if (tun == null || parked) return
        val network = underlying()
        val handle = network?.networkHandle ?: 0L
        if (lastUnderlying == handle) return
        if (setUnderlyingNetworks(if (network == null) emptyArray() else arrayOf(network))) {
            lastUnderlying = handle
        } else Log.w("ExitPilot", "Underlying network metadata rejected")
    }

    private fun configuredBuilder(): Pair<Builder, Map<String, Int>> {
        val underlying = underlying()
        val builder = Builder().setSession("Exit.host · FREE")
            .setMtu(1280).setBlocking(false)
            .addAddress("10.76.0.2", 32).addRoute("0.0.0.0", 0)
            .addDnsServer("10.76.0.53").addDnsServer("10.76.0.54")
            .setUnderlyingNetworks(if (underlying == null) emptyArray() else arrayOf(underlying))
        // Omitting the entire IPv6 address family blocks it inside this VPN.
        val routed = linkedMapOf<String, Int>()
        if (scoped) builder.addAllowedApplication(packageName)
        else for ((id, uid) in desiredApps) {
            try {
                builder.addDisallowedApplication(id)
                routed[id] = uid
            }
            catch (_: PackageManager.NameNotFoundException) {
                // A concurrent uninstall is safe. Its package event will
                // reconcile the inventory and a future install gets a new UID.
                Log.i("ExitApps", "Package no longer installed during routing update")
                catalog.reconcile(id)
            }
        }
        return builder to routed
    }

    private fun applied(routed: Map<String, Int>) {
        lastUnderlying = underlying()?.networkHandle ?: 0L
        appliedApps = routed
        if (appliedApps == desiredApps) {
            applyRetries = 0
        } else if (++applyRetries <= 3 && !stopping) {
            worker.postDelayed(reapply, 1000L * applyRetries)
        } else {
            warnRoutes()
        }
    }

    private fun warnRoutes() {
        Handler(Looper.getMainLooper()).post {
            Toast.makeText(this, "Не удалось применить исключения. Подключитесь заново.", Toast.LENGTH_LONG).show()
        }
    }

    private fun applyRoutes() {
        val active = engine ?: return
        if (stopping || desiredApps == appliedApps) return
        val old = tun ?: return
        var prepared = false
        var replaced = false
        try {
            val (builder, routed) = configuredBuilder()
            active.prepareInterface()
            prepared = true
            val next = checkNotNull(builder.establish())
            // Never drop the new guard if descriptor transfer fails.
            tun = next
            replaced = true
            active.replaceInterface(ParcelFileDescriptor.dup(next.fileDescriptor).detachFd())
            prepared = false
            applied(routed)
            Log.i("ExitApps", "Applied routes without transport restart, direct=" + appliedApps.size)
        } catch (e: Exception) {
            Log.e("ExitApps", "Route update failed: " + e.javaClass.simpleName)
            if (prepared) {
                try { active.cancelInterface() }
                catch (cancel: Exception) { Log.e("ExitApps", "Interface cancellation failed", cancel) }
            }
            if (replaced) {
                publish(ViewState("interface-error", running = true))
            } else if (++applyRetries <= 3 && !stopping) {
                worker.postDelayed(reapply, 1000L * applyRetries)
                return
            }
            warnRoutes()
        } finally {
            if (replaced) try { old.close() }
            catch (e: Exception) { Log.w("ExitApps", "Previous interface cleanup failed") }
        }
    }

    private fun launch() {
        try {
            val request = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build()
            manager.registerNetworkCallback(request, callback)
            registered = true
            // Seed the builder before it takes over the default route. The
            // registered callbacks reconcile changes on this same worker.
            @Suppress("DEPRECATION")
            for (network in manager.allNetworks) {
                val caps = manager.getNetworkCapabilities(network) ?: continue
                if (eligible(caps)) networks[network] = caps
            }
            selectNetworks()
            // Only a new manual start may leave the existing default route
            // alone. Update recovery and service restarts need the guard now.
            if (!prepareFirst) installInterface()
            val profile = Enrollment.load(this)
            val platform = AndroidPlatform(manager, this) { raw -> worker.post { if (!stopping) report(raw) } }
            engine = if (prepareFirst) {
                Mobile.startPending(profile.raw, profile.root, profile.device, profile.region, profile.revision, platform)
            } else {
                Mobile.start(ParcelFileDescriptor.dup(checkNotNull(tun).fileDescriptor).detachFd(),
                    profile.raw, profile.root, profile.device, profile.region, profile.revision, previousExit, platform)
            }
            try {
                Enrollment.readHints(this)?.let {
                    checkNotNull(engine).restoreHints(profile.raw, it, profile.revision)
                    lastHints = it
                }
            } catch (e: Exception) {
                Log.w("ExitPilot", "Endpoint cache rejected. Resolving signed names.")
            }
            if (profile.region == "community") {
                try {
                    Enrollment.readRouteHints(this)?.let {
                        checkNotNull(engine).restoreRouteHints(profile.raw, it, profile.revision)
                        lastRouteHints = it
                    }
                } catch (e: Exception) {
                    Log.w("ExitPilot", "Route history rejected. Using signed routes.")
                }
            }
            // A second start command can overwrite Android's sticky restart
            // policy. Reload only inside the service that owns this tunnel.
            Session.reloadProfile = { worker.post { if (!stopping) refresh() } }
            if (scoped) Session.trialNetwork = { handle ->
                worker.post {
                    if (!stopping) {
                        worker.removeCallbacks(restorePreference)
                        trialHandle = handle
                        reserve.setTrial(handle != 0L)
                        if (handle != 0L) worker.postDelayed(restorePreference, 30000L)
                        selectNetworks()
                    }
                }
            }
            revision = profile.revision
            selectNetworks()
        } catch (e: Exception) {
            Log.e("ExitPilot", "Tunnel initialization failed: ${e.javaClass.simpleName}")
            if (tun == null) shutdown("setup-error")
            else publish(ViewState("setup-error", scoped = scoped, running = true))
        }
    }

    private fun installInterface() {
        val (builder, routed) = configuredBuilder()
        val guard = checkNotNull(builder.establish())
        tun = guard
        if (prepareFirst) {
            checkNotNull(engine).replaceInterface(ParcelFileDescriptor.dup(guard.fileDescriptor).detachFd())
            worker.removeCallbacks(firstDeadline)
            prepareFirst = false
        }
        applied(routed)
    }

    private fun eligible(c: NetworkCapabilities) =
        c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
            c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
            (Build.VERSION.SDK_INT < 28 || c.hasCapability(NetworkCapabilities.NET_CAPABILITY_FOREGROUND)) &&
            !c.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)

    private fun selectNetworks() {
        // NOT_ROAMING is mutable and cannot be passed to requestNetwork.
        // Check the actual network before allowing any fallback traffic.
        val order = networks.entries.filter { (n, c) ->
            n !in blocked && c.permitsTransport()
        }.sortedByDescending { (n, c) ->
            NetworkPolicy.rank(
                wifi = c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI),
                cellular = c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR),
                validated = c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                unmetered = c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED),
                selected = n.networkHandle == selectedNetwork,
                trial = n.networkHandle == trialHandle,
                reserve = reserve.preferred
            )
        }
        val first = order.firstOrNull()
        val preferred = first?.key?.networkHandle ?: 0L
        fun radio(caps: NetworkCapabilities?) = when {
            caps == null -> "none"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
            else -> "other"
        }
        val kind = radio(first?.value)
        val second = order.getOrNull(1)
        if (scoped && preferred != preferredNetwork) {
            Log.i("ExitTrial", "preferred=$kind trial=${trialHandle != 0L} reserve=${reserve.preferred} " +
                "current_eligible=${order.any { it.key.networkHandle == selectedNetwork }}")
        }
        preferredNetwork = preferred
        updateUnderlying()
        try {
            engine?.networkClasses(preferred, kind, second?.key?.networkHandle ?: 0L, radio(second?.value))
        } catch (e: Exception) {
            Log.e("ExitPilot", "Network update failed")
            publish(ViewState("interface-error", scoped = scoped, running = true))
        }
    }

    private fun refresh() {
        try {
            val next = Enrollment.load(this)
            if (next.revision > revision) {
                checkNotNull(engine).apply(next.raw, next.revision)
                revision = next.revision
            }
        } catch (e: Exception) {
            Log.w("ExitPilot", "Profile update rejected")
            notifyIfAllowed("Не удалось обновить доступ")
        }
    }

    // Checks run on the active radio. Handler delays do not wake a sleeping
    // phone. A directory outage never interrupts a still-valid live path.
    private val scheduledRefresh = Runnable { checkDirectory() }

    private fun checkDirectory(recovering: Boolean = false) {
        val activeEngine = engine ?: return
        val now = SystemClock.elapsedRealtime()
        if (stopping || fetching || parked) return
        val urgent = recovering && now - lastRefresh >= TimeUnit.MINUTES.toMillis(1)
        if (!urgent && now < nextRefresh) return
        val handle = selectedNetwork.takeIf { id ->
            networks.any { (n, c) -> n.networkHandle == id && n !in blocked && c.permitsTransport() }
        } ?: preferredNetwork.takeIf { it != 0L }
        val path = selectedPath
        if (handle == null) return
        fetching = true
        lastRefresh = now
        nextRefresh = now + TimeUnit.MINUTES.toMillis(15)
        downloads.execute {
            val result = runCatching {
                val old = try {
                    Enrollment.load(this)
                } catch (e: Exception) {
                    if (stopping) throw e
                    Log.w("ExitPilot", "No current snapshot. Checking for a higher signed DNS revision.")
                    return@runCatching Enrollment.discover(this, handle, AndroidPlatform(manager, this) {}, false)
                }
                val update = activeEngine.refresh(old.raw, old.revision, handle, path, false)
                if (update != null && update.isNotEmpty() && !stopping) Enrollment.accept(this, update) else old
            }.mapCatching { profile ->
                profile to Mobile.refreshDelayMS(profile.raw, profile.root, profile.region, profile.revision)
            }
            worker.post {
                fetching = false
                if (!stopping) {
                    val verified = result.getOrNull()
                    if (verified != null) {
                        val (profile, delay) = verified
                        nextRefresh = SystemClock.elapsedRealtime() + delay
                        if (profile.revision > revision) refresh()
                        if (scoped) Log.i("ExitTrial", "directory=" + profile.revision)
                    } else {
                        Log.w("ExitPilot", "Directory unavailable. Keeping verified snapshot until expiry.")
                    }
                    worker.removeCallbacks(scheduledRefresh)
                    worker.postDelayed(scheduledRefresh, (nextRefresh - SystemClock.elapsedRealtime()).coerceAtLeast(1000L))
                }
            }
        }
    }

    private fun report(raw: String) {
        val data = JSONObject(raw)
        if (scoped) {
            Log.i("ExitTrial", "phase=${data.optString("Phase")} path=${data.optString("Path")} " +
                "wake=${data.optString("WakeReason")} quiet_ms=${engine?.demandAgeMS()} " +
                "control_bytes=${data.optLong("ControlBytes")} queue_drops=${data.optInt("QueueDrops")} " +
                "detection_ms=${data.optLong("DetectionMS")} stale_acks=${data.optInt("StaleACKs")} " +
                "owner=${data.optString("Owner")} entry_preflights=${data.optInt("EntryPreflights")}")
        }
        if (data.optString("Failure").isNotEmpty() && data.optString("Phase") == "waiting") {
            Log.w("ExitPilot", "Recovery paused at ${data.optString("Failure")}")
        }
        val network = networks.keys.firstOrNull { it.networkHandle == data.optLong("Network") }
        val handle = network?.networkHandle ?: 0L
        parked = data.optString("Phase") == "idle"
        selectedNetwork = handle
        selectedPath = data.optString("Path")
        val phase = data.getString("Phase")
        if (prepareFirst && phase == "online") {
            // The core verified transport, MTU, DNS and server admission.
            // Install exactly once with the latest app exclusions.
            if (network == null || network in blocked || networks[network]?.permitsTransport() != true) return
            try {
                installInterface()
            } catch (e: Exception) {
                Log.e("ExitPilot", "First interface failed: " + e.javaClass.simpleName)
                shutdown("setup-error")
                return
            }
        } else if (prepareFirst && (phase == "revoked" || phase == "interface-error")) {
            shutdown(phase)
            return
        } else if (prepareFirst && phase == "offline" && preferredNetwork != 0L) {
            // The core starts offline before it consumes the initial snapshot.
            return
        }
        updateUnderlying()
        val caps = network?.let { networks[it] }
        val label = when {
            caps == null -> ""
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "Мобильная сеть"
            else -> "Сеть"
        }
        val shown = when {
            prepareFirst && (phase == "connecting" || phase == "waiting") -> "checking"
            phase == "waiting" -> accessHint ?: phase
            else -> phase
        }
        publish(ViewState(shown, data.optString("Protocol"), label,
            data.optInt("Recoveries"), data.optLong("HandoverMS"), scoped, true,
            selectedNetwork, selectedPath, data.optInt("Migrations"), data.optBoolean("PublicPath"),
            data.optString("Owner").ifEmpty { selectedPath }, preparing = prepareFirst))
        when (data.getString("Phase")) {
            "online" -> {
                outageChecked = false
                accessHint = null
                try {
                    val hints = engine?.hints()
                    if (hints != null && !hints.contentEquals(lastHints)) {
                        Enrollment.saveHints(this, hints)
                        lastHints = hints
                    }
                } catch (e: Exception) {
                    Log.w("ExitPilot", "Could not persist endpoint hints")
                }
                saveRouteHints()
                checkDirectory()
            }
            "connecting" -> if (!fetching && SystemClock.elapsedRealtime() >= nextRefresh) {
                worker.removeCallbacks(scheduledRefresh)
                worker.postDelayed(scheduledRefresh, 1500L)
            }
            "waiting", "revoked" -> {
                diagnoseAccess()
                checkDirectory(recovering = true)
            }
        }
    }

    // The gateway is authoritative. Check for capacity or an unlinked phone
    // only after a failed connection, without making login an extra round trip
    // on normal connections or polling the account while idle.
    private fun diagnoseAccess() {
        val now = SystemClock.elapsedRealtime()
        if (stopping || packageName != "host.exit" || outageChecked || now < checkAfter) return
        val network = networks.keys.firstOrNull {
            it.networkHandle == preferredNetwork && it !in blocked && networks[it]?.permitsTransport() == true
        } ?: return
        checkAfter = now + TimeUnit.MINUTES.toMillis(5)
        outageChecked = true
        downloads.execute {
            val view = try {
                AccessApi.sync(applicationContext, network)
            } catch (e: Exception) {
                Log.w("ExitPilot", "Account check unavailable: " + e.javaClass.simpleName)
                return@execute
            }
            worker.post {
                if (stopping || !outageChecked) return@post
                accessHint = when {
                    view.optString("tier") in listOf("NONE","UNBOUND") -> "unbound"
                    view.optBoolean("full") -> "capacity"
                    else -> null
                }
                if (prepareFirst && accessHint != null) {
                    shutdown(checkNotNull(accessHint))
                    return@post
                }
                val state = Session.state
                if (state.running && state.phase == "waiting" && accessHint != null) {
                    publish(state.copy(phase=checkNotNull(accessHint)))
                }
            }
        }
    }

    private fun publish(s: ViewState) {
        reserve.update(s)
        Session.post(s)
        notifyIfAllowed(s.title)
    }

    private fun notifyIfAllowed(text: String) {
        if (Build.VERSION.SDK_INT < 33 || checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) ==
            PackageManager.PERMISSION_GRANTED) notices.notify(NOTICE, notification(text, prepareFirst))
    }

    override fun onRevoke() {
        updates.prefs.edit().remove("reconnect").remove("reconnectExit").apply()
        revoked = true
        shutdown()
    }

    private fun saveRouteHints() {
        try {
            val data = engine?.routeHints() ?: return
            if (data.isNotEmpty() && !data.contentEquals(lastRouteHints)) {
                Enrollment.saveRouteHints(this, data)
                lastRouteHints = data
            }
        } catch (e: Exception) {
            Log.w("ExitPilot", "Could not persist route history")
        }
    }

    // Android also binds this service while its TUN is installed. Waiting for
    // onDestroy to close the interface would keep both alive after stopSelf.
    private fun shutdown(finalPhase: String = "stopped") {
        if (!closing.compareAndSet(false, true)) return
        stopping = true
        Handler(Looper.getMainLooper()).post { catalog.removeRoutes(onApps) }
        worker.removeCallbacks(reapply)
        worker.removeCallbacks(restorePreference)
        worker.removeCallbacks(scheduledRefresh)
        worker.removeCallbacks(firstDeadline)
        worker.post {
            // Serialize detachment with launch even if stop arrived mid-start.
            Session.trialNetwork = null
            Session.reloadProfile = null
            reserve.release()
            downloads.shutdownNow()
            if (registered) {
                try { manager.unregisterNetworkCallback(callback) }
                catch (e: IllegalArgumentException) { Log.w("ExitPilot", "Network callback was already removed") }
            }
            saveRouteHints()
            try { engine?.close() }
            catch (e: Exception) { Log.e("ExitPilot", "Transport cleanup failed") }
            finally {
                try { tun?.close() }
                catch (e: Exception) { Log.e("ExitPilot", "TUN cleanup failed") }
                engine = null
                tun = null
                @Suppress("DEPRECATION")
                stopForeground(true)
                stopSelf()
                Session.post(ViewState(if (revoked) "revoked-by-system" else finalPhase, scoped = scoped))
                thread.quitSafely()
            }
        }
    }

    override fun onDestroy() {
        shutdown()
        super.onDestroy()
    }
}
