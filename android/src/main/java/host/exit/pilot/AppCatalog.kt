package host.exit.pilot

import android.annotation.SuppressLint
import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.http.SslCertificate
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.os.Process
import android.os.SystemClock
import android.provider.Settings
import android.util.AtomicFile
import android.util.Log
import android.widget.Toast
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

internal class ExitApp : Application() {
    // A scheduled update check must not enumerate packages or start the icon worker.
    val catalog by lazy { AppCatalog(this) }
    val updates by lazy { AppUpdates(this) }
}

internal val Context.catalog get() = (applicationContext as ExitApp).catalog

// Package names, labels and signing organization stay in private no-backup
// storage. Only the UI and VpnService consume them. No network lookups.
internal class AppCatalog(private val app: Application) {
    val icons by lazy { AppIcons(app) }
    private val worker = Handler(HandlerThread("exit-apps", Process.THREAD_PRIORITY_BACKGROUND)
        .apply { start() }.looper)
    private val main = Handler(Looper.getMainLooper())
    private val pm = app.packageManager
    private val callbacks = linkedSetOf<(AppSelection?) -> Unit>()
    private val routeListeners = linkedSetOf<(Map<String, Int>?) -> Unit>()
    private var readyRoutes: Map<String, Int>? = null // main only
    private val dirty = linkedSetOf<String>()
    private val prefs by lazy { app.getSharedPreferences("direct_apps", Context.MODE_PRIVATE) }
    private val cache by lazy { AtomicFile(File(app.noBackupFilesDir, "apps-v2.bin")) }
    private var current: AppSelection? = null // worker only
    private var editing: DirectPolicy? = null // worker only
    private var visible: AppSelection? = null // main only
    private var unavailable = false // main only
    private var cursor = 0
    private var lastBoot = -1
    private var lastLocale = ""
    private var lastCheck = -10000L
    private var loadedLabels = 0
    private var failed = false
    private val parser by lazy { CertificateFactory.getInstance("X.509") }
    private val signers = android.util.LruCache<android.content.pm.Signature, String>(64)
    private val refresh = Runnable { sync() }

    private val changes = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action == Intent.ACTION_PACKAGE_REMOVED &&
                intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)) return
            val name = intent.data?.schemeSpecificPart
            if (name == app.packageName) return
            val external = intent.getStringArrayExtra(Intent.EXTRA_CHANGED_PACKAGE_LIST)
            worker.post {
                if (name != null) dirty.add(name)
                external?.let { dirty.addAll(it) }
                worker.removeCallbacks(refresh)
                worker.postDelayed(refresh, 120)
            }
        }
    }

    init {
        val packages = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REMOVED)
            addAction(Intent.ACTION_PACKAGE_CHANGED)
            addAction(Intent.ACTION_PACKAGE_REPLACED)
            addDataScheme("package")
        }
        // These are protected system broadcasts. Register before taking the
        // first snapshot so a concurrent install cannot be missed.
        register(packages)
        register(IntentFilter(Intent.ACTION_LOCALE_CHANGED).apply {
            addAction(Intent.ACTION_EXTERNAL_APPLICATIONS_AVAILABLE)
            addAction(Intent.ACTION_EXTERNAL_APPLICATIONS_UNAVAILABLE)
        })
        worker.post(refresh)
    }

    @SuppressLint("UnspecifiedRegisterReceiverFlag")
    private fun register(filter: IntentFilter) {
        if (Build.VERSION.SDK_INT >= 33) app.registerReceiver(changes, filter, Context.RECEIVER_NOT_EXPORTED)
        else app.registerReceiver(changes, filter)
    }

    fun observe(listener: (AppSelection?) -> Unit) {
        callbacks.add(listener)
        if (unavailable || visible != null) listener(visible)
        checkForChanges()
    }

    fun remove(listener: (AppSelection?) -> Unit) { callbacks.remove(listener) }

    fun observeRoutes(listener: (Map<String, Int>?) -> Unit) {
        routeListeners.add(listener)
        if (unavailable || readyRoutes != null) listener(readyRoutes)
        checkForChanges()
    }

    fun removeRoutes(listener: (Map<String, Int>?) -> Unit) { routeListeners.remove(listener) }

    private fun deliverRoutes(next: Map<String, Int>) {
        if (next == readyRoutes) return
        readyRoutes = next
        routeListeners.toList().forEach { it(next) }
    }

    fun checkForChanges() {
        worker.post {
            // Before API 26 there is no incremental query. A live process
            // already receives package and locale events from registration.
            if (failed || Build.VERSION.SDK_INT >= 26 && SystemClock.elapsedRealtime() - lastCheck > 2000L) sync()
        }
    }

    fun reconcile(id: String) {
        worker.post {
            dirty.add(id)
            worker.removeCallbacks(refresh)
            worker.postDelayed(refresh,120)
        }
    }

    private fun publish(selection: AppSelection) {
        current = selection
        main.post {
            unavailable = false
            visible = selection
            deliverRoutes(selection.routed)
            callbacks.toList().forEach { it(selection) }
        }
    }

    private fun readPolicy() = DirectPolicy(
        prefs.getBoolean("preset", true),
        prefs.getStringSet("include", null).orEmpty().toSet(),
        prefs.getStringSet("exclude", null).orEmpty().toSet()
    )

    fun beginEditing() {
        worker.post {
            if (editing == null) editing = current?.policy
        }
    }

    fun finishEditing() {
        worker.post {
            editing = null
            current?.takeIf { it.pending }?.let { publish(AppSelection(it.index, it.policy)) }
        }
    }

    // Resolve toggles in order on the owner thread, including taps arriving
    // before the previous preference write has reached the main thread.
    fun toggleAutomatic() = update { it.policy.copy(automatic = !it.policy.automatic) }
    fun toggle(id: String) = update { it.choose(id, id !in it.direct) }

    private fun update(change: (AppSelection) -> DirectPolicy) {
        worker.post {
            val old = current ?: return@post
            val next = change(old)
            if (next == old.policy) return@post
            val ok = prefs.edit().putBoolean("preset", next.automatic)
                .putStringSet("include", next.manual).putStringSet("exclude", next.disabled).commit()
            if (ok) publish(AppSelection(old.index, next, editing ?: next))
            else {
                publish(old)
                warn("Не удалось сохранить выбор")
            }
        }
    }

    private fun warn(message: String) {
        main.post { Toast.makeText(app, message, Toast.LENGTH_LONG).show() }
    }

    private fun sync() {
        val start = SystemClock.elapsedRealtime()
        loadedLabels = 0
        try {
            synchronize(start)
            lastCheck = SystemClock.elapsedRealtime()
            failed = false
            dirty.clear()
            if (app.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0) {
                Log.i("ExitApps", "sync_ms=" + (lastCheck - start) + " labels=" + loadedLabels +
                    " entries=" + current?.index?.apps?.size)
            }
        } catch (e: Exception) {
            Log.w("ExitApps", "Inventory unavailable: " + e.javaClass.simpleName)
            if (!failed) {
                warn("Не удалось обновить список приложений")
                worker.postDelayed(refresh, 3000L)
            } else if (current == null) {
                // Never leave an initial connect waiting forever, or silently
                // ignore configured exceptions when the package manager fails.
                main.post {
                    unavailable = true
                    callbacks.toList().forEach { it(null) }
                    if (readyRoutes == null) routeListeners.toList().forEach { it(null) }
                }
            }
            failed = true
        }
    }

    @Suppress("DEPRECATION")
    private fun synchronize(start: Long) {
        val locale = if (Build.VERSION.SDK_INT >= 24) app.resources.configuration.locales.toLanguageTags()
            else app.resources.configuration.locale.toLanguageTag()
        val boot = if (Build.VERSION.SDK_INT >= 26)
            Settings.Global.getInt(app.contentResolver, Settings.Global.BOOT_COUNT, -1) else -1
        val old = current?.index ?: readCache()
        val policy = current?.policy ?: readPolicy()
        val sameLocale = old != null && locale == lastLocale
        val incremental = sameLocale && boot >= 0 && boot == lastBoot && Build.VERSION.SDK_INT >= 26
        val delta = if (Build.VERSION.SDK_INT >= 26) pm.getChangedPackages(if (incremental) cursor else 0) else null
        val nextCursor = if (Build.VERSION.SDK_INT >= 26) delta?.sequenceNumber ?: if (incremental) cursor else 0 else 0
        val changed = dirty.toMutableSet()
        if (Build.VERSION.SDK_INT >= 26) delta?.packageNames?.let { changed.addAll(it) }
        val index = when {
            incremental && changed.isEmpty() -> checkNotNull(old)
            incremental -> {
                val rows = checkNotNull(old).byId.toMutableMap()
                for (id in changed) {
                    if (id == app.packageName) continue
                    val pkg = try { pm.getPackageInfo(id, signerFlags()) }
                    catch (_: PackageManager.NameNotFoundException) { null }
                    val row = pkg?.let { item(it, rows[id]) }
                    if (row == null) rows.remove(id) else rows[id] = row
                }
                if (rows == old.byId) old else sorted(rows.values)
            }
            else -> {
                // Older Android and a new boot need one inventory check.
                // Only changed rows need labels, signer parsing and icons.
                val previous = if (sameLocale) old?.byId.orEmpty() else emptyMap()
                val cold = previous.isEmpty()
                val flags = if (cold) signerFlags() else 0
                val installed = pm.getInstalledPackages(flags)
                check(installed.any { it.packageName == app.packageName })
                // A first connect only needs installed IDs and UIDs. It need
                // not wait for localized labels or certificate parsing.
                if (current == null && cold) {
                    val groups = installed.filter { eligible(it) }
                        .groupBy({ checkNotNull(it.applicationInfo).uid }, { it.packageName })
                    val routes = directRoutes(groups, editing ?: policy)
                    main.post { deliverRoutes(routes) }
                    if (app.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0) {
                        Log.i("ExitApps", "initial_routes_ms=" + (SystemClock.elapsedRealtime() - start))
                    }
                }
                val rows = installed.mapNotNull { item(it, previous[it.packageName], cold) }
                if (old != null && sameLocale && rows.size == previous.size &&
                    rows.all { previous[it.id] == it }) old else sorted(rows)
            }
        }
        val write = old !== index || nextCursor != cursor || lastBoot != boot || lastLocale != locale
        cursor = nextCursor
        lastBoot = boot
        lastLocale = locale
        if (current?.index !== index) {
            publish(AppSelection(index, policy, editing ?: policy))
        }
        if (write) writeCache(index)
    }

    private fun sorted(rows: Collection<InstalledApp>) =
        AppIndex(rows.sortedWith(compareBy<InstalledApp> { it.sortKey }.thenBy { it.id }))

    @Suppress("DEPRECATION")
    private fun signerFlags() = if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES
        else PackageManager.GET_SIGNATURES

    private fun eligible(pkg: PackageInfo): Boolean {
        val info = pkg.applicationInfo ?: return false
        return pkg.packageName != app.packageName && info.uid != Process.myUid() &&
            info.flags and ApplicationInfo.FLAG_INSTALLED != 0
    }

    @Suppress("DEPRECATION")
    private fun item(pkg: PackageInfo, old: InstalledApp?, hasSigner: Boolean = true): InstalledApp? {
        if (!eligible(pkg)) return null
        val info = checkNotNull(pkg.applicationInfo)
        val id = pkg.packageName
        val system = info.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
        if (old != null && old.uid == info.uid && old.system == system && old.updated == pkg.lastUpdateTime) return old
        loadedLabels++
        val label = try {
            pm.getApplicationLabel(info).toString().lineSequence().first().trim().take(180).ifEmpty { id }
        } catch (e: RuntimeException) {
            Log.w("ExitApps", "Unreadable label: " + e.javaClass.simpleName)
            id
        }
        val signed = if (hasSigner) pkg else try { pm.getPackageInfo(id, signerFlags()) }
            catch (_: PackageManager.NameNotFoundException) { return null }
        val sig = if (Build.VERSION.SDK_INT >= 28) signed.signingInfo?.apkContentsSigners?.firstOrNull()
            else signed.signatures?.firstOrNull()
        val publisher = if (sig == null) "" else signers.get(sig) ?: try {
            val cert = parser.generateCertificate(sig.toByteArray().inputStream()) as X509Certificate
            SslCertificate(cert).issuedTo.oName.orEmpty().take(160).also { signers.put(sig, it) }
        } catch (e: CertificateException) {
            Log.w("ExitApps", "No signer organization: " + e.javaClass.simpleName)
            ""
        }
        return InstalledApp(id, label, system, info.uid, pkg.lastUpdateTime, publisher)
    }

    private fun readCache(): AppIndex? {
        return try {
            DataInputStream(cache.openRead().buffered()).use { data ->
                require(data.readInt() == 2)
                val boot = data.readInt()
                val seq = data.readInt()
                val locale = data.readUTF()
                val size = data.readInt()
                require(size in 0..50000 && seq >= 0)
                val list = List(size) {
                    InstalledApp(data.readUTF(), data.readUTF(), data.readBoolean(),
                        data.readInt(), data.readLong(), data.readUTF())
                }
                require(data.read() == -1)
                val index = AppIndex(list)
                require(index.byId.size == size)
                lastBoot = boot
                cursor = seq
                lastLocale = locale
                index
            }
        } catch (_: FileNotFoundException) {
            null
        } catch (e: Exception) {
            Log.w("ExitApps", "Rebuilding app cache: " + e.javaClass.simpleName)
            null
        }
    }

    private fun writeCache(index: AppIndex) {
        try {
            val raw = cache.startWrite()
            try {
                val data = DataOutputStream(raw.buffered())
                data.writeInt(2)
                data.writeInt(lastBoot)
                data.writeInt(cursor)
                data.writeUTF(lastLocale)
                data.writeInt(index.apps.size)
                for (app in index.apps) {
                    data.writeUTF(app.id)
                    data.writeUTF(app.label)
                    data.writeBoolean(app.system)
                    data.writeInt(app.uid)
                    data.writeLong(app.updated)
                    data.writeUTF(app.publisher)
                }
                data.flush()
                cache.finishWrite(raw)
            } catch (e: Exception) {
                cache.failWrite(raw)
                throw e
            }
        } catch (e: IOException) {
            Log.w("ExitApps", "Cannot persist app cache: " + e.javaClass.simpleName)
        }
    }
}
