package host.exit.pilot

import android.app.Activity
import android.app.Instrumentation
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ActivityInfo
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.graphics.Bitmap
import android.graphics.Rect
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PatternMatcher
import android.os.SystemClock
import android.view.PixelCopy
import android.view.SurfaceView
import android.view.View
import android.view.ViewGroup
import android.widget.Checkable
import android.widget.EditText
import android.widget.ListView
import android.widget.TextView
import java.security.cert.CertificateFactory
import java.util.Locale
import java.util.concurrent.CountDownLatch
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit

// Separate instrumentation APK. Run with the pilot stopped on a test phone.
// Only change the orientation of our activities, never global device settings.
class ScreenCheck : Instrumentation() {
    private var resumed: Activity? = null // main thread only
    private var stopped: Activity? = null
    private var step = "start"
    private var sourcesOnly = false
    private var archiveCheck = false
    private var scheduleOnly = false
    private var portalOnly = false
    private var routeHistoryOnly = false

    override fun onCreate(arguments: Bundle?) {
        super.onCreate(arguments)
        sourcesOnly = arguments?.getString("releaseSources") == "true"
        archiveCheck = arguments?.getString("releaseArchive") == "true"
        scheduleOnly = arguments?.getString("updateSchedule") == "true"
        portalOnly = arguments?.getString("portalMotion") == "true"
        routeHistoryOnly = arguments?.getString("routeHistory") == "true"
        start()
    }

    override fun callActivityOnResume(activity: Activity) {
        super.callActivityOnResume(activity)
        resumed = activity
    }

    override fun callActivityOnStop(activity: Activity) {
        super.callActivityOnStop(activity)
        stopped = activity
    }

    override fun onStart() {
        val result = Bundle()
        try {
            if (routeHistoryOnly) {
                step = "route history"
                checkRouteHistory(targetContext, result)
                finish(Activity.RESULT_OK, result)
                return
            }
            if (scheduleOnly) {
                checkUpdateSchedule()
                result.putString("updateSchedule","ok")
                finish(Activity.RESULT_OK,result)
                return
            }
            if (sourcesOnly || archiveCheck) {
                sources(result)
                finish(Activity.RESULT_OK,result)
                return
            }
            startActivitySync(Intent(targetContext, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK))
            home(false)
            if (portalOnly) {
                checkPortal(result)
                finish(Activity.RESULT_OK,result)
                return
            }
            checkHomeHandoff()
            result.putString("handoff","second Home receives connection status")
            home(true)
            home(false)
            if (AccessApi.cached(targetContext) == null && !AccessApi.awaiting(targetContext)) {
                await("open account") { views ->
                    views.firstOrNull { it.contentDescription == "Аккаунт · Вход" }?.performClick() == true
                }
                await("two access options") { views ->
                    val cards = views.mapNotNull { it.contentDescription?.toString() }
                    val paid = views.firstOrNull { it.contentDescription?.startsWith("PAID.") == true }
                        ?: return@await false
                    check(cards.any { "до 5 устройств" in it && "FREE" in it })
                    check(cards.none { "VPN" in it || "IPv" in it || "://" in it })
                    check(views.named("У меня уже есть доступ")?.fullyVisible() == true)
                    paid.performClick()
                }
                await("PAID is future only") { views ->
                    if (views.named("Открыть Витрину") == null) return@await false
                    check(views.filterIsInstance<TextView>().any { "ещё не открыты" in it.text })
                    views.named("Назад к доступу")?.performClick() == true
                }
                await("close account") { views ->
                    views.named("У меня уже есть доступ") != null && views.named("Назад")?.performClick() == true
                }
                await("account returned home") { resumed is MainActivity }
                result.putString("account","FREE and PAID passed")
            }
            await("open settings") { views -> views.named("Настройки")?.performClick() == true }
            await("user apps") { views ->
                val list = views.list() ?: return@await false
                val system = views.named("Системные") ?: return@await false
                if (list.childCount == 0) return@await false
                check(!(system as Checkable).isChecked)
                check((0 until list.count).none { list.item(it).system })
                check(views.filterIsInstance<EditText>().single().fullyVisible())
                checkSettings(views,list)
                result.putInt("userApps",list.count)
                list.setSelection(list.count-1)
                true
            }
            await("pinned settings links") { views ->
                val list = views.list() ?: return@await false
                if (list.lastVisiblePosition != list.count-1) return@await false
                checkSettings(views,list)
                views.named("Системные")?.performClick() == true
            }
            checkLink("Благодарности","nova.gratis","/donate/")
            checkLink("Telegram","t.me","/nova_txt/573734")
            result.putString("settings","battery, pinned links and destinations passed")
            var search = ""
            await("system apps") { views ->
                val list = views.list() ?: return@await false
                if (list.childCount == 0 || !list.item(0).system) return@await false
                check((0 until list.count).all { list.item(it).system })
                result.putInt("systemApps",list.count)
                search = list.item(0).id.uppercase(Locale.ROOT)
                views.filterIsInstance<EditText>().single().setText(search)
                true
            }
            for (wide in listOf(false,true,false)) {
                rotate(wide)
                await("restore search and system filter") { views ->
                    val list = views.list() ?: return@await false
                    if (list.childCount == 0 || !list.getChildAt(0).fullyVisible()) return@await false
                    checkSettings(views,list)
                    check((views.named("Системные") as Checkable).isChecked)
                    check(views.filterIsInstance<EditText>().single().text.toString() == search)
                    check((0 until list.count).all { list.item(it).system })
                    check((0 until list.count).any { list.item(it).id.uppercase(Locale.ROOT) == search })
                    true
                }
            }
            await("clear search") { it.named("Очистить поиск")?.performClick() == true }
            await("restore list") { views ->
                val list = views.list() ?: return@await false
                list.count == result.getInt("systemApps") && views.named("Назад")?.performClick() == true
            }
            await("return home") { resumed is MainActivity && it.named("Настройки")?.fullyVisible() == true }
            result.putString("check","screens passed")
            finish(Activity.RESULT_OK,result)
        } catch (e: Exception) {
            result.putString("check","failed at $step (${e.javaClass.simpleName})")
            finish(Activity.RESULT_CANCELED,result)
        }
    }

    // Android can restore Home during package replacement while another
    // launch is arriving. The previous instance stops after the new one starts.
    private fun checkHomeHandoff() {
        lateinit var old: Activity
        runOnMainSync {
            old = checkNotNull(resumed)
            old.startActivity(Intent(old,MainActivity::class.java))
        }
        await("second home") { resumed is MainActivity && resumed !== old && stopped === old }
        Session.post(ViewState("online",running=true))
        await("status after previous home stopped") { views ->
            views.named("Отключить") != null && views.filterIsInstance<TextView>().any { it.text == "Подключено" }
        }
        Session.post(ViewState())
        await("second home disconnect") { it.named("Подключить") != null || it.named("Повторить") != null }
    }

    // Sample the ring in the window separately from the transparent star layer.
    // All states are simulated. No network or VPN is started.
    private fun checkPortal(result: Bundle) {
        check(Build.VERSION.SDK_INT >= 24 && targetContext.packageName == "host.exit.pilot")
        lateinit var layer: SurfaceView
        lateinit var activity: Activity
        val bounds = Rect()
        fun surface(visible: Boolean) {
            await("portal surface visible=$visible") { views ->
                // The normal traversal deliberately excludes invisible children.
                val portal = views.filterIsInstance<PortalView>().single()
                layer = (0 until portal.childCount).map { portal.getChildAt(it) }.filterIsInstance<SurfaceView>().single()
                activity = checkNotNull(resumed)
                val location = IntArray(2)
                portal.getLocationInWindow(location)
                bounds.set(location[0], location[1], location[0]+portal.width, location[1]+portal.height)
                !bounds.isEmpty && if (visible) layer.visibility == View.VISIBLE && layer.holder.surface.isValid
                    else layer.visibility != View.VISIBLE
            }
        }
        fun frame(window: Boolean = false): IntArray {
            val bitmap = Bitmap.createBitmap(316,316,Bitmap.Config.ARGB_8888)
            val done = CountDownLatch(1)
            var status = -1
            val listener = PixelCopy.OnPixelCopyFinishedListener { code -> status = code; done.countDown() }
            val handler = Handler(Looper.getMainLooper())
            if (window && Build.VERSION.SDK_INT >= 26) PixelCopy.request(activity.window,bounds,bitmap,listener,handler)
            else PixelCopy.request(layer,bitmap,listener,handler)
            check(done.await(2,TimeUnit.SECONDS) && status == PixelCopy.SUCCESS)
            return IntArray(316*316).also {
                bitmap.getPixels(it,0,316,0,0,316,316)
                bitmap.recycle()
            }
        }
        fun checkStars(phase: String) {
            step = "star pixels $phase"
            val a = frame()
            SystemClock.sleep(650)
            val b = frame()
            var inside = 0
            var outside = 0
            for (i in a.indices) {
                if (a[i] == b[i]) continue
                val x = i%316-158
                val y = i/316-158
                val rr = x*x+y*y
                if (rr < 90*90) inside++
                if (rr > 105*105) outside++
            }
            check(outside > 60 && inside > 160)
            result.putString("stars-$phase","inside=$inside outside=$outside")
        }
        fun checkRing(phase: String, moving: Boolean) {
            if (Build.VERSION.SDK_INT < 26) return
            step = "ring pixels $phase"
            val a = frame(window = true)
            SystemClock.sleep(430)
            val b = frame(window = true)
            var changed = 0
            for (i in a.indices) {
                val x = i%316-158
                val y = i/316-158
                val rr = x*x+y*y
                if (rr in 44*44..105*105 && a[i] != b[i]) changed++
                // The static orbit strokes are brighter than the empty middle.
                if (phase != "online" && phase != "handover") {
                    if (rr < 40*40) check((a[i] and 255) < 120 && (b[i] and 255) < 120)
                    if (rr in 106*106..139*139) check((a[i] and 255) < 180 && (b[i] and 255) < 180)
                }
            }
            result.putInt("ring-$phase",changed)
            check(if (moving) changed > 1200 else changed == 0)
        }
        fun spin(phase: String) {
            Session.post(ViewState(phase,running=true))
            await("no star layer during $phase") { Session.state.phase == phase && layer.visibility != View.VISIBLE }
            SystemClock.sleep(1150)
            checkRing(phase,true)
        }
        surface(false)
        SystemClock.sleep(500)
        checkRing("stopped",false)
        spin("checking")
        spin("connecting")
        spin("waiting")
        Session.post(ViewState("online",running=true))
        surface(true)
        checkRing("online",false)
        checkStars("online")
        Session.post(ViewState("handover",running=true))
        SystemClock.sleep(3200)
        checkRing("handover",false)
        checkStars("handover")
        Session.post(ViewState("idle",running=true))
        await("parked portal") { layer.visibility != View.VISIBLE }
        spin("waiting")
        Session.post(ViewState("unreachable"))
        await("connection failed") { it.named("Повторить") != null }
        SystemClock.sleep(750)
        checkRing("unreachable",false)
        Session.post(ViewState())
        await("disconnected portal") { it.named("Подключить") != null || it.named("Повторить") != null }
        result.putString("check","continuous spin, stationary rim, star flight, recovery and idle passed")
    }

    // Real Android preferences, a synthetic clock and no network or job overrides.
    private fun checkUpdateSchedule() {
        step = "check interrupted update"
        check(targetContext.packageName == "host.exit.pilot")
        val prefs = targetContext.getSharedPreferences("screen_check_schedule",0)
        val stale = 1_000_000_000L
        val now = stale + 3*CHECK_INTERVAL
        try {
            check(prefs.edit().clear().putLong("success",stale).putLong("attempt",stale).commit())
            check(prefs.updateDue(now,true))
            check(!prefs.beginUpdateCheck(now,true))
            check(!prefs.updateDue(now+1,true))
            check(prefs.updateDue(now+1,false))
            check(prefs.beginUpdateCheck(now+1,false))
            check(!prefs.updateDue(now+2,false) && !prefs.updateDue(now+2,true))
            check(prefs.updateDue(now+1+15*60*1000,false))
            check(prefs.edit().putLong("success",now+1).commit())
            check(!prefs.updateDue(now+1+15*60*1000,false))
            step = "check one-shot update reconnect"
            fun pending(exit: String?, resume: Boolean = true) {
                check(prefs.edit().putLong("started",now).putLong("target",11L)
                    .putBoolean("reconnect",resume).putString("reconnectExit",exit).commit())
            }
            pending("prior")
            check(prefs.takeReconnect(11,now+3000) == "prior")
            check(prefs.takeReconnect(11,now+3001) == null)
            pending(null)
            check(prefs.takeReconnect(11,now+5000) == "")
            pending("prior",false)
            check(prefs.takeReconnect(11,now) == null)
            pending("prior")
            check(prefs.takeReconnect(12,now) == null)
            pending("prior")
            check(prefs.takeReconnect(11,now-1) == null)
            pending("prior")
            check(prefs.takeReconnect(11,now+900001) == null && !prefs.contains("reconnectExit"))
        } finally {
            check(prefs.edit().clear().commit())
        }
    }

    // Explicit field check only. Verify each public source with the installed
    // release's signer. Only releaseArchive downloads the APK. Neither option
    // creates an installation session or logs a URL.
    @Suppress("DEPRECATION")
    private fun sources(result: Bundle) {
        step = "installed release certificate"
        val flags = if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES
            else PackageManager.GET_SIGNATURES
        val info = targetContext.packageManager.getPackageInfo("host.exit",flags)
        val signatures = if (Build.VERSION.SDK_INT >= 28) info.signingInfo?.apkContentsSigners else info.signatures
        val cert = CertificateFactory.getInstance("X.509").generateCertificate(
            checkNotNull(signatures).single().toByteArray().inputStream())
        val http = UpdateHttp()
        val verified = mutableSetOf<String>()
        for ((key,source) in listOf("github" to UPDATE_FEED,"mirror" to NOVA_FEED,"api" to API_FEED)) {
            step = key
            try {
                val release = http.source(source,cert.publicKey)
                verified.add(release.record)
                result.putString(key,release.name + " verified")
            } catch (e: Exception) {
                result.putString(key,e.javaClass.simpleName)
            }
        }
        step = "matching release records"
        check(verified.size == 1)
        result.putString("check","reachable sources agree")
        if (!archiveCheck) return
        step = "signed release download"
        val release = UpdateRelease.verify(verified.single(),cert.publicKey)
        val file = java.io.File(targetContext.cacheDir,"archive-check.apk")
        try {
            http.download(release,file) {}
            check(release.matches(file))
            result.putString("download",release.name + " digest verified")
            step = "Android archive metadata"
            targetContext.updates.verifyPackage(file,release,info)
            result.putString("archive","package, version and current signer verified")
        } finally {
            if (file.exists()) check(file.delete())
        }
    }

    private fun checkSettings(views: List<View>, list: ListView) {
        fun text(value: String) = views.filterIsInstance<TextView>().single { it.text.toString() == value }
        val battery = text("Энергосбережение")
        val search = views.filterIsInstance<EditText>().single()
        check(battery.fullyVisible() && battery.onScreen().bottom <= search.onScreen().top)
        val batteryButton = battery.parent.parent as View
        check(batteryButton.isClickable && batteryButton.isFocusable)
        for (link in listOf(text("Благодарности"),text("Telegram"))) {
            check(link.fullyVisible() && link.isClickable && link.isFocusable)
            check(link.onScreen().top >= list.onScreen().bottom)
        }
    }

    // Intercept the exact public URL. Never open a personal browser or Telegram in the test.
    private fun checkLink(label: String, host: String, path: String) {
        val filter = IntentFilter(Intent.ACTION_VIEW).apply {
            addCategory(Intent.CATEGORY_BROWSABLE)
            addDataScheme("https")
            addDataAuthority(host,null)
            addDataPath(path,PatternMatcher.PATTERN_LITERAL)
        }
        val monitor = addMonitor(filter,null,true)
        try {
            await("link $label") { views ->
                views.filterIsInstance<TextView>().single { it.text.toString() == label }.performClick()
            }
            check(monitor.hits == 1)
        } finally {
            removeMonitor(monitor)
        }
    }

    private fun rotate(wide: Boolean) {
        // Android 16 can ignore app orientation requests on large displays.
        if (android.os.Build.VERSION.SDK_INT >= 36 &&
            targetContext.resources.configuration.smallestScreenWidthDp >= 600) return
        val orientation = if (wide) Configuration.ORIENTATION_LANDSCAPE else Configuration.ORIENTATION_PORTRAIT
        val requested = if (wide) ActivityInfo.SCREEN_ORIENTATION_LANDSCAPE else ActivityInfo.SCREEN_ORIENTATION_PORTRAIT
        await("rotate $wide") {
            val activity = checkNotNull(resumed)
            if (activity.requestedOrientation != requested) activity.requestedOrientation = requested
            activity.resources.configuration.orientation == orientation &&
                (activity.window.decorView.width > activity.window.decorView.height) == wide
        }
    }

    private fun home(wide: Boolean) {
        rotate(wide)
        await("home layout $wide") { views ->
            val labels = views.filterIsInstance<TextView>().map { it.text.toString() }
            val action = views.named("Подключить") ?: views.named("Повторить") ?: return@await false
            val settings = views.named("Настройки") ?: return@await false
            val portal = views.filterIsInstance<PortalView>().single()
            check(labels.size == 5 && labels.containsAll(listOf("exit.host","Настройки")))
            check(views.any { it.contentDescription?.startsWith("Аккаунт · ") == true && it.fullyVisible() })
            check(labels.none { it.contains("://") || it.contains("IPv") || it.contains("устройств") })
            action.fullyVisible() && settings.fullyVisible() && portal.fullyVisible() &&
                settings.onScreen().top >= action.onScreen().bottom
        }
    }

    private fun View.onScreen() = Rect().also { getGlobalVisibleRect(it) }
    private fun View.fullyVisible() = onScreen().let { width > 0 && height > 0 && it.width() == width && it.height() == height }
    private fun List<View>.named(value: String) = firstOrNull { it.contentDescription == value && it.isEnabled }
    private fun List<View>.list() = filterIsInstance<ListView>().singleOrNull()
    private fun ListView.item(i: Int) = getItemAtPosition(i) as InstalledApp
    private fun View.collect(views: MutableList<View>) {
        if (visibility != View.VISIBLE) return
        views.add(this)
        if (this is ViewGroup) for (i in 0 until childCount) getChildAt(i).collect(views)
    }

    private fun await(label: String, condition: (List<View>) -> Boolean) {
        step = label
        val deadline = SystemClock.elapsedRealtime() + 8000
        do {
            val test = FutureTask {
                val activity = resumed ?: return@FutureTask false
                val root = activity.window.decorView
                if (!root.isLaidOut || !root.hasWindowFocus() || root.isLayoutRequested) return@FutureTask false
                val views = mutableListOf<View>()
                root.collect(views)
                condition(views)
            }
            runOnMainSync(test)
            if (test.get()) return
            SystemClock.sleep(80)
        } while (SystemClock.elapsedRealtime() < deadline)
        error("Timed out")
    }
}
