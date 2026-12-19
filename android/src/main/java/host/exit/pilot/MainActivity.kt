package host.exit.pilot

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Process
import android.util.Log
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import java.util.concurrent.Executors

class MainActivity : Activity() {
    private val worker = Executors.newSingleThreadExecutor()
    private lateinit var portal: PortalView
    private lateinit var status: TextView
    private lateinit var action: FrameLayout
    private lateinit var actionText: TextView
    private lateinit var access: TextView
    private lateinit var updateButton: FrameLayout
    private val sessionObserver: (ViewState) -> Unit = ::render
    private val updateOffer: (Boolean) -> Unit = { available ->
        updateButton.visibility = if (available) View.VISIBLE else View.GONE
    }
    private var needsAccess = false
    private var ready = false
    private var loading = false
    private var loaded = false
    private var starting = false
    private var requesting = false
    private var stopping = false
    private var started = false
    private var displayedTier: String? = null
    private var lastPhase = ""
    private var lastRunning = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = FrameLayout(this)
        root.addView(Sky(this), FrameLayout.LayoutParams(-1,-1))
        val content = FrameLayout(this)
        root.addView(content,FrameLayout.LayoutParams(-1,-1))
        val scroll = ScrollView(this).apply {
            isFillViewport = true
            isVerticalScrollBarEnabled = false
            overScrollMode = View.OVER_SCROLL_IF_CONTENT_SCROLLS
        }
        content.addView(scroll, FrameLayout.LayoutParams(-1,-1))
        val size = resources.configuration
        val wide = size.screenWidthDp > size.screenHeightDp && size.screenHeightDp < 600
        val compact = size.screenHeightDp < 680
        val row = LinearLayout(this).apply {
            orientation = if (wide) LinearLayout.HORIZONTAL else LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(dp(18), dp(if (compact) 10 else 20), dp(18), dp(if (compact) 8 else 16))
        }
        scroll.addView(row, FrameLayout.LayoutParams(-1,-2))
        val body = if (wide) LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
        } else row
        val maxWidth = minOf(dp(308), dp(size.screenWidthDp - 66))
        fun space(weight: Float, minimum: Int) {
            body.addView(View(this), LinearLayout.LayoutParams(1,dp(minimum),weight))
        }
        val header = label(brand(), if (wide) 29f else 34f, bright, true).apply {
            gravity = Gravity.CENTER
            letterSpacing = -.05f
            contentDescription = "Exit.host"
        }
        val banner = FrameLayout(this)
        banner.addView(header, FrameLayout.LayoutParams(-2,-2,Gravity.CENTER))
        access = label("Вход",13f,mint,true).apply {
            gravity = Gravity.CENTER
            isFocusable = true
            background = tappable(shape(0x163bcfac,20,0x346cc7ae),20)
            setOnClickListener { account() }
            focusRing(20)
        }
        val narrow = (if (wide) size.screenWidthDp / 2 else size.screenWidthDp) < 356 || size.fontScale > 1.15f
        if (narrow) {
            (header.layoutParams as FrameLayout.LayoutParams).gravity = Gravity.START or Gravity.CENTER_VERTICAL
            header.textSize = 25f
        }
        banner.addView(access,FrameLayout.LayoutParams(dp(69),dp(45),Gravity.END or Gravity.CENTER_VERTICAL))
        body.addView(banner,LinearLayout.LayoutParams(-1,dp(50)).apply { topMargin = dp(if (compact) 0 else 4) })
        space(1f, if (wide) 16 else 5)
        portal = PortalView(this)
        if (wide) {
            val side = dp(minOf(size.screenHeightDp - 54, size.screenWidthDp / 2 - 30, 400).coerceAtLeast(150))
            row.addView(portal, LinearLayout.LayoutParams(side,side))
            row.addView(body, LinearLayout.LayoutParams(0,-1,1f).apply { marginStart = dp(8) })
        } else {
            val side = dp(minOf(size.screenWidthDp-36, (size.screenHeightDp*.425f).toInt(), 392))
            body.addView(portal, LinearLayout.LayoutParams(side, side))
            space(.18f, 4)
        }
        status = label("Отключено", if (compact) 24f else 28f, bright, true).apply {
            gravity = Gravity.CENTER
            letterSpacing = -.025f
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        body.addView(status, LinearLayout.LayoutParams(-1,-2))
        space(.58f, if (compact) 17 else 25)
        actionText = label("Подключить", 18f, ink, true).apply {
            gravity = Gravity.CENTER
            compoundDrawablePadding = dp(10)
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        }
        action = button().apply {
            addView(actionText, FrameLayout.LayoutParams(-2,-2,Gravity.CENTER))
            setOnClickListener { toggle() }
            focusRing(34)
        }
        body.addView(action, LinearLayout.LayoutParams(if (wide) -1 else maxWidth,dp(62)))
        updateButton = button().apply {
            visibility = View.GONE
            contentDescription = "Обновить приложение"
            background = tappable(shape(0x193fd4ac,24,0x6976d6bc),24)
            addView(label("Обновить приложение",15f,mint,true).apply {
                gravity = Gravity.CENTER
                importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
            },FrameLayout.LayoutParams(-1,-1))
            setOnClickListener { startActivity(Intent(this@MainActivity,UpdateActivity::class.java)) }
            focusRing(24)
        }
        body.addView(updateButton,LinearLayout.LayoutParams(if (wide) -1 else maxWidth,dp(48)).apply {
            topMargin = dp(12)
        })
        space(1.33f, if (compact) 10 else 20)
        val settings = button().apply {
            contentDescription = "Настройки"
            background = tappable(shape(Color.TRANSPARENT,26),26)
            addView(label("Настройки",16f,muted, true).apply {
                setCompoundDrawablesWithIntrinsicBounds(Symbol(Glyph.SETTINGS,dp(20),muted),null,null,null)
                compoundDrawablePadding = dp(9)
                importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
            }, FrameLayout.LayoutParams(-2,-2,Gravity.CENTER))
            setOnClickListener { startActivity(Intent(this@MainActivity, DirectAppsActivity::class.java)) }
            focusRing()
        }
        body.addView(settings, LinearLayout.LayoutParams(dp(184),dp(52)))
        prepare(root, content = content)
        render(Session.state)
    }

    private fun button() = object : FrameLayout(this@MainActivity) {
        init {
            isClickable = true
            isFocusable = true
        }
        override fun getAccessibilityClassName() = Button::class.java.name
    }

    override fun onStart() {
        super.onStart()
        started = true
        Session.observer = sessionObserver
        portal.foreground(true)
        updateAccount()
        render(Session.state)
        catalog.checkForChanges()
        updates.observe(updateOffer)
        loadEnrollment()
    }

    override fun onResume() {
        super.onResume()
        // A fast Telegram confirmation may resume Home without another onStart.
        if (displayedTier != AccessApi.tier(this)) {
            updateAccount()
            loadEnrollment()
            render(Session.state)
        }
    }

    private fun updateAccount() {
        displayedTier = AccessApi.tier(this)
        access.text = when (displayedTier) {
            "FREE" -> "FREE"
            "PAID" -> "PAID"
            "NONE" -> "Доступ"
            else -> "Вход"
        }
        access.contentDescription = "Аккаунт · " + access.text
    }

    override fun onStop() {
        started = false
        updates.remove(updateOffer)
        // A newly opened Home can subscribe before the previous one stops.
        if (Session.observer === sessionObserver) Session.observer = null
        portal.foreground(false)
        super.onStop()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) offerNotifications()
    }

    private fun offerNotifications() {
        if (Build.VERSION.SDK_INT < 33 || packageName != "host.exit" || !started ||
            !hasWindowFocus() || Session.state.phase != "online" ||
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED) return
        // Ask once, with a working connection. Declining never blocks access,
        // the in-app button or a future user-initiated installation.
        val prefs = updates.prefs
        if (prefs.getBoolean("asked_notifications",false)) return
        prefs.edit().putBoolean("asked_notifications",true).apply()
        requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS),12)
    }

    override fun onDestroy() {
        worker.shutdownNow()
        super.onDestroy()
    }

    private fun loadEnrollment(connectWhenReady: Boolean = false) {
        if (loading) return
        loading = true
        if (connectWhenReady) render(Session.state)
        worker.execute {
            Process.setThreadPriority(Process.THREAD_PRIORITY_BACKGROUND)
            val tier = AccessApi.tier(applicationContext)
            val missing = tier != "FREE" && tier != "PAID" &&
                (packageName == "host.exit" || !Enrollment.paired(applicationContext))
            if (missing && packageName == "host.exit.pilot") {
                // The debug USB enrollment helper needs the public certificate
                // on first launch, before an operator has installed a root.
                try {
                    Enrollment.identity(applicationContext)
                } catch (e: Exception) {
                    Log.w("ExitPilot", "Debug identity unavailable: " + e.javaClass.simpleName)
                }
            }
            val ok = if (missing) false else try {
                Enrollment.load(applicationContext)
                true
            } catch (e: Exception) {
                try {
                    check(!Session.state.running)
                    val cm = getSystemService(ConnectivityManager::class.java)
                    val network = checkNotNull(cm.activeNetwork)
                    check(cm.getNetworkCapabilities(network)?.permitsTransport() == true)
                    Enrollment.discover(applicationContext, network.networkHandle, AndroidPlatform(cm,null) {}, false)
                    true
                } catch (failure: Exception) {
                    Log.w("ExitPilot", "Enrollment unavailable: " + failure.javaClass.simpleName)
                    false
                }
            }
            runOnUiThread {
                if (isDestroyed || isFinishing) return@runOnUiThread
                loading = false
                if (tier != AccessApi.tier(applicationContext)) {
                    if (started) {
                        updateAccount()
                        loadEnrollment()
                    }
                    return@runOnUiThread
                }
                loaded = true
                needsAccess = missing
                ready = ok
                if (ok && Session.state.running) Session.reloadProfile?.invoke()
                render(Session.state)
                if (ok && started && connectWhenReady && !Session.state.running) toggle()
            }
        }
    }

    private fun render(state: ViewState) {
        if (state.running) starting = false
        if (!state.running) stopping = false
        if (lastRunning && !state.running && started) loadEnrollment()
        val running = state.running || starting
        val phase = when {
            stopping -> "stopping"
            starting -> "connecting"
            !running && loaded && !ready && !needsAccess -> if (loading) "loading" else "unavailable"
            else -> state.phase
        }
        if (lastPhase != phase) {
            lastPhase = phase
            if (phase == "unbound") updateAccount()
            val online = phase == "online" || phase == "handover"
            status.text = when (phase) {
                "stopping" -> "Отключаемся"
                "loading" -> "Подготовка"
                "unavailable" -> "Подключение недоступно"
                "connecting" -> "Подключаемся"
                else -> state.title
            }
            status.setTextColor(if (online) mint else bright)
            portal.state(phase)
            if (online) offerNotifications()
        }
        val caption = when {
            state.preparing -> "Отменить"
            running -> "Отключить"
            phase == "unreachable" || phase == "wifi-reconnect" || (loaded && !ready && !needsAccess) -> "Повторить"
            else -> "Подключить"
        }
        if (lastRunning != running || action.contentDescription != caption) {
            lastRunning = running
            action.contentDescription = caption
            actionText.text = caption
            actionText.setTextColor(if (running) bright else ink)
            actionText.setCompoundDrawablesWithIntrinsicBounds(
                Symbol(Glyph.POWER,dp(21),if (running) mint else ink),null,null,null)
            val fill = if (running) shape(0x293d7669,32,0x8395d8bb.toInt())
            else GradientDrawable(GradientDrawable.Orientation.TL_BR,
                intArrayOf(0xffd9fbcd.toInt(),0xffb3efcf.toInt(),0xff9ee4d4.toInt())).apply {
                cornerRadius = dp(32).toFloat()
                setStroke(maxOf(1,dp(1)),0x70edffed)
            }
            action.background = tappable(fill,32,!running)
            action.elevation = if (running) 0f else dp(5).toFloat()
        }
        action.isEnabled = !requesting && !stopping && !starting && (state.running || loaded && !loading)
        action.alpha = if (action.isEnabled || running) 1f else .68f
    }

    private fun account() = startActivity(Intent(this,AccessActivity::class.java))

    private fun toggle() {
        if (Session.state.running) {
            stopping = true
            service(TunnelService.STOP)
            return
        }
        if (needsAccess) {
            account()
            return
        }
        if (!ready) {
            loadEnrollment(connectWhenReady = true)
            return
        }
        val approval = VpnService.prepare(this)
        if (approval != null) {
            requesting = true
            render(Session.state)
            @Suppress("DEPRECATION")
            startActivityForResult(approval, 11)
        } else service(TunnelService.START)
    }

    @Deprecated("Platform VPN consent callback")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 11) {
            requesting = false
            if (resultCode == RESULT_OK) service(TunnelService.START)
            else {
                render(Session.state)
                Toast.makeText(this, R.string.permission_denied, Toast.LENGTH_LONG).show()
            }
        }
    }

    private fun service(action: String) {
        val intent = Intent(this,TunnelService::class.java).setAction(action)
        starting = action == TunnelService.START
        if (starting) intent.putExtra(TunnelService.MANUAL, true)
        render(Session.state)
        try {
            if (starting && Build.VERSION.SDK_INT >= 26) startForegroundService(intent)
            else startService(intent)
        } catch (e: RuntimeException) {
            starting = false
            stopping = false
            render(Session.state)
            Log.e("ExitPilot", "Cannot start service command: " + e.javaClass.simpleName)
            Toast.makeText(this, "Не удалось изменить подключение", Toast.LENGTH_LONG).show()
        }
    }
}
