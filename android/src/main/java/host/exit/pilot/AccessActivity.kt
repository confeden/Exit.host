package host.exit.pilot

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Intent
import android.graphics.Color
import android.net.Uri
import android.os.Bundle
import android.os.Process
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors

class AccessActivity : Activity() {
    private lateinit var body: LinearLayout
    private lateinit var scroll: ScrollView
    private val worker = Executors.newSingleThreadExecutor()
    private var generation = 0
    private var refreshAfterGroup = false
    private var completingLogin = false
    private var confirming = false
    private var launched = false
    private var busy = false
    private val local get() = applicationContext

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = FrameLayout(this)
        root.addView(Sky(this),FrameLayout.LayoutParams(-1,-1))
        scroll = ScrollView(this).apply { isFillViewport = true }
        val wrapper = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
        }
        body = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding(dp(18),dp(10),dp(18),dp(26))
        }
        wrapper.addView(body,LinearLayout.LayoutParams(minOf(dp(470),resources.displayMetrics.widthPixels),-2))
        scroll.addView(wrapper,FrameLayout.LayoutParams(-1,-2))
        root.addView(scroll,FrameLayout.LayoutParams(-1,-1))
        prepare(root,scroll)
        refreshAfterGroup = savedInstanceState?.getBoolean("group") == true
        completingLogin = savedInstanceState?.getBoolean("completing") == true
        if (intent.action == Intent.ACTION_VIEW) accept(intent)
        else begin()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        if (intent.action == Intent.ACTION_VIEW) accept(intent)
    }

    private fun accept(input: Intent) {
        val uri = input.data
        val fragment = uri?.encodedFragment ?: input.getStringExtra("return")
        setIntent(Intent(this,AccessActivity::class.java))
        if (uri?.scheme != "https" || uri.encodedAuthority != "exit.host" || uri.encodedPath != "/open" ||
            uri.query != null || fragment == null || fragment.length != 65) {
            if (!busy) error("expired")
            return
        }
        task("Проверяем вход",{
            AccessApi.receive(local,fragment)
            AccessApi.preview(local)
        },::confirm)
    }

    override fun onSaveInstanceState(outState: Bundle) {
        outState.putBoolean("group",refreshAfterGroup)
        outState.putBoolean("completing",completingLogin)
        super.onSaveInstanceState(outState)
    }

    override fun onResume() {
        super.onResume()
        if (launched && refreshAfterGroup && !busy) {
            refreshAfterGroup = false
            refresh()
        }
        launched = true
    }

    override fun onDestroy() {
        if (isFinishing && confirming && !busy) AccessApi.cancel(local)
        generation++
        worker.shutdownNow()
        super.onDestroy()
    }

    private fun begin() {
        when {
            AccessApi.returned(this) -> task("Проверяем вход",{ AccessApi.preview(local) },::confirm)
            AccessApi.awaiting(this) -> waiting()
            AccessApi.cached(this) != null -> refresh()
            else -> choose()
        }
    }

    private fun layout(height: Int = -2, gap: Int = 0) = LinearLayout.LayoutParams(-1,height).apply {
        topMargin = dp(gap)
    }

    private fun page(title: String, note: String = "") {
        confirming = false
        body.removeAllViews()
        val bar = FrameLayout(this)
        val back = label("",18f).apply {
            gravity = Gravity.CENTER
            contentDescription = "Назад"
            isFocusable = true
            background = tappable(shape(Color.TRANSPARENT,24),24)
            setCompoundDrawablesWithIntrinsicBounds(Symbol(Glyph.BACK,dp(22),bright),null,null,null)
            setPadding(dp(12),0,0,0)
            setOnClickListener { finish() }
            focusRing()
        }
        bar.addView(back,FrameLayout.LayoutParams(dp(48),dp(48),Gravity.START or Gravity.CENTER_VERTICAL))
        bar.addView(label(brand(),26f,bright,true).apply { gravity=Gravity.CENTER },
            FrameLayout.LayoutParams(-2,-2,Gravity.CENTER))
        body.addView(bar,layout(dp(54)))
        body.addView(label(title,26f,bright,true).apply {
            gravity=Gravity.CENTER
            accessibilityLiveRegion=View.ACCESSIBILITY_LIVE_REGION_POLITE
            letterSpacing=-.025f
        },layout(gap=25))
        if (note.isNotBlank()) description(note)
        scroll.scrollTo(0,0)
    }

    private fun description(note: String) {
        body.addView(label(note,15f,muted).apply {
            gravity=Gravity.CENTER
            setLineSpacing(dp(2).toFloat(),1f)
        },layout(gap=12))
    }

    private fun action(text: String, primary: Boolean = false, callback: () -> Unit) {
        val item = object: TextView(this) {
            override fun getAccessibilityClassName() = Button::class.java.name
        }.apply {
            this.text=text
            textSize=16f
            typeface=Type.face(context,true)
            setTextColor(if (primary) ink else mint)
            setPadding(dp(15),dp(13),dp(15),dp(13))
            minHeight=dp(52)
            gravity=Gravity.CENTER
            isFocusable=true
            contentDescription=text
            background=tappable(shape(if (primary) mint else 0x153bcfac,27),27,primary)
            setOnClickListener { if (!busy) callback() }
            focusRing(27)
        }
        body.addView(item,layout(gap=13))
    }

    private fun card(title: String, subtitle: String, accent: Int, click: (() -> Unit)? = null) {
        val panel = LinearLayout(this).apply {
            orientation=LinearLayout.VERTICAL
            setPadding(dp(21),dp(17),dp(20),dp(17))
            val surface=shape(0x1d6dc2ae,22,0x405ebda5)
            background=if (click==null) surface else tappable(surface,22)
            if (click!=null) {
                isFocusable=true
                contentDescription="$title. $subtitle"
                setOnClickListener { if (!busy) click() }
                focusRing(22)
            }
        }
        panel.addView(label(title,18f,accent,true),layout())
        panel.addView(label(subtitle,15f,muted).apply { setLineSpacing(dp(2).toFloat(),1f) },layout(gap=6))
        body.addView(panel,layout(gap=15))
    }

    private fun choose() {
        page("Выберите доступ","Один аккаунт Telegram для Exit.host и Витрины")
        card("FREE   ›","Бессрочно · до 5 устройств\nПолучить в группе Nova",mint) { login(false) }
        card("PAID","Скоро в Витрине · личная поддержка",0xffffdaa2.toInt()) { store() }
        action("У меня уже есть доступ") { login(true) }
    }

    private fun store() {
        page("PAID","Продажи Exit.host ещё не открыты. Когда подписка появится, она будет в том же кабинете, что и заказы AI Unlocker.")
        action("Открыть Витрину",true) { external(AccessApi.SHOP) }
        action("Назад к доступу") { begin() }
    }

    private fun login(restore: Boolean) {
        task("Открываем Telegram",{ AccessApi.start(local,restore) }, {
            waiting()
            external(it)
        })
    }

    private fun waiting() {
        page("Вход через Telegram","В личном чате с ботом Витрины нажмите «Старт», затем «Вернуться в Exit.host».")
        action("Открыть Telegram",true) {
            if (AccessApi.awaiting(local)) external(AccessApi.pendingUrl(local)) else login(AccessApi.restoring(local))
        }
        action("Отменить вход") { AccessApi.cancel(local); begin() }
    }

    private fun confirm(view: JSONObject) {
        completingLogin = true
        val switch = view.getBoolean("switch")
        page("Это ваш аккаунт?",view.getString("account") + " · Telegram")
        confirming = true
        if (switch) description("На этом устройстве будет выполнен выход из предыдущего аккаунта.")
        if (view.getBoolean("replace")) {
            description("Заняты все пять мест. Выберите устройство, которое хотите заменить.")
            devices(view,true)
        } else {
            action(if (switch) "Сменить аккаунт" else "Да, это я",true) { bind(view,"") }
        }
    }

    private fun bind(preview: JSONObject, target: String) {
        val restore = AccessApi.restoring(local)
        task("Сохраняем доступ",{AccessApi.bind(local,preview.getBoolean("switch"),target)}, { view ->
            if (preview.getBoolean("switch")) stopActive()
            if (view.optString("tier")=="NONE" && !restore) {
                claim()
                openGroup()
            } else account(view)
        })
    }

    private fun claim(cached: Boolean = false) {
        page("Получите FREE", if (cached) "Пока не удалось проверить доступ. Попробуйте ещё раз."
            else "В группе Nova нажмите «Получить FREE» и вернитесь в приложение.")
        action("Открыть группу Nova",true) { openGroup() }
        action("Проверить доступ") { refresh() }
    }

    private fun openGroup() {
        completingLogin = true
        refreshAfterGroup=true
        external(AccessApi.INVITATION)
    }

    private fun refresh() {
        val pending = AccessApi.tier(local) == "NONE"
        task("Проверяем доступ",{AccessApi.sync(local)},{ view ->
            if (pending && view.optString("tier") != "NONE") completingLogin = true
            account(view)
        },true)
    }

    private fun account(view: JSONObject, cached: Boolean = false) {
        val tier = view.getString("tier")
        if (tier=="UNBOUND") {
            completingLogin = false
            stopActive()
            choose()
            return
        }
        val paid = tier=="PAID"
        val active = paid || tier=="FREE"
        if (completingLogin && active && !cached) {
            home()
            return
        }
        if (completingLogin && !active) {
            claim(cached)
            return
        }
        val text = when {
            paid -> "PAID · до " + date(view.getLong("paid_until"))
            active -> "FREE · бессрочно"
            else -> "Получите FREE"
        }
        page(text,view.getString("account") + " · Telegram")
        if (cached) description("Показаны сохранённые данные. Обновить доступ пока не удалось.")
        if (active) {
            if (view.optBoolean("full") && !cached) description("Все места сейчас заняты. Попробуйте подключиться чуть позже.")
            action("К подключению",true) { home() }
            if (!paid) action("Обсуждение в Nova") { external(AccessApi.TOPIC) }
        } else {
            description("В теме Exit.host нажмите «Получить FREE» в закреплённом сообщении. Затем вернитесь сюда.")
            action("Открыть группу Nova",true) { openGroup() }
        }
        if (view.optString("order").isNotEmpty()) {
            action(if (paid) "Чат с поддержкой" else "Помощь с прошлым заказом") {
                external(AccessApi.SHOP + "#chat=" + Uri.encode(view.getString("order")))
            }
        }
        if (!active || cached) action("Обновить доступ") { refresh() }
        action("Мои устройства  ·  " + view.getJSONArray("devices").length() + " из " + view.getInt("limit")) {
            page("Мои устройства","К одному аккаунту можно привязать до пяти устройств.")
            devices(view,false)
            action("Назад к доступу") { account(view,cached) }
        }
        if (!paid) action("PAID  ·  скоро") { store() }
        else action("Мои заказы") { external(AccessApi.SHOP) }
        action("Другой аккаунт") { login(true) }
    }

    private fun date(seconds: Long) = SimpleDateFormat("dd.MM.yyyy",Locale.ROOT).format(Date(seconds*1000L))

    private fun devices(view: JSONObject, replacing: Boolean) {
        val list = view.getJSONArray("devices")
        for (i in 0 until list.length()) {
            val device = list.getJSONObject(i)
            val name = device.getString("name")
            val here = device.getBoolean("here")
            val operation = if (replacing) "Заменить" else if (here) "Выйти" else "Отвязать"
            val added = date(device.getLong("since"))
            card(name + if (here) "  ·  здесь" else "", "$added   ·   $operation",bright) {
                page(if (here) "Выйти из аккаунта?" else "$operation устройство?",
                    "$name · $added\nДоступ на этом устройстве прекратится. Ваш аккаунт сохранится.")
                confirming = replacing
                action(operation,true) {
                    if (replacing) bind(view,device.getString("id"))
                    else task("Обновляем список",{AccessApi.remove(local,device.getString("id"))},{ account(it) })
                }
                action("Отмена") { if (replacing) confirm(view) else account(view) }
            }
        }
    }

    private fun stopActive() {
        if (Session.state.running) startService(Intent(this,TunnelService::class.java).setAction(TunnelService.STOP))
    }

    private fun home() {
        startActivity(Intent(this,MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP))
        finish()
    }

    private fun external(url: String) {
        try {
            startActivity(Intent(Intent.ACTION_VIEW,Uri.parse(url)).addCategory(Intent.CATEGORY_BROWSABLE))
        } catch (_: ActivityNotFoundException) {
            error("browser")
        }
    }

    private fun error(code: String) {
        val details = when (code) {
            "clock" -> "Проверьте дату и время на устройстве."
            "expired","changed","confirm" -> "Начните вход заново на этом устройстве. Ссылку из Telegram можно использовать только один раз."
            "busy" -> "Слишком много попыток. Попробуйте снова через минуту."
            "browser" -> "Установите Telegram или браузер, чтобы открыть ссылку."
            else -> "Проверьте подключение к интернету и попробуйте ещё раз."
        }
        page("Не удалось продолжить",details)
        if (AccessApi.returned(local)) {
            // A successful binding may have lost its response. Read the
            // current account with the device key without replaying approval.
            action("Проверить привязку",true) {
                task("Проверяем доступ",{ AccessApi.sync(local) }, { view ->
                    AccessApi.cancel(local)
                    account(view)
                })
            }
        }
        action("Начать заново",true) { AccessApi.cancel(local); begin() }
        action("На главную") { home() }
    }

    private fun <T> task(title: String, job: () -> T, done: (T) -> Unit, allowCached: Boolean = false) {
        val id=++generation
        busy=true
        page(title)
        worker.execute {
            Process.setThreadPriority(Process.THREAD_PRIORITY_BACKGROUND)
            val result=runCatching(job)
            runOnUiThread {
                if (isFinishing || isDestroyed || generation!=id) return@runOnUiThread
                busy=false
                result.fold(done) { e ->
                    android.util.Log.w("ExitPilot","Account request failed: " + e.javaClass.simpleName)
                    val saved=if (allowCached) AccessApi.cached(local) else null
                    if (saved!=null) account(saved,true) else error((e as? AccessFailure)?.code ?: "unavailable")
                }
            }
        }
    }
}
