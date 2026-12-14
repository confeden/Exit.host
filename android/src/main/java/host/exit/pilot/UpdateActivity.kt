package host.exit.pilot

import android.app.Activity
import android.app.NotificationManager
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.util.Log
import android.view.Gravity
import android.view.View
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView

// Not exported. Only the update button and the immutable update notification
// can start this flow. No caller-supplied URL, path or package is accepted.
class UpdateActivity : Activity() {
    private val flow get() = updates.installer
    private lateinit var status: TextView
    private lateinit var progress: ProgressBar
    private lateinit var retry: TextView
    private var asked = false
    private val observe: () -> Unit = { render() }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        asked = savedInstanceState?.getBoolean("asked") ?: false
        getSystemService(NotificationManager::class.java).cancel(AppUpdates.NOTICE)
        val root = FrameLayout(this)
        root.addView(Sky(this),FrameLayout.LayoutParams(-1,-1))
        val scroll = ScrollView(this).apply { isFillViewport = true }
        root.addView(scroll,FrameLayout.LayoutParams(-1,-1))
        val body = LinearLayout(this).apply {
            gravity = Gravity.CENTER
            orientation = LinearLayout.VERTICAL
            setPadding(dp(22),dp(16),dp(22),dp(16))
        }
        scroll.addView(body,FrameLayout.LayoutParams(-1,-2))
        val width = minOf(dp(332),resources.displayMetrics.widthPixels-dp(56))
        body.addView(label(brand(),32f,bright,true))
        status = label("",17f,bright,true).apply {
            gravity = Gravity.CENTER
            minLines = 2
        }
        body.addView(status,LinearLayout.LayoutParams(width,-2).apply { topMargin = dp(18) })
        progress = ProgressBar(this,null,android.R.attr.progressBarStyleHorizontal).apply { max = 100 }
        body.addView(progress,LinearLayout.LayoutParams(width,dp(22)).apply { topMargin = dp(10) })
        retry = label("Повторить",16f,ink,true).apply {
            gravity = Gravity.CENTER
            isFocusable = true
            focusRing(26)
            background = tappable(shape(mint,26),26,true)
            setOnClickListener {
                asked = false
                flow.begin()
            }
        }
        body.addView(retry,LinearLayout.LayoutParams(width,dp(52)).apply { topMargin = dp(12) })
        val close = label("Назад",15f,muted,true).apply {
            gravity = Gravity.CENTER
            isFocusable = true
            focusRing()
            background = tappable(shape(0,24),24)
            setOnClickListener { finish() }
        }
        body.addView(close,LinearLayout.LayoutParams(dp(140),dp(50)).apply { topMargin = dp(12) })
        prepare(root,scroll)
    }

    override fun onResume() {
        super.onResume()
        flow.observer = observe
        if (flow.stage == InstallStage.IDLE) flow.begin() else render()
    }

    override fun onPause() {
        if (flow.observer === observe) flow.observer = null
        super.onPause()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        outState.putBoolean("asked",asked)
        super.onSaveInstanceState(outState)
    }

    override fun onDestroy() {
        if (isFinishing && !isChangingConfigurations && flow.observer == null) flow.leave()
        super.onDestroy()
    }

    private fun render() {
        if (isFinishing || isDestroyed) return
        val stage = flow.stage
        retry.visibility = if (stage == InstallStage.RETRY) View.VISIBLE else View.GONE
        progress.visibility = if (stage == InstallStage.RETRY) View.GONE else View.VISIBLE
        progress.isIndeterminate = stage != InstallStage.DOWNLOAD || flow.percent == 0
        progress.progress = flow.percent
        status.text = when (stage) {
            InstallStage.IDLE -> "Подготовка обновления"
            InstallStage.DOWNLOAD -> when (flow.percent) {
                0 -> "Загружаем обновление"
                100 -> "Проверяем обновление"
                else -> "Загрузка · ${flow.percent} %"
            }
            InstallStage.READY -> "Обновление готово"
            InstallStage.APPLYING -> "Устанавливаем обновление"
            InstallStage.CONFIRM -> "Подтвердите установку в Android"
            InstallStage.RETRY -> flow.message
            InstallStage.DONE -> "Приложение обновлено"
        }
        if (stage == InstallStage.DONE) finish()
        if (stage == InstallStage.CONFIRM) {
            val intent = checkNotNull(flow.confirmation)
            flow.prompting()
            open(intent,"Не удалось открыть установщик Android.")
        }
        if (stage != InstallStage.READY) return
        if (Build.VERSION.SDK_INT >= 26 && !packageManager.canRequestPackageInstalls()) {
            if (asked) {
                flow.failed("Для обновления разрешите установку из Exit.host в настройках Android.")
                return
            }
            asked = true
            open(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,Uri.fromParts("package",packageName,null)),
                "Откройте настройки Android и разрешите установку из Exit.host.")
        } else flow.install()
    }

    private fun open(intent: Intent, failure: String) {
        try {
            startActivity(intent)
        } catch (e: RuntimeException) {
            Log.w("ExitUpdate","System screen unavailable: " + e.javaClass.simpleName)
            flow.failed(failure)
        }
    }
}
