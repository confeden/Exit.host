package host.exit.pilot

import android.annotation.SuppressLint
import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Intent
import android.graphics.Color
import android.net.Uri
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.PowerManager
import android.provider.Settings
import android.util.Log
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast

private const val DONATE = "https://nova.gratis/donate/"
private const val GROUP = "https://t.me/nova_txt/573734"

internal class SettingsActions(private val host: Activity) {
    private val power = host.getSystemService(PowerManager::class.java)
    private val hint = host.label("",12.5f,muted)
    private val app = Uri.fromParts("package",host.packageName,null)

    // User-initiated only. This direct-distribution build maintains a live foreground
    // connection that can be interrupted when Doze suspends network access.
    @SuppressLint("BatteryLife")
    private fun request() = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,app)

    // Android One phones can identify as Xiaomi without any MIUI battery controls.
    // Check the installed system handlers once per settings screen, never in the service.
    private val vendor = listOf(
        request().setPackage("com.miui.securitycenter"),
        Intent().setClassName("com.miui.powerkeeper","com.miui.powerkeeper.ui.HiddenAppsConfigActivity")
            .putExtra("package_name",host.packageName)
            .putExtra("package_label",host.getString(R.string.app_name))
    ).filter {
        val handler = host.packageManager.resolveActivity(it,PackageManager.MATCH_DEFAULT_ONLY)?.activityInfo
        handler != null && handler.exported && handler.applicationInfo.flags and
            (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
    }

    fun battery(compact: Boolean): View = with(host) {
        val row = object : LinearLayout(host) {
            override fun getAccessibilityClassName() = Button::class.java.name
        }.apply {
            minimumHeight = dp(48)
            gravity = Gravity.CENTER_VERTICAL
            background = tappable(shape(0x122ea8cb,18,0x3465c5ce),18)
            setPadding(dp(14),dp(if (compact) 6 else 12),dp(12),dp(if (compact) 6 else 12))
            isFocusable = true
            focusRing(18)
            setOnClickListener { openBattery() }
        }
        fun icon(glyph: Glyph, side: Int) = ImageView(host).apply {
            setImageDrawable(Symbol(glyph,dp(side),mint))
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        }
        row.addView(icon(Glyph.BATTERY,22))
        val words = LinearLayout(host).apply {
            orientation = LinearLayout.VERTICAL
            addView(label("Энергосбережение",if (compact) 14f else 16f,bright,true))
            if (!compact) addView(hint,LinearLayout.LayoutParams(-1,-2).apply { topMargin = dp(3) })
        }
        row.addView(words,LinearLayout.LayoutParams(0,-2,1f).apply {
            marginStart = dp(11); marginEnd = dp(6)
        })
        row.addView(icon(Glyph.NEXT,17))
        row
    }

    fun refreshBattery() {
        // HyperOS activity control and Android's Doze allowlist are independent.
        // The vendor choice is visible to the user on the system page only.
        hint.text = when {
            vendor.isNotEmpty() -> "Для работы в фоне выберите «Нет ограничений»"
            power.isIgnoringBatteryOptimizations(host.packageName) -> "Оптимизация Android отключена для Exit.host"
            else -> "Разрешите работу в фоне, если связь прерывается"
        }
    }

    private fun openBattery() {
        if (vendor.any { launch(it) }) return
        if (!power.isIgnoringBatteryOptimizations(host.packageName) && launch(request())) return
        if (launch(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))) {
            message("Найдите Exit.host в списке приложений")
            return
        }
        if (launch(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,app))) {
            message("Откройте настройки батареи для Exit.host")
            return
        }
        message("Настройки батареи недоступны на этом устройстве")
    }

    fun footer(): View = with(host) {
        val row = LinearLayout(host).apply { gravity = Gravity.CENTER }
        fun link(text: String, glyph: Glyph, url: String, weight: Float) {
            val button = object : TextView(host) {
                override fun getAccessibilityClassName() = Button::class.java.name
            }.apply {
                this.text = text
                typeface = Type.face(host,true)
                textSize = 13f
                includeFontPadding = false
                gravity = Gravity.CENTER
                setTextColor(muted)
                minimumHeight = dp(48)
                if (resources.configuration.screenWidthDp >= 360 && resources.configuration.fontScale <= 1.15f) {
                    setCompoundDrawablesRelativeWithIntrinsicBounds(Symbol(glyph,dp(17),muted),null,null,null)
                    compoundDrawablePadding = dp(7)
                }
                background = tappable(shape(Color.TRANSPARENT,16),16)
                isFocusable = true
                focusRing(16)
                setOnClickListener {
                    val view = Intent(Intent.ACTION_VIEW,Uri.parse(url)).addCategory(Intent.CATEGORY_BROWSABLE)
                    if (!launch(view)) message("Не удалось открыть ссылку. Проверьте, установлен ли браузер.")
                }
            }
            val box = LinearLayout(host).apply {
                gravity = Gravity.CENTER
                addView(button,LinearLayout.LayoutParams(-2,-2))
                button.setPadding(dp(6),0,dp(6),0)
            }
            row.addView(box,LinearLayout.LayoutParams(0,-2,weight))
        }
        link("Благодарности",Glyph.HEART,DONATE,1.15f)
        row.addView(View(host).apply { setBackgroundColor(0x3e9bc5bd) },
            LinearLayout.LayoutParams(dp(1),dp(16)))
        link("Telegram",Glyph.SEND,GROUP,1f)
        row
    }

    private fun message(text: String) = Toast.makeText(host,text,Toast.LENGTH_LONG).show()

    private fun launch(intent: Intent): Boolean = try {
        host.startActivity(intent)
        true
    } catch (_: ActivityNotFoundException) {
        Log.i("ExitSettings","Requested system screen is not installed")
        false
    } catch (_: SecurityException) {
        Log.w("ExitSettings","Requested system screen is restricted")
        false
    }
}
