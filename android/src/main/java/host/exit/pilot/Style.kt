package host.exit.pilot

import android.app.Activity
import android.content.Context
import android.content.res.ColorStateList
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.ColorFilter
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.Path
import android.graphics.PixelFormat
import android.graphics.RadialGradient
import android.graphics.Shader
import android.graphics.Typeface
import android.graphics.drawable.Drawable
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.os.Build
import android.text.SpannableString
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.view.Gravity
import android.view.View
import android.view.WindowInsets
import android.widget.TextView
import kotlin.math.min
import kotlin.math.roundToInt
import kotlin.random.Random

internal val mint = 0xffc5f1ce.toInt()
internal val bright = 0xfff0fcf8.toInt()
internal val muted = 0xffa4c4c1.toInt()
internal val ink = 0xff0d3535.toInt()

internal fun Context.dp(v: Int) = (resources.displayMetrics.density * v).roundToInt()

internal object Type {
    private var medium: Typeface? = null
    private var bold: Typeface? = null
    fun face(c: Context, heavy: Boolean): Typeface {
        if (heavy) return bold ?: Typeface.createFromAsset(c.assets, "Manrope-Bold.ttf").also { bold = it }
        return medium ?: Typeface.createFromAsset(c.assets, "Manrope-Medium.ttf").also { medium = it }
    }
}

internal fun Context.label(value: CharSequence, size: Float, color: Int = bright, heavy: Boolean = false) =
    TextView(this).apply {
        text = value
        typeface = Type.face(context, heavy)
        textSize = size
        setTextColor(color)
        includeFontPadding = false
        gravity = Gravity.CENTER_VERTICAL
    }

internal fun brand() = SpannableString("exit.host").apply {
    setSpan(ForegroundColorSpan(mint), 4, length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
}

internal fun Context.shape(fill: Int, radius: Int, edge: Int = 0) = GradientDrawable().apply {
    setColor(fill)
    cornerRadius = dp(radius).toFloat()
    if (edge != 0) setStroke(maxOf(1, dp(1)), edge)
}

internal fun Context.tappable(content: Drawable, radius: Int, dark: Boolean = false): Drawable =
    RippleDrawable(ColorStateList.valueOf(if (dark) 0x1d0a3632 else 0x24bdfbe0),
        content, shape(Color.WHITE, radius))

internal fun View.focusRing(radius: Int = 26) {
    setOnFocusChangeListener { v, focused ->
        v.foreground = if (focused && !v.isInTouchMode) context.shape(0, radius, mint)
            .apply { setStroke(context.dp(2), mint) } else null
    }
}

internal fun Activity.prepare(root: View, content: View = root, keyboard: ((Boolean) -> Unit)? = null) {
    if (Build.VERSION.SDK_INT >= 30) {
        @Suppress("DEPRECATION")
        window.setDecorFitsSystemWindows(false)
    } else {
        @Suppress("DEPRECATION")
        window.decorView.systemUiVisibility = View.SYSTEM_UI_FLAG_LAYOUT_STABLE or View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
    }
    @Suppress("DEPRECATION")
    window.statusBarColor = Color.TRANSPARENT
    @Suppress("DEPRECATION")
    window.navigationBarColor = 0xff091f25.toInt()
    root.setOnApplyWindowInsetsListener { _, insets ->
        if (Build.VERSION.SDK_INT >= 30) {
            val mask = WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout() or
                if (keyboard != null) WindowInsets.Type.ime() else 0
            val safe = insets.getInsets(mask)
            content.setPadding(safe.left, safe.top, safe.right, safe.bottom)
            keyboard?.invoke(insets.isVisible(WindowInsets.Type.ime()))
        } else {
            @Suppress("DEPRECATION")
            content.setPadding(insets.systemWindowInsetLeft, insets.systemWindowInsetTop,
                insets.systemWindowInsetRight, insets.systemWindowInsetBottom)
            @Suppress("DEPRECATION")
            keyboard?.invoke(insets.systemWindowInsetBottom > dp(112))
        }
        insets
    }
    if (Build.VERSION.SDK_INT < 30 && keyboard != null) {
        // On some older builds adjustResize changes only the visible frame.
        val rect = android.graphics.Rect()
        root.viewTreeObserver.addOnGlobalLayoutListener {
            root.getWindowVisibleDisplayFrame(rect)
            keyboard(root.rootView.height - rect.bottom > dp(112) || content.paddingBottom > dp(112))
        }
    }
    setContentView(root)
}

// A static display list outside the animated view keeps the full-screen
// background off the frame clock.
internal class Sky(context: Context) : View(context) {
    private val brush = Paint(Paint.ANTI_ALIAS_FLAG or Paint.DITHER_FLAG)
    private lateinit var base: Shader
    private lateinit var glow: Shader
    private lateinit var edge: Shader
    private val stars = FloatArray(64 * 3)
    init {
        importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO
        val random = Random(197)
        for (i in stars.indices) stars[i] = random.nextFloat()
    }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        if (w == 0 || h == 0) return
        base = LinearGradient(0f, 0f, w * .3f, h.toFloat(),
            intArrayOf(0xff13383e.toInt(), 0xff0b272e.toInt(), 0xff081e26.toInt()),
            null, Shader.TileMode.CLAMP)
        glow = RadialGradient(w * .47f, h * .41f, min(w * .87f, h * .62f),
            intArrayOf(0x65317d70, 0x30296360, 0x00296360), null, Shader.TileMode.CLAMP)
        edge = RadialGradient(w * 1.08f, h * -.08f, w * .83f, 0x292f9184, 0x002f9184, Shader.TileMode.CLAMP)
    }

    override fun onDraw(canvas: Canvas) {
        if (!::base.isInitialized) return
        brush.shader = base
        canvas.drawPaint(brush)
        brush.shader = glow
        canvas.drawPaint(brush)
        brush.shader = edge
        canvas.drawPaint(brush)
        brush.shader = null
        val scale = resources.displayMetrics.density
        for (i in stars.indices step 3) {
            val x = stars[i]
            val y = stars[i + 1]
            if ((x in .2f.. .8f && y !in .14f.. .61f) || y > .93f) continue
            val r = .28f + stars[i + 2] * .58f
            brush.color = 0xffd0fff2.toInt()
            brush.alpha = (22 + stars[i + 2] * 67).toInt()
            canvas.drawCircle(x * width, y * height, r * scale, brush)
        }
        brush.alpha = 255
    }
}

internal enum class Glyph { POWER, SETTINGS, BACK, SEARCH, CLEAR, BATTERY, NEXT, HEART, SEND }

internal class Symbol(private val kind: Glyph, private val side: Int, tint: Int) : Drawable() {
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeWidth = 1.85f
        strokeCap = Paint.Cap.ROUND
        strokeJoin = Paint.Join.ROUND
        color = tint
    }
    private val outline = Path().apply {
        when (kind) {
            Glyph.BATTERY -> {
                moveTo(12f,8.5f); lineTo(9f,12f); lineTo(13f,12f); lineTo(10f,15.5f)
            }
            Glyph.HEART -> {
                moveTo(12f,20.5f)
                cubicTo(9f,18f,2.4f,13.8f,2.4f,8.8f)
                cubicTo(2.4f,3.4f,9f,1.8f,12f,6.7f)
                cubicTo(15f,1.8f,21.6f,3.4f,21.6f,8.8f)
                cubicTo(21.6f,13.8f,15f,18f,12f,20.5f)
                close()
            }
            Glyph.SEND -> {
                moveTo(2f,11.3f); lineTo(21.5f,3f); lineTo(18.5f,21f)
                lineTo(9.3f,14f); lineTo(15.8f,8.4f); lineTo(7.5f,13.3f)
                close()
            }
            else -> Unit
        }
        if (kind != Glyph.SETTINGS) return@apply
        moveTo(10f, 2.4f)
        lineTo(14f, 2.4f)
        lineTo(14.55f, 4.65f)
        lineTo(17.2f, 6.18f)
        lineTo(19.45f, 5.57f)
        lineTo(21.45f, 9.02f)
        lineTo(19.75f, 10.58f)
        lineTo(19.75f, 13.42f)
        lineTo(21.45f, 14.98f)
        lineTo(19.45f, 18.43f)
        lineTo(17.2f, 17.82f)
        lineTo(14.55f, 19.35f)
        lineTo(14f, 21.6f)
        lineTo(10f, 21.6f)
        lineTo(9.45f, 19.35f)
        lineTo(6.8f, 17.82f)
        lineTo(4.55f, 18.43f)
        lineTo(2.55f, 14.98f)
        lineTo(4.25f, 13.42f)
        lineTo(4.25f, 10.58f)
        lineTo(2.55f, 9.02f)
        lineTo(4.55f, 5.57f)
        lineTo(6.8f, 6.18f)
        lineTo(9.45f, 4.65f)
        close()
    }
    override fun getIntrinsicWidth() = side
    override fun getIntrinsicHeight() = side
    override fun draw(canvas: Canvas) {
        canvas.save()
        canvas.translate(bounds.left.toFloat(), bounds.top.toFloat())
        canvas.scale(bounds.width() / 24f, bounds.height() / 24f)
        when (kind) {
            Glyph.SETTINGS -> {
                canvas.drawPath(outline, paint)
                canvas.drawCircle(12f,12f,3.35f,paint)
            }
            Glyph.POWER -> {
                canvas.drawArc(3.4f,3.4f,20.6f,20.6f,-53f,286f,false,paint)
                canvas.drawLine(12f,2.4f,12f,11.3f,paint)
            }
            Glyph.BACK -> {
                canvas.drawLine(14.5f,5f,7.5f,12f,paint)
                canvas.drawLine(7.5f,12f,14.5f,19f,paint)
            }
            Glyph.SEARCH -> {
                canvas.drawCircle(10.5f,10.5f,6.8f,paint)
                canvas.drawLine(15.7f,15.7f,21f,21f,paint)
            }
            Glyph.CLEAR -> {
                canvas.drawLine(6f,6f,18f,18f,paint)
                canvas.drawLine(18f,6f,6f,18f,paint)
            }
            Glyph.BATTERY -> {
                canvas.drawRoundRect(2f,5.5f,20f,18.5f,3.5f,3.5f,paint)
                canvas.drawLine(22.5f,10f,22.5f,14f,paint)
                canvas.drawPath(outline,paint)
            }
            Glyph.NEXT -> {
                canvas.drawLine(9.5f,5f,16.5f,12f,paint)
                canvas.drawLine(16.5f,12f,9.5f,19f,paint)
            }
            Glyph.HEART, Glyph.SEND -> canvas.drawPath(outline,paint)
        }
        canvas.restore()
    }
    override fun setAlpha(alpha: Int) { paint.alpha = alpha }
    override fun setColorFilter(filter: ColorFilter?) { paint.colorFilter = filter }
    @Deprecated("Android no longer uses drawable opacity")
    override fun getOpacity() = PixelFormat.TRANSLUCENT
}
