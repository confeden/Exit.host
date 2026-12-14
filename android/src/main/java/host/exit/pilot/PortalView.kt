package host.exit.pilot

import android.animation.ValueAnimator
import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.Path
import android.graphics.PathMeasure
import android.graphics.PixelFormat
import android.graphics.PorterDuff
import android.graphics.RadialGradient
import android.graphics.RectF
import android.graphics.Shader
import android.graphics.SweepGradient
import android.os.Build
import android.os.PowerManager
import android.os.SystemClock
import android.provider.Settings
import android.util.Log
import android.view.Gravity
import android.view.SurfaceHolder
import android.view.SurfaceView
import android.view.View
import android.widget.FrameLayout
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.min
import kotlin.math.sin
import kotlin.random.Random

// Once the portal opens only the small electron layer needs frames.
// Keep the full window off the frame clock on devices with synced surfaces.
internal class PortalView(context: Context) : FrameLayout(context) {
    private val pen = Paint(Paint.ANTI_ALIAS_FLAG or Paint.DITHER_FLAG).apply {
        strokeCap = Paint.Cap.ROUND
        strokeJoin = Paint.Join.ROUND
    }
    private val ellipse = RectF()
    private val portal = Path()
    private val pos = FloatArray(2)
    private val prev = FloatArray(2)
    private val particles = FloatArray(22 * 4)
    private val start = SystemClock.uptimeMillis()
    private var startAt = start
    private var from = 0f
    private var openness = 0f
    private var target = 0f
    private var flowing = false
    private var resumed = false
    private var move = false
    private var economical = false
    private var connected = false
    private var scheduled = false
    private var steady = false
    private var steadyAt = start
    private val power = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (resumed) foreground(true)
        }
    }
    private val scene = object : View(context) {
        override fun onDraw(canvas: Canvas) = drawPortal(canvas)
    }
    private val fallback = object : View(context) {
        override fun onDraw(canvas: Canvas) {
            if (steady && !surfaceReady) drawElectrons(canvas, width, height)
        }
    }
    private var surfaceReady = false
    private var surfaceFailed = false
    // Before Android 7 the surface position is not synchronized with scrolling.
    private val surface = if (Build.VERSION.SDK_INT < 24) null else SurfaceView(context).apply {
        visibility = INVISIBLE
        setZOrderOnTop(true)
        holder.setFormat(PixelFormat.TRANSLUCENT)
        // Only soft glows and their short trails move. A small fixed buffer
        // keeps the cost independent of the display density and TV resolution.
        holder.setFixedSize(264, 182)
        holder.addCallback(object : SurfaceHolder.Callback {
            override fun surfaceCreated(holder: SurfaceHolder) = Unit
            override fun surfaceChanged(holder: SurfaceHolder, format: Int, w: Int, h: Int) {
                if (!steady || surfaceFailed) return
                surfaceReady = true
                fallback.invalidate()
                renderSurface(holder)
            }
            override fun surfaceDestroyed(holder: SurfaceHolder) {
                surfaceReady = false
                if (steady) fallback.invalidate()
            }
        })
    }

    private fun drawElectrons(canvas: Canvas, w: Int, h: Int) {
        val scale = min(width,height) / 316f
        canvas.save()
        canvas.translate(w*.5f,h*.5f)
        canvas.scale(scale*w/fallback.width,scale*h/fallback.height)
        val now = SystemClock.uptimeMillis()
        val quiet = (now - steadyAt - 5500L).coerceAtLeast(0L)
        pulses(canvas,((now-start)-quiet*.48f)/1000f,1f)
        canvas.restore()
        if (resumed && windowVisibility == VISIBLE && isShown) requestTick(if (quiet > 0) 96L else 55L)
    }

    private fun renderSurface(holder: SurfaceHolder) {
        if (!steady || !surfaceReady || !resumed || windowVisibility != VISIBLE || !isShown) return
        try {
            val canvas = checkNotNull(holder.lockCanvas())
            try {
                canvas.drawColor(Color.TRANSPARENT, PorterDuff.Mode.CLEAR)
                drawElectrons(canvas, canvas.width, canvas.height)
            } finally { holder.unlockCanvasAndPost(canvas) }
        } catch (e: RuntimeException) {
            Log.w("ExitPortal", "Using view animation: " + e.javaClass.simpleName)
            surfaceFailed = true
            surfaceReady = false
            surface?.visibility = INVISIBLE
            fallback.invalidate()
        }
    }

    private val tick = Runnable {
        scheduled = false
        if (!steady) scene.invalidate()
        else if (surface != null && surfaceReady) renderSurface(surface.holder)
        else fallback.invalidate()
    }

    private val rim = SweepGradient(0f,0f,intArrayOf(
        0xff80d2bc.toInt(), 0xffe6fff0.toInt(), 0xff95e6d3.toInt(), 0xff60bdb4.toInt(),
        0xffd5f8c7.toInt(), Color.WHITE, 0xffc7ffec.toInt(), 0xff80d2bc.toInt()
    ), floatArrayOf(0f,.105f,.25f,.37f,.52f,.68f,.83f,1f))
    private val face = LinearGradient(-56f,-60f,51f,73f,
        intArrayOf(0xfffcfffa.toInt(),0xffb4edca.toInt(),0xff83cfc0.toInt(),0xffe2ffe6.toInt()),
        floatArrayOf(0f,.5f,.77f,1f), Shader.TileMode.CLAMP)
    private val hollow = RadialGradient(0f,7f,100f,
        intArrayOf(0xff0a282d.toInt(),0xff104044.toInt(),0xff318474.toInt()),
        floatArrayOf(0f,.68f,1f), Shader.TileMode.CLAMP)
    private val aura = RadialGradient(0f,0f,145f,
        intArrayOf(0x0038cdd2,0x0938cdd2,0x345cf5be,0x0044e2c6),
        floatArrayOf(0f,.31f,.565f,1f), Shader.TileMode.CLAMP)
    private val bead = RadialGradient(0f,0f,1f,intArrayOf(
        0xffffffff.toInt(),0xffe1ffe7.toInt(),0x9688ffd9.toInt(),0x3046fcd4,0x0034ffec),
        floatArrayOf(0f,.11f,.24f,.47f,1f), Shader.TileMode.CLAMP)
    private val circuit = LinearGradient(-100f,0f,100f,0f,intArrayOf(
        0x0052dfd4,0x999de9ce.toInt(),0xd1cbffe3.toInt(),0x999de9ce.toInt(),0x0052dfd4
    ),null,Shader.TileMode.CLAMP)
    private val paths = Array(7) { i ->
        val row = i - 3
        val s = if (row < 0) -1 else 1
        val span = kotlin.math.abs(row)
        val y = row * 12f
        val outer = y + s * (8f + span * 4)
        val turn = 45f - span * 5f
        Path().apply {
            if (row == 0) {
                moveTo(-113f,0f)
                lineTo(113f,0f)
            } else {
                moveTo(-116f,outer)
                lineTo(-turn - (outer-y)*s,outer)
                lineTo(-turn,y)
                lineTo(turn-10f,y)
                lineTo(turn + (outer-y)*s - 10f,outer)
                lineTo(116f,outer)
            }
        }
    }
    private val tracks = paths.map { PathMeasure(it, false) }
    private val star = Path().apply {
        moveTo(0f,-1f)
        quadTo(.08f,-.08f, .8f,0f)
        quadTo(.08f,.08f,0f,1f)
        quadTo(-.08f,.08f,-.8f,0f)
        quadTo(-.08f,-.08f,0f,-1f)
        close()
    }

    init {
        importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO
        addView(scene,LayoutParams(-1,-1))
        addView(fallback,LayoutParams(0,0,Gravity.CENTER))
        if (surface != null) addView(surface,LayoutParams(0,0,Gravity.CENTER))
        val random = Random(296)
        for (i in particles.indices) particles[i] = random.nextFloat()
    }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        super.onMeasure(widthMeasureSpec,heightMeasureSpec)
        val side = min(measuredWidth,measuredHeight)
        val w = MeasureSpec.makeMeasureSpec(side*2/3,MeasureSpec.EXACTLY)
        val h = MeasureSpec.makeMeasureSpec(side*46/100,MeasureSpec.EXACTLY)
        fallback.measure(w,h)
        surface?.measure(w,h)
    }

    private fun requestTick(delay: Long) {
        if (scheduled) return
        scheduled = true
        if (steady && surfaceReady) postDelayed(tick,delay)
        else postOnAnimationDelayed(tick,delay)
    }

    fun foreground(active: Boolean) {
        resumed = active
        if (active) {
            move = if (Build.VERSION.SDK_INT >= 26) ValueAnimator.areAnimatorsEnabled()
                else Settings.Global.getFloat(context.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f) > 0f
            economical = context.getSystemService(PowerManager::class.java).isPowerSaveMode
        }
        stopClock()
        if (active) scene.invalidate()
    }

    fun state(phase: String) {
        connected = phase == "online" || phase == "idle" || phase == "handover"
        flowing = phase == "online" || phase == "handover" || phase == "connecting" || phase == "waiting"
        val end = if (connected || flowing) 1f else 0f
        if (target != end) {
            from = openness
            target = end
            startAt = SystemClock.uptimeMillis()
        }
        stopClock()
        scene.invalidate()
    }

    private fun stopClock() {
        removeCallbacks(tick)
        scheduled = false
        if (steady) {
            steady = false
            surface?.visibility = INVISIBLE
            fallback.invalidate()
        }
    }

    override fun onWindowVisibilityChanged(visibility: Int) {
        super.onWindowVisibilityChanged(visibility)
        if (visibility != VISIBLE) stopClock() else scene.invalidate()
    }

    @SuppressLint("UnspecifiedRegisterReceiverFlag")
    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        val filter = IntentFilter(PowerManager.ACTION_POWER_SAVE_MODE_CHANGED)
        if (Build.VERSION.SDK_INT >= 33) context.registerReceiver(power,filter,Context.RECEIVER_NOT_EXPORTED)
        else context.registerReceiver(power,filter)
    }

    override fun onDetachedFromWindow() {
        stopClock()
        context.unregisterReceiver(power)
        super.onDetachedFromWindow()
    }

    private fun stroke(width: Float, color: Int, shader: Shader? = null) {
        pen.style = Paint.Style.STROKE
        pen.strokeWidth = width
        pen.color = color
        pen.shader = shader
    }

    private fun fill(color: Int, shader: Shader? = null) {
        pen.style = Paint.Style.FILL
        pen.color = color
        pen.shader = shader
    }

    private fun light(c: Canvas, x: Float, y: Float, radius: Float, alpha: Int, flare: Float = 0f) {
        c.save()
        c.translate(x,y)
        c.scale(radius,radius)
        fill(Color.WHITE,bead)
        pen.alpha = alpha
        c.drawCircle(0f,0f,1f,pen)
        if (flare > 0f) {
            c.scale(flare,flare)
            fill(Color.WHITE)
            pen.alpha = alpha
            c.drawPath(star,pen)
        }
        c.restore()
    }

    private fun drawPortal(canvas: Canvas) {
        val now = SystemClock.uptimeMillis()
        val animate = move && resumed && isShown && windowVisibility == VISIBLE
        val duration = if (target == 1f) 900f else 520f
        val t = if (!animate || from == target) 1f else ((now-startAt)/duration).coerceIn(0f,1f)
        val eased = t*t*(3f-2f*t)
        openness = from + (target-from)*eased
        val opening = openness
        val settled = animate && !economical && flowing && t == 1f
        if (steady != settled) {
            steady = settled
            steadyAt = now
            surface?.visibility = if (steady && !surfaceFailed) VISIBLE else INVISIBLE
            fallback.invalidate()
            if (steady) requestTick(55L)
        }
        val pulse = if (t < 1f && target == 1f) sin(t * PI).toFloat() else 0f
        val seconds = if (move) (now-start)/1000f else 1.7f
        val progress = if (t < 1f) (if (target==1f) 360f else -180f)*eased else 0f
        val scale = min(width,height)/316f
        canvas.save()
        canvas.translate(width*.5f,height*.5f)
        canvas.scale(scale,scale)

        fill(Color.WHITE,aura)
        pen.alpha = (135 + 120*opening).toInt()
        canvas.drawCircle(0f,0f,145f,pen)
        val rx = 55f + opening*44f + pulse*4f
        val ry = 80f + opening*19f + pulse*4f
        val tilt = 26f*(1f-opening) + progress
        val rotation = if (flowing) seconds * (if (connected) 5f else 28f) else 0f
        orbit(canvas, 108f + 15f*opening, -36f + rotation, 1f)
        orbit(canvas, 123f + 18f*opening, 38f - rotation*.62f, .48f)
        canvas.save()
        canvas.rotate(tilt)
        ellipse.set(-rx,-ry,rx,ry)
        fill(Color.WHITE,hollow)
        canvas.drawOval(ellipse,pen)
        if (opening > .03f) {
            portal.rewind()
            portal.addOval(ellipse,Path.Direction.CW)
            canvas.save()
            canvas.clipPath(portal)
            canvas.rotate(-tilt)
            wires(canvas,opening)
            if (!steady) pulses(canvas,seconds,opening)
            canvas.restore()
        }
        val thickness = 16f - 6f*opening
        stroke(thickness+18f,0x0e65f9b9)
        canvas.drawOval(ellipse,pen)
        stroke(thickness+9f,0x2a89e7c2)
        canvas.drawOval(ellipse,pen)
        canvas.save()
        canvas.translate(1f,4f)
        stroke(thickness+4f,0xff0b3539.toInt())
        canvas.drawOval(ellipse,pen)
        stroke(thickness+.5f,0xff589b8d.toInt())
        canvas.drawOval(ellipse,pen)
        canvas.restore()
        stroke(thickness,Color.WHITE,if (opening < .5f) face else rim)
        canvas.drawOval(ellipse,pen)
        ellipse.inset(thickness*.42f,thickness*.42f)
        stroke(1.35f,0xbde3fff0.toInt())
        canvas.drawOval(ellipse,pen)
        ellipse.inset(-thickness*.77f,-thickness*.77f)
        stroke(1.25f,0x83ffffff.toInt())
        canvas.drawArc(ellipse,142f,174f,false,pen)
        ellipse.inset(thickness*.24f,thickness*.24f)
        stroke(2.4f,0xe6ffffff.toInt())
        canvas.drawArc(ellipse,201f+rotation,52f,false,pen)
        stroke(1.6f,0x9fffffff.toInt())
        canvas.drawArc(ellipse,38f+rotation,29f,false,pen)
        val angle = (225f+rotation)*PI/180
        light(canvas, cos(angle).toFloat()*rx, sin(angle).toFloat()*ry, 20f, 233,.64f)
        canvas.restore()

        for (i in particles.indices step 4) {
            val part = particles[i]
            val speed = .46f + .56f*particles[i+1]
            val cycle = if (flowing || t < 1f) (seconds*speed + part) % 1f else part
            val radius = 89f + (16f*opening) + particles[i+2]*19f + cycle*(21f + 10f*pulse)
            val a = particles[i+3]*2*PI + (rotation+progress*.27f)*PI/180
            val x = cos(a).toFloat()*radius
            val y = sin(a).toFloat()*radius
            val opacity = (sin(PI*cycle)*(85+110*opening+60*pulse)).toInt().coerceIn(0,255)
            if (i%16 == 0) light(canvas,x,y,6f+opening*4f,opacity,.69f)
            else {
                fill(0xffc3fbe8.toInt())
                pen.alpha = opacity
                canvas.drawCircle(x,y,.58f+part*.81f,pen)
            }
        }
        canvas.restore()
        if (animate && t < 1f) requestTick(16L)
    }

    private fun orbit(c: Canvas, r: Float, rotation: Float, strength: Float) {
        c.save()
        c.rotate(rotation)
        ellipse.set(-r,-r,r,r)
        stroke(.64f,0xffafeddd.toInt())
        pen.alpha = (strength*52).toInt()
        c.drawOval(ellipse,pen)
        pen.alpha = (strength*115).toInt()
        c.drawArc(ellipse,142f,58f,false,pen)
        c.drawArc(ellipse,-31f,31f,false,pen)
        light(c,r,0f,8f,(210*strength).toInt())
        light(c,-r,0f,11f,(215*strength).toInt(),.57f)
        c.restore()
    }

    private fun wires(c: Canvas, opacity: Float) {
        val alpha = (255 * opacity).toInt()
        for (i in paths.indices) {
            stroke(if (i==3) 1.6f else 1.05f,Color.WHITE,circuit)
            pen.alpha = (alpha*.72f).toInt()
            c.drawPath(paths[i],pen)
            if (i != 3) {
                val x = 45f - kotlin.math.abs(i-3)*5f
                val y = (i-3)*12f
                fill(0xffd7ffe6.toInt())
                pen.alpha = alpha*4/5
                c.drawCircle(-x,y,1.8f,pen)
                c.drawCircle(x-10f,y,1.8f,pen)
            }
        }
    }

    private fun pulses(c: Canvas, time: Float, opacity: Float) {
        for (i in tracks.indices) {
            val track = tracks[i]
            val phase = (time * (.16f + (i%4)*.029f) + i*.317f)%1f
            val dir = if (i%2 == 0) 1f else -1f
            val d = track.length * if (dir > 0) phase else 1f-phase
            if (!track.getPosTan(d,pos,null)) continue
            // Fade into the rim without rebuilding a clipping path every frame.
            val inside = ((8100f - pos[0]*pos[0] - pos[1]*pos[1]) / 1900f).coerceIn(0f,1f)
            if (inside <= 0f) continue
            val alpha = (255 * opacity * inside).toInt()
            light(c,pos[0],pos[1],if (i==3) 14f else 10f,alpha)
            stroke(1.65f,0xffb7ffd9.toInt())
            for (j in 1..5) {
                if (!track.getPosTan(d-j*dir*4f,prev,null) || prev[0]*prev[0]+prev[1]*prev[1] > 8200f) break
                pen.alpha = alpha*(6-j)/7
                c.drawLine(pos[0],pos[1],prev[0],prev[1],pen)
                pos[0] = prev[0]
                pos[1] = prev[1]
            }
        }
    }
}
