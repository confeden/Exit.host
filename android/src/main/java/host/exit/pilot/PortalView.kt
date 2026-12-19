package host.exit.pilot

import android.animation.ValueAnimator
import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.Path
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
import android.view.animation.AnimationUtils
import android.widget.FrameLayout
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.min
import kotlin.math.sin
import kotlin.random.Random

// Only stars need frames after the ring settles. Keep the rest of the
// window off the frame clock on devices with synchronized surfaces.
internal class PortalView(context: Context) : FrameLayout(context) {
    private val pen = Paint(Paint.ANTI_ALIAS_FLAG or Paint.DITHER_FLAG).apply {
        strokeCap = Paint.Cap.ROUND
        strokeJoin = Paint.Join.ROUND
    }
    private val ellipse = RectF()
    private val portal = Path()
    private val stars = Random(296).let { random -> Array(116) { Star(random) } }
    private val palette = intArrayOf(0xffffe0b2.toInt(),0xff9edbff.toInt(),0xff9ff5dc.toInt(),0xfff8fcff.toInt())
    private val points = Array(4*palette.size) { FloatArray(2*stars.size) }
    private val counts = IntArray(points.size)
    private val trails = FloatArray(4*stars.size)
    private val innerOrbit = Orbit(0f,17f,55f,98f,128f,153f,204f,223f,276f,308f,338f)
    private val outerOrbit = Orbit(0f,37f,67f,103f,164f,191f,232f,255f,290f,326f)
    private val start = AnimationUtils.currentAnimationTimeMillis()
    private var startAt = start
    private var from = 0f
    private var openness = 0f
    private var target = 0f
    private var spinning = false
    private var tilt = 26f
    private var fromTilt = tilt
    private var orbiting = false
    private var resumed = false
    private var move = false
    private var economical = false
    private var connected = false
    private var scheduled = false
    private var steady = false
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
            if (steady && !surfaceReady) drawStars(canvas,width,height)
        }
    }
    private var surfaceReady = false
    private var surfaceFailed = false
    // Before Android 7 the surface position is not synchronized with scrolling.
    private val surface = if (Build.VERSION.SDK_INT < 24) null else SurfaceView(context).apply {
        visibility = INVISIBLE
        setZOrderOnTop(true)
        holder.setFormat(PixelFormat.TRANSLUCENT)
        holder.setFixedSize(360,360)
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

    private fun seconds(now: Long) = if (move) (now-start)*.001f else 1.7f

    private fun drawStars(canvas: Canvas, w: Int, h: Int) {
        val scale = min(w,h) / 316f
        canvas.save()
        canvas.translate(w*.5f,h*.5f)
        canvas.scale(scale,scale)
        val seconds = seconds(AnimationUtils.currentAnimationTimeMillis())
        flight(canvas,seconds,1f)
        satellites(canvas,seconds,openness)
        canvas.restore()
        if (resumed && windowVisibility == VISIBLE && isShown) requestTick()
    }

    private fun renderSurface(holder: SurfaceHolder) {
        if (!steady || !surfaceReady || !resumed || windowVisibility != VISIBLE || !isShown) return
        try {
            val canvas = checkNotNull(holder.lockCanvas())
            try {
                canvas.drawColor(Color.TRANSPARENT, PorterDuff.Mode.CLEAR)
                drawStars(canvas,canvas.width,canvas.height)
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
    private val space = RadialGradient(0f,0f,100f,intArrayOf(
        0xff22465f.toInt(),0xff101f39.toInt(),0xff061126.toInt(),0xff10304a.toInt(),0xff28706f.toInt()
    ),floatArrayOf(0f,.26f,.64f,.89f,1f),Shader.TileMode.CLAMP)
    private val haze = RadialGradient(0f,0f,1f,intArrayOf(
        0x6859bdcf,0x336a8bdd,0x006a83ce
    ),null,Shader.TileMode.CLAMP)
    private val star = Path().apply {
        moveTo(0f,-1f)
        quadTo(.08f,-.08f, .8f,0f)
        quadTo(.08f,.08f,0f,1f)
        quadTo(-.08f,.08f,-.8f,0f)
        quadTo(-.08f,-.08f,0f,-1f)
        close()
    }
    // Cache the small vector flare and tail. The orbits rotate independently.
    private val comet by lazy {
        Bitmap.createBitmap(48,72,Bitmap.Config.ARGB_8888).also {
            val canvas = Canvas(it)
            canvas.translate(24f,48f)
            canvas.scale(2f,2f)
            stroke(.9f,0x68afffde)
            canvas.drawArc(-260f,-130f,0f,130f,0f,-9f,false,pen)
            light(canvas,0f,0f,11f,222,.62f)
        }
    }
    private val filtered = Paint(Paint.FILTER_BITMAP_FLAG)

    init {
        importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO
        addView(scene,LayoutParams(-1,-1))
        addView(fallback,LayoutParams(-1,-1,Gravity.CENTER))
        if (surface != null) addView(surface,LayoutParams(-1,-1,Gravity.CENTER))
    }

    private fun requestTick() {
        if (scheduled) return
        scheduled = true
        // Request the vsync near 1/30 s from this frame, including draw time.
        // Do not change cadence or simulation speed as the portal stays open.
        val spent = SystemClock.uptimeMillis() - AnimationUtils.currentAnimationTimeMillis()
        postOnAnimationDelayed(tick,(26L - spent).coerceAtLeast(0L))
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
        val seeking = phase == "checking" || phase == "connecting" || phase == "waiting"
        val open = phase == "online" || phase == "handover" || phase == "idle"
        val orbits = open && phase != "idle"
        // Progress reports and retries must not restart the spin.
        if (spinning == seeking && connected == open && orbiting == orbits) return
        spinning = seeking
        connected = open
        orbiting = orbits
        from = openness
        fromTilt = tilt
        target = if (open) 1f else 0f
        startAt = SystemClock.uptimeMillis()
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
        val now = AnimationUtils.currentAnimationTimeMillis()
        val animate = move && resumed && isShown && windowVisibility == VISIBLE
        val spin = spinning && animate && !economical
        val returning = !connected && !spin && fromTilt != 26f
        val elapsed = (now-startAt).coerceAtLeast(0L)
        val duration = if (connected) 900f else 520f
        val t = if (!animate || (from == target && !returning)) 1f else (elapsed/duration).coerceAtMost(1f)
        val eased = t*t*(3f-2f*t)
        openness = from + (target-from)*eased
        val opening = openness
        val settled = animate && !economical && orbiting && t == 1f
        if (steady != settled) {
            steady = settled
            surface?.visibility = if (steady && !surfaceFailed) VISIBLE else INVISIBLE
            fallback.invalidate()
            if (steady) requestTick()
        }
        val pulse = if (t < 1f && target == 1f) sin(t * PI).toFloat() else 0f
        val seconds = seconds(now)
        // Spin the closed ellipse until authenticated activation, then widen
        // it in place. On failure take the short way back to the brand angle.
        tilt = when {
            spin -> (fromTilt + (elapsed % 2000L)*.18f) % 360f
            connected -> fromTilt
            t == 1f -> 26f
            else -> fromTilt + ((26f-fromTilt+540f)%360f-180f)*eased
        }
        val scale = min(width,height)/316f
        canvas.save()
        canvas.translate(width*.5f,height*.5f)
        canvas.scale(scale,scale)

        fill(Color.WHITE,aura)
        pen.alpha = (135 + 120*opening).toInt()
        canvas.drawCircle(0f,0f,145f,pen)
        val rx = 55f + opening*44f + pulse*4f
        val ry = 80f + opening*19f + pulse*4f
        orbit(canvas, 108f + 15f*opening, -36f, 1f)
        orbit(canvas, 123f + 18f*opening, 38f, .48f)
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
            fill(Color.WHITE,space)
            pen.alpha = (255*opening).toInt()
            canvas.drawCircle(0f,0f,106f,pen)
            canvas.save()
            canvas.rotate(-36f)
            canvas.scale(108f,27f)
            fill(Color.WHITE,haze)
            pen.alpha = (175*opening).toInt()
            canvas.drawCircle(0f,0f,1f,pen)
            canvas.restore()
            if (connected && !steady) flight(canvas,seconds,opening)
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
        canvas.drawArc(ellipse,201f,52f,false,pen)
        stroke(1.6f,0x9fffffff.toInt())
        canvas.drawArc(ellipse,38f,29f,false,pen)
        val angle = 225f*PI/180
        light(canvas, cos(angle).toFloat()*rx, sin(angle).toFloat()*ry, 20f, 233,if (connected) .64f else 0f)
        canvas.restore()

        if (connected && !steady) satellites(canvas,seconds,opening)
        canvas.restore()
        if (spin || (animate && t < 1f)) requestTick()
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
        c.restore()
    }

    private fun satellites(c: Canvas, seconds: Float, opening: Float) {
        val angle = seconds*11f + opening*88f
        strand(c,innerOrbit,108f+15f*opening,angle-36f,1f)
        strand(c,outerOrbit,123f+18f*opening,38f-angle*.68f,-1f)
    }

    private class Orbit(vararg angles: Float) {
        val flares = angles.filterIndexed { i,_ -> i%4 == 0 }.toFloatArray()
        val dots = angles.filterIndexed { i,_ -> i%4 != 0 }.flatMap {
            listOf(cos(it*PI/180).toFloat(),sin(it*PI/180).toFloat())
        }.toFloatArray()
    }

    private fun strand(c: Canvas, orbit: Orbit, radius: Float, rotation: Float, direction: Float) {
        c.save()
        c.rotate(rotation)
        for (i in orbit.flares.indices) {
            c.save()
            c.rotate(orbit.flares[i])
            c.scale(1f,direction)
            val size = if (i == 0) 12f else 9f
            ellipse.set(radius-size,-size*2f,radius+size,size)
            c.drawBitmap(comet,null,ellipse,filtered)
            c.restore()
        }
        c.scale(radius,radius)
        stroke(2f/radius,0xa9c0f6e8.toInt())
        pen.strokeCap = Paint.Cap.BUTT
        c.drawPoints(orbit.dots,pen)
        pen.strokeCap = Paint.Cap.ROUND
        c.restore()
    }

    private class Star(random: Random) {
        private val angle = random.nextDouble()*2*PI
        val x = cos(angle).toFloat()
        val y = sin(angle).toFloat()
        val offset = random.nextFloat()
        val speed = .21f + random.nextFloat()*.24f
        val start = 2f + random.nextFloat()*43f
        val size = .42f + random.nextFloat()*.64f
        val tint = when (random.nextInt(7)) {
            0 -> 0
            1,2 -> 1
            3 -> 2
            else -> 3
        }

        // Perspective projection as the camera travels towards this star.
        fun radius(t: Float) = start / (1f - t*(1f-start/93f))
    }

    private fun flight(c: Canvas, time: Float, opacity: Float) {
        counts.fill(0)
        var lines = 0
        for (s in stars) {
            val t = (time*s.speed + s.offset) % 1f
            val r = s.radius(t)
            val fade = min(t*6f,(93f-r)*.1f).coerceIn(0f,1f)
            val head = s.size*(.58f + r*.014f)*fade
            if (head < .14f) continue
            val x = r*s.x
            val y = r*s.y
            val group = 4*s.tint + (head*2.35f).toInt().coerceAtMost(3)
            val bucket = points[group]
            bucket[counts[group]++] = x
            bucket[counts[group]++] = y
            val tail = maxOf(r-14f,s.radius(t-.055f*s.speed))
            if (r-tail > 1f && head > .45f) {
                trails[lines++] = s.x*tail
                trails[lines++] = s.y*tail
                trails[lines++] = x
                trails[lines++] = y
            }
        }
        // Batch points by tint and depth instead of reconfiguring Paint
        // and crossing the Canvas boundary for every star and every trail.
        stroke(.85f,0xffb7e5ff.toInt())
        pen.strokeCap = Paint.Cap.BUTT
        pen.alpha = (135*opacity).toInt()
        if (lines > 0) c.drawLines(trails,0,lines,pen)
        for (i in counts.indices) {
            if (counts[i] == 0) continue
            val depth = i%4
            val color = palette[i/4]
            pen.strokeCap = if (depth == 3) Paint.Cap.ROUND else Paint.Cap.BUTT
            if (depth == 3) {
                stroke(6f,color)
                pen.alpha = (43*opacity).toInt()
                c.drawPoints(points[i],0,counts[i],pen)
            }
            stroke(.75f + .62f*depth,color)
            pen.alpha = ((96 + 53*depth)*opacity).toInt()
            c.drawPoints(points[i],0,counts[i],pen)
        }
        pen.strokeCap = Paint.Cap.ROUND
    }
}
