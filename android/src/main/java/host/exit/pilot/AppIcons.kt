package host.exit.pilot

import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.os.Process
import android.util.Log
import android.util.LruCache
import android.widget.ImageView
import kotlin.math.min

// Decode only visible icons, with a bound on pixel memory. Rebinding a
// recycled row cancels the queued work and invalidates its delivery.
internal class AppIcons(private val app: Context) {
    private val worker = Handler(HandlerThread("exit-icons", Process.THREAD_PRIORITY_BACKGROUND)
        .apply { start() }.looper)
    private val main = Handler(Looper.getMainLooper())
    private val icons = object : LruCache<InstalledApp, Bitmap>(4 * 1024 * 1024) {
        override fun sizeOf(key: InstalledApp, value: Bitmap) = value.allocationByteCount
    }

    private inner class Request(val item: InstalledApp, val image: ImageView) : Runnable {
        override fun run() {
            val result = icons.get(item) ?: try {
                val icon = app.packageManager.getApplicationIcon(item.id)
                val size = min(192, app.dp(44))
                Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888).also { pixels ->
                    icon.setBounds(0,0,size,size)
                    icon.draw(Canvas(pixels))
                    icons.put(item,pixels)
                }
            } catch (_: PackageManager.NameNotFoundException) {
                null // The package change will remove this row.
            } catch (e: RuntimeException) {
                Log.w("ExitApps", "Cannot read icon: " + e.javaClass.simpleName)
                null
            }
            main.post {
                if (image.tag === this && result != null) image.setImageBitmap(result)
            }
        }
    }

    fun bind(image: ImageView, item: InstalledApp) {
        val old = image.tag as? Request
        if (old?.item == item) return
        if (old != null) worker.removeCallbacks(old)
        val request = Request(item, image)
        image.tag = request
        val cached = icons.get(item)
        if (cached != null) image.setImageBitmap(cached)
        else {
            image.setImageResource(android.R.drawable.sym_def_app_icon)
            worker.post(request)
        }
    }
}
