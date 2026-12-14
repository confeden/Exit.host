package host.exit.pilot

import android.os.SystemClock
import android.util.Log
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InterruptedIOException
import java.net.URL
import java.security.PublicKey
import javax.net.ssl.HttpsURLConnection

// Short checks run on the system's normal network. Only a user action starts
// the larger transfer. Never copy account headers or a signed redirect to logs.
internal class UpdateHttp {
    @Volatile var stopped = false

    private fun active() {
        if (stopped) throw InterruptedIOException("Update stopped")
    }

    private fun <T> read(address: String, from: Long?, consume: (HttpsURLConnection) -> T): T {
        var url = URL(address)
        repeat(5) {
            active()
            require(UpdatePolicy.allowed(url))
            val connection = url.openConnection() as HttpsURLConnection
            try {
                connection.instanceFollowRedirects = false
                connection.useCaches = false
                connection.connectTimeout = if (from == null) 4500 else 6500
                connection.readTimeout = if (from == null) 5500 else 9000
                connection.setRequestProperty("User-Agent","Exit.host Android")
                if (from != null) {
                    connection.setRequestProperty("Accept-Encoding","identity")
                    if (from > 0) connection.setRequestProperty("Range","bytes=$from-")
                }
                when (connection.responseCode) {
                    301,302,303,307,308 -> {
                        val target = connection.getHeaderField("Location") ?: throw IOException("Missing redirect")
                        url = URL(url,target)
                    }
                    200,206 -> return consume(connection)
                    else -> throw IOException("Update source unavailable")
                }
            } finally {
                connection.disconnect()
            }
        }
        throw IOException("Too many redirects")
    }

    private fun metadata(address: String): String = read(address,null) { response ->
        if (response.responseCode != 200) throw IOException("Partial metadata")
        val limit = if (address == UPDATE_FEED) 2048 else 128*1024
        val out = ByteArrayOutputStream(1536)
        val buffer = ByteArray(4096)
        val started = SystemClock.elapsedRealtime()
        response.inputStream.use { stream ->
            while (true) {
                active()
                val count = stream.read(buffer)
                if (count < 0) break
                if (out.size()+count > limit || SystemClock.elapsedRealtime()-started > 12000)
                    throw IOException("Invalid update metadata")
                out.write(buffer,0,count)
            }
        }
        out.toString("UTF-8")
    }

    internal fun source(address: String, key: PublicKey): UpdateRelease {
        require(address == UPDATE_FEED || address == NOVA_FEED || address == API_FEED)
        val raw = metadata(address)
        if (address == UPDATE_FEED) return UpdateRelease.verify(raw,key)
        val json = JSONObject(raw)
        if (address == NOVA_FEED) {
            val products = json.getJSONArray("products")
            for (i in 0 until products.length()) {
                val p = products.getJSONObject(i)
                if (p.optString("slug") != "exit-host") continue
                val release = UpdateRelease.verify(p.getString("android_update"),key)
                require(p.getString("tag") == "v${release.name}" && !p.optBoolean("prerelease"))
                return release
            }
            throw IOException("Missing mirror release")
        }
        require(!json.getBoolean("draft") && !json.getBoolean("prerelease"))
        val signed = json.getString("body").lineSequence().single { it.startsWith("<!-- Exit.host-Android-v1|") }
        val release = UpdateRelease.verify(signed.removePrefix("<!-- ").removeSuffix(" -->"),key)
        require(json.getString("tag_name") == "v${release.name}")
        return release
    }

    fun latest(key: PublicKey, mirrorFirst: Boolean, minimum: Long): UpdateRelease? {
        val order = if (mirrorFirst) listOf(NOVA_FEED,UPDATE_FEED,API_FEED)
            else listOf(UPDATE_FEED,NOVA_FEED,API_FEED)
        for ((index,address) in order.withIndex()) {
            if (stopped) break
            try {
                val release = source(address,key)
                if (release.code >= minimum && !stopped) return release
            } catch (e: Exception) {
                if (!stopped) Log.i("ExitUpdate","Check source $index failed: " + e.javaClass.simpleName)
            }
        }
        return null
    }

    fun download(release: UpdateRelease, file: File, show: (Int) -> Unit) {
        if (release.matches(file)) return
        fun reset() {
            if (file.exists() && !file.delete()) throw IOException("Cannot reset partial update")
        }
        if (file.length() >= release.size) reset()
        // A short second round can resume a partial transfer after a network
        // change even when only one of the two sources is reachable.
        val sources = listOf(NOVA_APK,release.github,NOVA_APK,release.github)
        var received = false
        var lastPercent = -1
        for ((index,address) in sources.withIndex()) {
            active()
            val old = file.length()
            try {
                read(address,old) { response ->
                    val offset = UpdatePolicy.offset(response.responseCode,old,release.size,
                        response.getHeaderField("Content-Range"),
                        response.getHeaderField("Content-Length")?.toLongOrNull())
                    val started = SystemClock.elapsedRealtime()
                    response.inputStream.use { stream ->
                        UpdatePolicy.copy(stream,file,offset,release.size) { bytes ->
                            active()
                            received = true
                            val percent = (bytes*100/release.size).toInt()
                            if (percent != lastPercent) {
                                show(percent)
                                lastPercent = percent
                            }
                            if (index == 0 && SystemClock.elapsedRealtime()-started > 12000 &&
                                bytes-offset < 192*1024) throw IOException("Slow mirror")
                        }
                    }
                }
                active()
                if (release.matches(file)) return
                reset()
                throw IOException("Incorrect update digest")
            } catch (e: Exception) {
                active()
                Log.i("ExitUpdate","Transfer source $index failed: " + e.javaClass.simpleName)
                if (file.length() >= release.size) reset()
                if (index == 1 && !received && old == 0L) break
            }
        }
        throw IOException("No verified download")
    }
}
