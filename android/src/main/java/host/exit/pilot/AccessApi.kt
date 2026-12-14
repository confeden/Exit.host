package host.exit.pilot

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.os.Build
import android.util.Base64
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.URL
import java.security.MessageDigest
import java.security.SecureRandom
import javax.net.ssl.HttpsURLConnection

internal class AccessFailure(val code: String) : IOException(code)

internal object AccessApi {
    const val SHOP = "https://nova.gratis/store/"
    const val TOPIC = "https://t.me/nova_txt/573734"
    const val INVITATION = "$TOPIC/732301"
    private const val LOGIN = "https://t.me/in322store_bot?start=exh_"
    private const val DOMAIN = "Exit.host Android v1\n"
    private val random = SecureRandom()
    private val token = Regex("[A-Za-z0-9_-]{32}")
    private fun encode(b: ByteArray) = Base64.encodeToString(b, Base64.NO_WRAP or Base64.NO_PADDING or Base64.URL_SAFE)
    private fun digest(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b)
    private fun bytes(n: Int) = ByteArray(n).also { random.nextBytes(it) }
    private fun prefs(c: Context) = c.getSharedPreferences("access", Context.MODE_PRIVATE)
    private fun now() = System.currentTimeMillis() / 1000
    fun tier(c: Context) = prefs(c).getString("tier", null)
    fun awaiting(c: Context) = prefs(c).getLong("expires",0) > now()
    fun pendingUrl(c: Context) = LOGIN + checkNotNull(prefs(c).getString("id",null))
    fun returned(c: Context) = awaiting(c) && prefs(c).contains("receipt")

    fun cached(c: Context): JSONObject? {
        val raw = prefs(c).getString("snapshot",null) ?: return null
        return try {
            JSONObject(raw)
        } catch (_: org.json.JSONException) {
            android.util.Log.w("ExitPilot","Account cache unavailable")
            null
        }
    }

    private fun request(c: Context, action: String, data: JSONObject = JSONObject(), network: Network? = null): JSONObject {
        val raw = data.put("action",action).put("ts",now()).put("nonce",encode(bytes(24)))
            .toString().toByteArray()
        val key = Enrollment.publicKey(c)
        val signed = Enrollment.sign(digest(DOMAIN.toByteArray() + raw))
        val content = JSONObject().put("key",encode(key)).put("data",encode(raw)).put("sig",encode(signed))
            .toString().toByteArray()
        val url = URL(SHOP + "api/exit/device")
        val connection = if (network == null) url.openConnection() as HttpsURLConnection else {
            // Only a signed status check may use the same physical network as
            // a failing tunnel. Never send application traffic on this path.
            check(action == "status")
            val cm = c.getSystemService(ConnectivityManager::class.java)
            if (cm.getNetworkCapabilities(network)?.permitsTransport() != true) throw AccessFailure("unavailable")
            network.openConnection(url) as HttpsURLConnection
        }
        try {
            connection.instanceFollowRedirects = false
            connection.useCaches = false
            connection.connectTimeout = 6500
            connection.readTimeout = 8000
            connection.requestMethod = "POST"
            connection.doOutput = true
            connection.setRequestProperty("Content-Type","application/json")
            connection.setFixedLengthStreamingMode(content.size)
            connection.outputStream.use { it.write(content) }
            val status = connection.responseCode
            val stream = if (status == 200) connection.inputStream else connection.errorStream
            if (stream == null) throw AccessFailure("unavailable")
            val output = ByteArrayOutputStream()
            stream.use {
                val chunk = ByteArray(1024)
                while (true) {
                    val n = it.read(chunk)
                    if (n < 0) break
                    if (output.size()+n > 8192) throw AccessFailure("invalid")
                    output.write(chunk,0,n)
                }
            }
            val response = JSONObject(output.toString("UTF-8"))
            if (status != 200) throw AccessFailure(response.optString("error","unavailable"))
            return response
        } finally {
            connection.disconnect()
        }
    }

    @Synchronized
    fun start(c: Context, restore: Boolean): String {
        val secret = bytes(32)
        val reply = request(c,"begin",JSONObject().put("challenge",encode(digest(secret)))
            .put("label",Build.MODEL.take(40)))
        val id = reply.getString("id")
        require(token.matches(id))
        check(prefs(c).edit().putString("verifier",encode(secret)).putString("id",id)
            .putBoolean("restore",restore).putLong("expires",reply.getLong("expires")).remove("receipt").commit())
        return LOGIN + id
    }

    // Both halves are needed. Telegram alone never receives the private
    // verifier, and the initiating browser/device cannot poll for a receipt.
    @Synchronized
    fun receive(c: Context, fragment: String) {
        val parts = fragment.split('.',limit=2)
        if (parts.size != 2 || parts.any { !token.matches(it) } || !awaiting(c) ||
            parts[0] != prefs(c).getString("id",null)) throw AccessFailure("expired")
        check(prefs(c).edit().putString("receipt",parts[1]).commit())
    }

    fun cancel(c: Context) {
        prefs(c).edit().remove("id").remove("expires").remove("receipt")
            .remove("verifier").remove("restore").apply()
    }

    fun restoring(c: Context) = prefs(c).getBoolean("restore",false)
    private fun proof(c: Context): JSONObject {
        if (!returned(c)) throw AccessFailure("expired")
        val p = prefs(c)
        return JSONObject().put("id",p.getString("id",null)).put("receipt",p.getString("receipt",null))
            .put("verifier",p.getString("verifier",null))
    }

    @Synchronized
    fun preview(c: Context) = request(c,"preview",proof(c))

    @Synchronized
    fun bind(c: Context, switch: Boolean, target: String): JSONObject {
        val view = request(c,"bind",proof(c).put("switch",switch).put("target",target))
        save(c,view)
        cancel(c)
        return view
    }

    @Synchronized
    fun remove(c: Context,id: String): JSONObject {
        require(token.matches(id))
        return request(c,"remove",JSONObject().put("target",id)).also { save(c,it) }
    }

    @Synchronized
    fun sync(c: Context, network: Network? = null): JSONObject {
        val view = try {
            request(c,"status",network=network)
        } catch (e: AccessFailure) {
            if (e.code != "unbound") throw e
            JSONObject().put("tier","UNBOUND")
        }
        save(c,view)
        return view
    }

    private fun save(c: Context, view: JSONObject) {
        val tier = view.getString("tier")
        if (tier == "UNBOUND") {
            check(prefs(c).edit().remove("tier").remove("snapshot").commit())
            return
        }
        require(tier in setOf("FREE","PAID","NONE") && view.has("account") && view.has("devices"))
        if (tier != "NONE") Enrollment.enrollCommunity(c)
        val raw = view.toString()
        if (prefs(c).getString("snapshot",null) != raw) {
            check(prefs(c).edit().putString("tier",tier).putString("snapshot",raw).commit())
        }
    }
}
