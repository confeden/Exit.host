package host.exit.pilot

import java.io.File
import java.io.IOException
import java.io.InputStream
import java.net.URL
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature

internal const val CHECK_INTERVAL = 3L * 60 * 60 * 1000
internal const val UPDATE_REPO = "https://github.com/confeden/Exit.host/releases"
internal const val UPDATE_FEED = "$UPDATE_REPO/latest/download/Exit.host-update.txt"
internal const val NOVA_FEED = "https://nova.gratis/download/releases.json"
internal const val API_FEED = "https://api.github.com/repos/confeden/Exit.host/releases/latest"
internal const val NOVA_APK = "https://nova.gratis/dl/exit-host"

// Only the installed release certificate can authorize an update. No URL,
// executable command, device identifier or account field comes from a feed.
internal class UpdateRelease private constructor(
    val code: Long, val name: String, val size: Long, val sha: String, val record: String
) {
    val fileName get() = "Exit.host-$name.apk"
    val github get() = "$UPDATE_REPO/download/v$name/$fileName"

    fun matches(file: File): Boolean {
        if (!file.isFile || file.length() != size) return false
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(64 * 1024)
        file.inputStream().use { input ->
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                digest.update(buffer,0,count)
            }
        }
        return MessageDigest.isEqual(digest.digest(),hex(sha))
    }

    companion object {
        private val format = Regex(
            """Exit\.host-Android-v1\|host\.exit\|([1-9][0-9]{0,9})\|([0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5})\|([1-9][0-9]{0,8})\|([0-9a-f]{64})\|([0-9a-f]{512,1024})"""
        )
        private fun hex(value: String) = ByteArray(value.length/2) { i ->
            value.substring(i*2,i*2+2).toInt(16).toByte()
        }

        fun verify(line: String, key: PublicKey): UpdateRelease {
            require(line.length <= 1300)
            val record = line.trim()
            val match = requireNotNull(format.matchEntire(record))
            val (build,version,bytes,sha,proof) = match.destructured
            require(proof.length % 2 == 0 && bytes.toLong() in 65536L..128L*1024*1024)
            require(build.toLong() <= Int.MAX_VALUE)
            val verifier = Signature.getInstance("SHA256withRSA")
            verifier.initVerify(key)
            verifier.update(record.substringBeforeLast('|').toByteArray(Charsets.US_ASCII))
            require(verifier.verify(hex(proof)))
            return UpdateRelease(build.toLong(),version,bytes.toLong(),sha,record)
        }
    }
}

internal object UpdatePolicy {
    private val hosts = setOf("github.com","api.github.com","release-assets.githubusercontent.com",
        "objects.githubusercontent.com","github-releases.githubusercontent.com","nova.gratis",
        "s3.ru1.storage.beget.cloud","s3.spb.sprinthost.ru")

    fun allowed(url: URL) = url.protocol == "https" && url.host.lowercase() in hosts &&
        url.userInfo == null && (url.port == -1 || url.port == 443)

    fun due(now: Long, lastSuccess: Long, lastAttempt: Long, scheduled: Boolean,
            previousJob: Boolean = false): Boolean {
        fun elapsed(previous: Long, interval: Long) =
            previous <= 0 || previous > now || now-previous >= interval
        // Android can withdraw the job's network while the metadata is in
        // flight. Let Home retry once, then throttle any further opens.
        val catchUp = !scheduled && previousJob && lastAttempt > lastSuccess
        return (catchUp || elapsed(lastAttempt,15L*60*1000)) &&
            elapsed(lastSuccess,if (scheduled) CHECK_INTERVAL/2 else CHECK_INTERVAL)
    }

    // A server is allowed to ignore Range. A full 200 replaces the partial file.
    // A 206 must describe the exact remainder for this signed version.
    fun offset(status: Int, from: Long, total: Long, range: String?, length: Long?): Long {
        val offset = when {
            status == 200 && range == null -> 0L
            status == 206 && from in 0 until total &&
                range == "bytes $from-${total-1}/$total" -> from
            else -> throw IOException("Unexpected update response")
        }
        if (length != null && length != total-offset) throw IOException("Incorrect update length")
        return offset
    }

    fun copy(input: InputStream, file: File, offset: Long, total: Long, progress: (Long) -> Unit) {
        if (offset > 0 && file.length() != offset) throw IOException("Partial update changed")
        val buffer = ByteArray(64*1024)
        var written = offset
        java.io.FileOutputStream(file,offset>0).use { output ->
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                if (written+count > total) throw IOException("Oversized update")
                output.write(buffer,0,count)
                written += count
                progress(written)
            }
            if (written != total) throw IOException("Incomplete update")
        }
    }
}
