package host.exit.pilot

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import android.util.Log
import host.exit.core.mobile.Mobile
import host.exit.core.mobile.Platform
import java.io.File
import java.io.IOException
import java.net.Inet6Address
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

internal data class Profile(val raw: ByteArray, val root: ByteArray, val device: ByteArray, val revision: Long, val region: String)

internal object Enrollment {
    private const val COMMUNITY = "community"
    private const val ALIAS = "exit-pilot-device-v1"
    private const val MAX_SIZE = 65536

    private fun store() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    @Synchronized
    fun identity(context: Context): ByteArray {
        val keys = store()
        if (!keys.containsAlias(ALIAS)) {
            val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_NONE, KeyProperties.DIGEST_SHA256)
                .build()
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").run {
                initialize(spec)
                generateKeyPair()
            }
        }
        val der = keys.getCertificate(ALIAS).encoded
        val file = File(context.noBackupFilesDir, "device.der")
        if (!file.exists() || !file.readBytes().contentEquals(der)) atomicWrite(file, der)
        return der
    }

    fun sign(digest: ByteArray): ByteArray {
        require(digest.size == 32)
        val key = store().getKey(ALIAS, null) as PrivateKey
        return Signature.getInstance("NONEwithECDSA").run {
            initSign(key)
            update(digest)
            sign()
        }
    }

    fun publicKey(context: Context): ByteArray {
        identity(context)
        return store().getCertificate(ALIAS).publicKey.encoded
    }

    private fun region(context: Context, root: ByteArray): String {
        val pinned = context.assets.open("community.pub").use { it.readBytes() }
        if (root.contentEquals(pinned)) return COMMUNITY
        // Only a private debug installation may use the operator's test root.
        check(context.applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE != 0)
        return "pilot"
    }

    fun paired(context: Context) = File(context.noBackupFilesDir, "root.pub").exists()

    @Synchronized
    fun enrollCommunity(context: Context) {
        val file = File(context.noBackupFilesDir, "root.pub")
        val root = context.assets.open("community.pub").use { it.readBytes() }
        require(root.size == 32)
        if (file.exists() && region(context, bounded(file,32)) == "pilot") return
        if (!file.exists()) atomicWrite(file, root)
        if (!File(context.noBackupFilesDir, "verified.json").exists()) {
            val seed = context.assets.open("community.txt").use { it.readBytes() }
            try {
                accept(context,seed)
            } catch (e: Exception) {
                // Old installers may outlive their bundled directory. The pinned
                // root also authenticates the DNS snapshot used on Home.
                Log.w("ExitPilot", "Bootstrap needs current directory: " + e.javaClass.simpleName)
            }
        }
    }

    private fun atomicWrite(file: File, data: ByteArray) {
        val dest = AtomicFile(file)
        val stream = dest.startWrite()
        try {
            stream.write(data)
            dest.finishWrite(stream)
        } catch (e: Exception) {
            dest.failWrite(stream)
            throw e
        }
    }

    private fun bounded(file: File, max: Int): ByteArray {
        require(file.length() in 1L..max.toLong())
        return file.readBytes().also { require(it.size <= max) }
    }

    // The release pins its own public root. Debug also supports USB pairing.
    // An incoming profile can never introduce another trust root.
    @Synchronized
    fun load(context: Context): Profile {
        val dir = context.noBackupFilesDir
        val device = identity(context)
        val root = bounded(File(dir, "root.pub"), 32)
        val region = region(context, root)
        val prefs = context.getSharedPreferences("trust", Context.MODE_PRIVATE)
        val rootHash = digest(root)
        require(prefs.getString("root", rootHash) == rootHash)
        val floor = prefs.getLong("revision", 0)
        val file = File(dir, "directory.json")
        val cache = File(dir, "verified.json")
        val current = if (file.exists()) {
            try {
                val data = bounded(file, MAX_SIZE)
                val revision = Mobile.validate(data, root, region, floor)
                require(revision > floor || digest(data) == prefs.getString("snapshot", null))
                Profile(data, root, device, revision, region)
            } catch (e: Exception) {
                Log.w("ExitPilot", "Incoming directory rejected. Checking signed cache.")
                null
            }
        } else null
        if (current != null) {
            if (current.revision > floor || !cache.exists()) {
                atomicWrite(cache, current.raw)
                if (!prefs.edit().putString("root", rootHash).putLong("revision", current.revision)
                        .putString("snapshot", digest(current.raw)).commit()) throw IOException("Trust state unavailable")
            }
            return current
        }
        val data = bounded(cache, MAX_SIZE)
        require(digest(data) == prefs.getString("snapshot", null))
        return Profile(data, root, device, Mobile.validate(data, root, region, floor),region)
    }

    // This also works when the last verified snapshot has expired. Only the
    // separately provisioned root and monotonic floor can authorize recovery.
    @Synchronized
    fun accept(context: Context, data: ByteArray): Profile {
        val root = bounded(File(context.noBackupFilesDir, "root.pub"), 32)
        val trust = context.getSharedPreferences("trust", Context.MODE_PRIVATE)
        val expected = digest(root)
        require(trust.getString("root", expected) == expected)
        val floor = trust.getLong("revision", 0)
        val next = Mobile.validate(data, root, region(context,root), floor)
        if (next == floor) {
            require(digest(data) == trust.getString("snapshot", null))
            return load(context)
        }
        atomicWrite(File(context.noBackupFilesDir, "directory.json"), data)
        return load(context).also { require(it.revision == next) }
    }

    fun discover(context: Context, network: Long, platform: AndroidPlatform, allowCurrent: Boolean): Profile {
        val root = bounded(File(context.noBackupFilesDir, "root.pub"), 32)
        val trust = context.getSharedPreferences("trust", Context.MODE_PRIVATE)
        val expected = digest(root)
        require(trust.getString("root", expected) == expected)
        val floor = trust.getLong("revision", 0)
        // A manual read may confirm the exact current snapshot. accept()
        // checks its digest again after the network round trip.
        val minimum = if (allowCurrent && floor > 0) floor - 1 else floor
        val data = Mobile.bootstrap(root, identity(context), region(context,root), minimum, network, platform)
        return accept(context, data)
    }

    fun readHints(context: Context): ByteArray? {
        val file = File(context.noBackupFilesDir, "gateway-hints.json")
        return if (file.exists()) bounded(file, 4096) else null
    }

    fun saveHints(context: Context, data: ByteArray) {
        require(data.size in 2..4096)
        atomicWrite(File(context.noBackupFilesDir, "gateway-hints.json"), data)
    }

    fun readRouteHints(context: Context): ByteArray? {
        val file = File(context.noBackupFilesDir, "route-hints.json")
        return if (file.exists()) bounded(file, 16384) else null
    }

    fun saveRouteHints(context: Context, data: ByteArray) {
        require(data.size in 2..16384)
        atomicWrite(File(context.noBackupFilesDir, "route-hints.json"), data)
    }

    private fun digest(b: ByteArray): String = MessageDigest.getInstance("SHA-256")
        .digest(b).joinToString("") { "%02x".format(it) }
}

// Network selection and a later transport dial may see different roaming
// states. Recheck the live capabilities before binding each new socket.
internal fun NetworkCapabilities.permitsTransport(): Boolean =
    hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
        hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
        !hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL) &&
        (Build.VERSION.SDK_INT < 28 || !hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) ||
            hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_ROAMING))

@Suppress("DEPRECATION")
private fun ConnectivityManager.physicalNetwork(handle: Long): Network? =
    if (Build.VERSION.SDK_INT >= 28) Network.fromNetworkHandle(handle)
    else allNetworks.firstOrNull { it.networkHandle == handle }

internal fun ConnectivityManager.ipv6Route(handle: Long): IPv6Route {
    if (handle == 0L) return IPv6Route.ABSENT
    return try {
        val selected = physicalNetwork(handle) ?: return IPv6Route.ABSENT
        val link = getLinkProperties(selected) ?: return IPv6Route.ABSENT
        NetworkPolicy.ipv6Route(link.linkAddresses.map { it.address },
            link.routes.any { it.isDefaultRoute && it.destination.address is Inet6Address })
    } catch (e: RuntimeException) {
        Log.w("ExitPilot", "IPv6 route check unavailable: ${e.javaClass.simpleName}")
        IPv6Route.ABSENT
    }
}

internal class AndroidPlatform(
    private val manager: ConnectivityManager,
    private val vpn: VpnService?,
    private val status: (String) -> Unit
) : Platform {
    override fun hasIPv6(network: Long): Boolean = manager.ipv6Route(network) == IPv6Route.AVAILABLE

    override fun constrained(network: Long): Boolean {
        if (network == 0L) return false
        return try {
            val selected = manager.physicalNetwork(network) ?: return false
            val caps = manager.getNetworkCapabilities(selected) ?: return false
            // These are estimates of the first hop. Unknown (0) is not slow.
            caps.linkUpstreamBandwidthKbps in 1..96 || caps.linkDownstreamBandwidthKbps in 1..192
        } catch (e: RuntimeException) {
            Log.w("ExitPilot", "Link estimate unavailable: ${e.javaClass.simpleName}")
            false
        }
    }

    override fun bind(fd: Int, network: Long): Boolean {
        if (vpn != null && !vpn.protect(fd)) {
            Log.w("ExitPilot", "VPN protection refused for transport socket")
            return false
        }
        return try {
            val selected = manager.physicalNetwork(network) ?: return false
            if (manager.getNetworkCapabilities(selected)?.permitsTransport() != true) return false
            ParcelFileDescriptor.fromFd(fd).use { selected.bindSocket(it.fileDescriptor) }
            true
        } catch (e: Exception) {
            val cause = e.cause as? android.system.ErrnoException
            Log.w("ExitPilot", "Physical network binding failed: ${e.javaClass.simpleName}, errno=${cause?.errno}")
            false
        }
    }

    override fun sign(digest: ByteArray): ByteArray = Enrollment.sign(digest)
    override fun report(status: String) = this.status(status)
}
