package host.exit.pilot

import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.io.IOException
import java.net.URL
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature

class UpdatePolicyTest {
    companion object {
        private val pair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        private val data = ByteArray(91033) { (it % 239).toByte() }
        private fun ByteArray.hex() = joinToString("") { "%02x".format(it) }
        private val sha = MessageDigest.getInstance("SHA-256").digest(data).hex()
        private val payload = "Exit.host-Android-v1|host.exit|7|0.5.0|${data.size}|$sha"
        private fun sign(body: String): String {
            val signer = Signature.getInstance("SHA256withRSA")
            signer.initSign(pair.private)
            signer.update(body.toByteArray())
            return body+"|"+signer.sign().hex()
        }
        private val record = sign(payload)
    }

    @Test fun signedVersionPinsFileAndSource() {
        val release = UpdateRelease.verify(record+"\n",pair.public)
        assertEquals(7L,release.code)
        assertEquals("0.5.0",release.name)
        assertEquals(data.size.toLong(),release.size)
        assertEquals("https://github.com/confeden/Exit.host/releases/download/v0.5.0/Exit.host-0.5.0.apk",release.github)
    }

    @Test fun invalidRecordsAreRejected() {
        val changed = if (record.endsWith("0")) "1" else "0"
        for (invalid in listOf(
            record.replace("0.5.0","9.9.9"),record.replace("|7|","|8|"),
            record.dropLast(1)+changed,record+record,record.dropLast(4),"",
            sign(payload.replace("host.exit","host.exit.pilot")),
            sign(payload.replace("0.5.0","../package")),sign(payload.replace("91033","300000000")),
            sign(payload.replace("91033","0")),sign(payload.replace("|7|","|0|"))
        )) assertThrows(Exception::class.java) { UpdateRelease.verify(invalid,pair.public) }
    }

    @Test fun checkCadenceAndClockRecovery() {
        val now = 1000000000L
        assertTrue(CHECK_INTERVAL * 2 < 8*60*60*1000)
        assertTrue(UpdatePolicy.due(now,0,0,false))
        assertFalse(UpdatePolicy.due(now,0,now-30000,false))
        assertFalse(UpdatePolicy.due(now,now-3600000,now-3600000,true))
        assertTrue(UpdatePolicy.due(now,now-CHECK_INTERVAL,now-CHECK_INTERVAL,false))
        assertTrue(UpdatePolicy.due(now,now+1,now+1,false))
    }

    @Test fun stoppedBackgroundCheckDoesNotBlockOneForegroundCatchUp() {
        val success = 1_000_000_000L
        val stopped = success + 29_338_367L // Observed on Android 9 after a long idle interval.
        val opened = stopped + 1000
        assertTrue(UpdatePolicy.due(opened,success,stopped,scheduled=false,previousJob=true))
        assertFalse(UpdatePolicy.due(opened,success,stopped,scheduled=true,previousJob=true))
        assertFalse(UpdatePolicy.due(opened+1,success,opened,scheduled=false,previousJob=false))
        assertFalse(UpdatePolicy.due(opened+1,success,opened,scheduled=true,previousJob=false))
        assertFalse(UpdatePolicy.due(opened,stopped,stopped,scheduled=false,previousJob=true))
        assertFalse(UpdatePolicy.due(opened,stopped-60000,stopped,scheduled=false,previousJob=true))
        assertTrue(UpdatePolicy.due(opened+15*60*1000,success,opened,scheduled=false,previousJob=false))
    }

    @Test fun onlyHttpsOnReleaseHosts() {
        for (address in listOf(UPDATE_FEED,NOVA_FEED,API_FEED,NOVA_APK,
            "https://s3.ru1.storage.beget.cloud/b/asset", "https://s3.spb.sprinthost.ru/b/asset",
            "https://release-assets.githubusercontent.com/b/asset"))
            assertTrue(UpdatePolicy.allowed(URL(address)))
        for (address in listOf("http://github.com/a","https://github.com.example.org/",
            "https://other.invalid@github.com/","https://nova.gratis:444/","https://example.org/"))
            assertFalse(UpdatePolicy.allowed(URL(address)))
    }

    @Test fun noCrossVersionRangeOrPartialAppend() {
        assertEquals(4L,UpdatePolicy.offset(206,4,10,"bytes 4-9/10",6))
        assertEquals(0L,UpdatePolicy.offset(200,4,10,null,10))
        for (range in listOf("bytes 5-9/10","bytes 4-9/11","bytes 4-8/10",null))
            assertThrows(IOException::class.java) { UpdatePolicy.offset(206,4,10,range,6) }
        assertThrows(IOException::class.java) { UpdatePolicy.offset(200,4,10,null,6) }
        assertThrows(IOException::class.java) { UpdatePolicy.offset(416,4,10,null,null) }
    }

    @Test fun resumeAfterLostConnectionAndValidateEntireFile() {
        val file = File.createTempFile("update-test-",".apk")
        val item = UpdateRelease.verify(record,pair.public)
        try {
            assertThrows(IOException::class.java) {
                UpdatePolicy.copy(data.inputStream(0,32000),file,0,item.size) {}
            }
            assertEquals(32000L,file.length())
            assertFalse(item.matches(file))
            val position = UpdatePolicy.offset(206,file.length(),item.size,
                "bytes 32000-91032/91033",59033)
            UpdatePolicy.copy(data.inputStream(32000,59033),file,position,item.size) {}
            assertTrue(item.matches(file))
            file.writeBytes(data.copyOf().apply { set(50,0) })
            assertFalse(item.matches(file))
            UpdatePolicy.copy(data.inputStream(),file,0,item.size) {}
            assertTrue(item.matches(file))
            assertThrows(IOException::class.java) {
                UpdatePolicy.copy(data.inputStream(),file,0,300) {}
            }
            assertFalse(item.matches(file))
        } finally {
            check(file.delete())
        }
    }
}
