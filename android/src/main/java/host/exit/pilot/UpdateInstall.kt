package host.exit.pilot

import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.PackageInstaller
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.Process
import android.os.storage.StorageManager
import android.util.Log
import java.io.File
import java.io.IOException
import java.util.concurrent.Executors

internal enum class InstallStage { IDLE, DOWNLOAD, READY, APPLYING, CONFIRM, RETRY, DONE }

// null means stay disconnected. An empty hint is a valid request from older installers.
internal fun SharedPreferences.takeReconnect(version: Long, now: Long): String? {
    val requested = getBoolean("reconnect",false) && getLong("target",0) == version &&
        now - getLong("started",0) in 0L..900000L
    val hint = if (requested) getString("reconnectExit","").orEmpty() else null
    edit().remove("session").remove("target").remove("started").remove("reconnect")
        .remove("reconnectExit").remove("release").remove("attempt").remove("success").apply()
    return hint
}

// The activity observes this process-local transfer. A rotation does not restart
// the download. After process loss, the verified, version-specific prefix is reusable.
internal class UpdateInstall(private val updates: AppUpdates) {
    private val app = updates.app
    private val main = Handler(Looper.getMainLooper())
    private val worker = Executors.newSingleThreadExecutor { task ->
        Thread({ Process.setThreadPriority(Process.THREAD_PRIORITY_BACKGROUND); task.run() },"exit-update-install")
    }
    private var transfer: UpdateHttp? = null
    private var candidate: Pair<UpdateRelease,File>? = null
    var observer: (() -> Unit)? = null
    var stage = InstallStage.IDLE
        private set
    var percent = 0
        private set
    var message = ""
        private set
    var confirmation: Intent? = null
        private set

    private fun change(next: InstallStage, text: String = "") {
        stage = next
        message = text
        observer?.invoke()
    }

    fun begin() {
        if (stage != InstallStage.IDLE && stage != InstallStage.RETRY) return
        val http = UpdateHttp()
        transfer = http
        candidate = null
        percent = 0
        change(InstallStage.DOWNLOAD)
        worker.execute {
            try {
                val release = requireNotNull(updates.cached())
                val dir = File(app.cacheDir,"self-update")
                check(dir.isDirectory || dir.mkdirs())
                val file = File(dir,release.sha+".apk")
                dir.listFiles()?.filter { it != file && it.isFile }?.forEach {
                    if (!it.delete()) Log.w("ExitUpdate","Old transfer retained")
                }
                val space = if (Build.VERSION.SDK_INT >= 26) try {
                    val storage = app.getSystemService(StorageManager::class.java)
                    storage.getAllocatableBytes(storage.getUuidForPath(dir))
                } catch (_: IOException) {
                    dir.usableSpace
                } else dir.usableSpace
                if (space < release.size*2-file.length().coerceAtMost(release.size)) {
                    main.post {
                        if (transfer === http && !http.stopped)
                            change(InstallStage.RETRY,"Освободите место для установки обновления.")
                    }
                    return@execute
                }
                http.download(release,file) { value ->
                    main.post {
                        if (transfer === http && !http.stopped) {
                            percent = value
                            observer?.invoke()
                        }
                    }
                }
                if (http.stopped) return@execute
                try {
                    updates.validateArchive(file,release)
                } catch (e: Exception) {
                    Log.w("ExitUpdate","Archive validation failed: " + e.javaClass.simpleName)
                    main.post {
                        if (transfer === http && !http.stopped)
                            change(InstallStage.RETRY,"Не удалось проверить приложение. Установка остановлена.")
                    }
                    return@execute
                }
                main.post {
                    if (transfer !== http || http.stopped) return@post
                    candidate = release to file
                    change(InstallStage.READY)
                }
            } catch (e: Exception) {
                if (http.stopped) return@execute
                Log.w("ExitUpdate","Download failed: " + e.javaClass.simpleName)
                main.post {
                    if (transfer === http && !http.stopped)
                        change(InstallStage.RETRY,"Не удалось получить обновление. Проверьте сеть и свободное место.")
                }
            }
        }
    }

    fun install() {
        if (stage != InstallStage.READY) return
        val (release,file) = checkNotNull(candidate)
        change(InstallStage.APPLYING)
        worker.execute {
            val manager = app.packageManager.packageInstaller
            var id = -1
            try {
                val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
                params.setAppPackageName(app.packageName)
                params.setSize(release.size)
                if (Build.VERSION.SDK_INT >= 31) {
                    // Android decides whether it can honor a user-initiated self-update
                    // without an additional confirmation. Always handle the prompt too.
                    params.setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
                }
                id = manager.createSession(params)
                manager.openSession(id).use { session ->
                    session.openWrite("base.apk",0,release.size).use { output ->
                        file.inputStream().use { input -> check(input.copyTo(output,64*1024) == release.size) }
                        session.fsync(output)
                    }
                    val result = Intent(app,InstallResult::class.java).setAction("host.exit.INSTALL.$id")
                    val flags = PendingIntent.FLAG_UPDATE_CURRENT or
                        if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0
                    val callback = PendingIntent.getBroadcast(app,id,result,flags)
                    val connection = Session.state
                    check(updates.prefs.edit().putInt("session",id).putLong("target",release.code)
                        .putLong("started",System.currentTimeMillis())
                        .putBoolean("reconnect",connection.resumeAfterUpdate)
                        .putString("reconnectExit",connection.exitPath.takeIf { connection.resumeAfterUpdate }).commit())
                    session.commit(callback.intentSender)
                }
            } catch (e: Exception) {
                if (id >= 0) try {
                    manager.abandonSession(id)
                } catch (failure: RuntimeException) {
                    Log.w("ExitUpdate","Cannot abandon install: " + failure.javaClass.simpleName)
                }
                Log.w("ExitUpdate","Installation unavailable: " + e.javaClass.simpleName)
                main.post { failed("Android не смог установить обновление. Попробуйте ещё раз.") }
            }
        }
    }

    fun prompt(intent: Intent) {
        confirmation = intent
        change(InstallStage.CONFIRM)
    }

    fun prompting() {
        confirmation = null
        change(InstallStage.APPLYING)
    }

    fun failed(text: String) {
        updates.prefs.edit().remove("session").remove("target").remove("reconnect")
            .remove("reconnectExit").remove("started").apply()
        confirmation = null
        change(InstallStage.RETRY,text)
    }

    fun done() = change(InstallStage.DONE)

    fun leave() {
        if (stage == InstallStage.APPLYING || stage == InstallStage.CONFIRM) return
        transfer?.stopped = true
        transfer = null
        candidate = null
        stage = InstallStage.IDLE
    }
}

class InstallResult : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val updates = context.updates
        val id = updates.prefs.getInt("session",-1)
        if (id < 0 || intent.action != "host.exit.INSTALL.$id" ||
            intent.getIntExtra(PackageInstaller.EXTRA_SESSION_ID,id) != id) return
        val flow = updates.installer
        when (intent.getIntExtra(PackageInstaller.EXTRA_STATUS,PackageInstaller.STATUS_FAILURE)) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                @Suppress("DEPRECATION")
                val prompt = if (Build.VERSION.SDK_INT >= 33)
                    intent.getParcelableExtra(Intent.EXTRA_INTENT,Intent::class.java)
                    else intent.getParcelableExtra<Intent>(Intent.EXTRA_INTENT)
                if (prompt != null) flow.prompt(prompt)
                else flow.failed("Не удалось открыть подтверждение Android.")
            }
            PackageInstaller.STATUS_SUCCESS -> flow.done()
            PackageInstaller.STATUS_FAILURE_ABORTED -> flow.failed("Установка отменена.")
            PackageInstaller.STATUS_FAILURE_STORAGE -> flow.failed("Освободите место для установки обновления.")
            else -> flow.failed("Android не смог установить обновление.")
        }
    }
}

class UpdateApplied : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (context.packageName != "host.exit" || intent.action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        val updates = context.updates
        val previousExit = updates.prefs.takeReconnect(updates.version,System.currentTimeMillis())
        context.getSystemService(NotificationManager::class.java).cancel(AppUpdates.NOTICE)
        updates.ensureScheduled()
        val dir = File(context.cacheDir,"self-update")
        dir.listFiles()?.filter { it.isFile && it.name.endsWith(".apk") }?.forEach {
            if (!it.delete()) Log.w("ExitUpdate","Cannot remove previous download")
        }
        // Never start a new connection just because an APK was replaced.
        if (previousExit != null && !Session.state.running && VpnService.prepare(context) == null) {
            val restart = Intent(context,TunnelService::class.java).setAction(TunnelService.START)
                .putExtra(TunnelService.PREVIOUS_EXIT,previousExit)
            try {
                if (Build.VERSION.SDK_INT >= 26) context.startForegroundService(restart)
                else context.startService(restart)
            } catch (e: RuntimeException) {
                Log.w("ExitUpdate","Reopen to reconnect: " + e.javaClass.simpleName)
            }
        }
    }
}
