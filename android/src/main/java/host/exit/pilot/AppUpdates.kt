package host.exit.pilot

import android.Manifest
import android.app.Application
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.Process
import android.util.Log
import java.io.File
import java.security.cert.CertificateFactory
import java.util.concurrent.Executors

internal val Context.updates get() = (applicationContext as ExitApp).updates

internal fun SharedPreferences.updateDue(now: Long, job: Boolean) =
    UpdatePolicy.due(now,getLong("success",0),getLong("attempt",0),job,getBoolean("attemptFromJob",false))

// Called only by the serialized check worker once a network is available.
// Persist the attempt and advance the source together, even if Android stops the job.
internal fun SharedPreferences.beginUpdateCheck(now: Long, job: Boolean): Boolean {
    val mirrorFirst = getBoolean("mirror",false)
    edit().putLong("attempt",now).putBoolean("attemptFromJob",job).putBoolean("mirror",!mirrorFirst).apply()
    return mirrorFirst
}

internal class AppUpdates(val app: Application) {
    companion object {
        const val JOB = 4107
        const val NOTICE = 41
        private const val CHANNEL = "updates"
    }

    private val worker = Executors.newSingleThreadExecutor { task ->
        Thread({ Process.setThreadPriority(Process.THREAD_PRIORITY_BACKGROUND); task.run() },"exit-update-check")
    }
    private val main = Handler(Looper.getMainLooper())
    private var observer: ((Boolean) -> Unit)? = null
    private var scheduled = false
    private var visible = false
    private val refresh = object : Runnable {
        override fun run() {
            if (observer == null) return
            checkNow()
            main.postDelayed(this,CHECK_INTERVAL)
        }
    }

    val prefs by lazy { app.getSharedPreferences("app_update",Context.MODE_PRIVATE) }
    val installer by lazy { UpdateInstall(this) }
    private val pm = app.packageManager
    @Suppress("DEPRECATION")
    private val signingFlags = if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES
        else PackageManager.GET_SIGNATURES
    private val installed by lazy { pm.getPackageInfo(app.packageName,signingFlags) }
    private val signingKey by lazy {
        CertificateFactory.getInstance("X.509").generateCertificate(signer(installed).inputStream()).publicKey
    }
    val version: Long get() = code(installed)

    @Suppress("DEPRECATION")
    private fun code(info: PackageInfo) =
        if (Build.VERSION.SDK_INT >= 28) info.longVersionCode else info.versionCode.toLong()

    @Suppress("DEPRECATION")
    private fun signer(info: PackageInfo): ByteArray {
        val signatures = if (Build.VERSION.SDK_INT >= 28) info.signingInfo?.apkContentsSigners else info.signatures
        return requireNotNull(signatures?.singleOrNull()).toByteArray()
    }

    // Some releases of Android (including 9 and 13) skip archive certificate
    // collection unless the legacy flag is also set. Still require the current
    // signer, never the legacy signing history, whenever SigningInfo exists.
    @Suppress("DEPRECATION")
    fun verifyPackage(file: File, release: UpdateRelease, existing: PackageInfo) {
        val archiveFlags = signingFlags or PackageManager.GET_SIGNATURES
        val update = requireNotNull(pm.getPackageArchiveInfo(file.absolutePath,archiveFlags))
        require(existing.packageName == "host.exit" && update.packageName == existing.packageName)
        require(code(update) == release.code && update.versionName == release.name)
        require(signer(update).contentEquals(signer(existing)))
    }

    fun validateArchive(file: File, release: UpdateRelease) {
        require(app.packageName == "host.exit" && release.code > version)
        verifyPackage(file,release,installed)
    }

    fun cached(): UpdateRelease? {
        val record = prefs.getString("release",null) ?: return null
        return try {
            UpdateRelease.verify(record,signingKey).takeIf { it.code > version }
        } catch (e: Exception) {
            Log.w("ExitUpdate","Rejected cached release: " + e.javaClass.simpleName)
            null
        }
    }

    fun observe(listener: (Boolean) -> Unit) {
        if (app.packageName != "host.exit") return
        observer = listener
        listener(visible)
        main.removeCallbacks(refresh)
        refresh.run()
    }

    fun remove(listener: (Boolean) -> Unit) {
        if (observer !== listener) return
        observer = null
        main.removeCallbacks(refresh)
    }

    private fun report(release: UpdateRelease?) {
        main.post {
            visible = release != null
            observer?.invoke(visible)
        }
    }

    fun ensureScheduled() {
        try {
            schedule()
        } catch (e: RuntimeException) {
            Log.w("ExitUpdate","Cannot schedule: " + e.javaClass.simpleName)
        }
    }

    @Synchronized
    private fun schedule() {
        if (scheduled) return
        val scheduler = app.getSystemService(JobScheduler::class.java)
        val component = ComponentName(app,UpdateJob::class.java)
        val previous = scheduler.allPendingJobs.firstOrNull { it.id == JOB }
        if (previous?.service == component && previous.intervalMillis == CHECK_INTERVAL && previous.isPersisted) {
            scheduled = true
            return
        }
        val builder = JobInfo.Builder(JOB,component).setPersisted(true)
            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
            .setBackoffCriteria(15L*60*1000,JobInfo.BACKOFF_POLICY_EXPONENTIAL)
        if (Build.VERSION.SDK_INT >= 24) builder.setPeriodic(CHECK_INTERVAL,15L*60*1000)
        else builder.setPeriodic(CHECK_INTERVAL)
        scheduled = scheduler.schedule(builder.build()) == JobScheduler.RESULT_SUCCESS
        if (!scheduled) Log.w("ExitUpdate","Periodic check unavailable")
    }

    // Serialize foreground and scheduled checks. Reopening or rotating the UI
    // can consume the cached offer without making an additional request.
    fun checkNow(job: Boolean = false, finish: (Boolean) -> Unit = {}): UpdateHttp {
        val http = UpdateHttp()
        worker.execute {
            var retry = false
            try {
                if (!job) ensureScheduled()
                val known = cached()
                report(known)
                val now = System.currentTimeMillis()
                if (http.stopped || !prefs.updateDue(now,job)) return@execute
                if (app.getSystemService(ConnectivityManager::class.java).activeNetwork == null) {
                    retry = true
                    return@execute
                }
                val mirror = prefs.beginUpdateCheck(now,job)
                val found = http.latest(signingKey,mirror,known?.code ?: version)
                if (found == null) {
                    retry = true
                    return@execute
                }
                if (http.stopped) return@execute
                val next = found.takeIf { it.code > version }
                prefs.edit().putLong("success",now).putString("release",next?.record).apply()
                report(next)
                if (next != null) notifyOnce(next)
            } catch (e: Exception) {
                retry = true
                Log.w("ExitUpdate","Check failed: " + e.javaClass.simpleName)
            } finally {
                main.post { if (!http.stopped) finish(retry) }
            }
        }
        return http
    }

    private fun notifyOnce(release: UpdateRelease) {
        if (prefs.getLong("notified",0) >= release.code) return
        if (Build.VERSION.SDK_INT >= 33 &&
            app.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) return
        val manager = app.getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= 24 && !manager.areNotificationsEnabled()) return
        if (Build.VERSION.SDK_INT >= 26) {
            manager.createNotificationChannel(NotificationChannel(CHANNEL,"Обновления",NotificationManager.IMPORTANCE_LOW))
        }
        val open = PendingIntent.getActivity(app,NOTICE,Intent(app,UpdateActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        @Suppress("DEPRECATION")
        val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(app,CHANNEL)
            else Notification.Builder(app).setPriority(Notification.PRIORITY_LOW)
        manager.notify(NOTICE,builder.setSmallIcon(R.drawable.mark)
            .setContentTitle("Exit.host · доступна версия ${release.name}")
            .setContentText("Обновить приложение").setContentIntent(open)
            .setAutoCancel(true).setOnlyAlertOnce(true).build())
        prefs.edit().putLong("notified",release.code).apply()
    }
}

class UpdateJob : JobService() {
    private var active: UpdateHttp? = null

    override fun onStartJob(params: JobParameters): Boolean {
        if (packageName != "host.exit") return false
        active = updates.checkNow(job = true) { retry ->
            active = null
            jobFinished(params,retry)
        }
        return true
    }

    override fun onStopJob(params: JobParameters): Boolean {
        active?.stopped = true
        active = null
        return true
    }
}
