package com.studge.pass.autofill

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.studge.pass.R
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * A1 (work order 2027-01-02): the save-confirmation screen can be blocked.
 *
 * On the first Android 14 releases the system starts the confirmation
 * activity from the browser's context WITHOUT background-activity-start
 * permission (AOSP android-14.0.0_r1 AutofillManager.startIntentSender);
 * later releases pass MODE_BACKGROUND_ACTIVITY_START_ALLOWED
 * (android-14.0.0_r29, android-15.0.0_r1). We cannot repair Android, so the
 * login must not be lost silently: if the draft is still unopened ~3 s
 * after SaveCallback.onSuccess, a notification says "Login not saved yet.
 * Tap to finish." — no website, username or password in it. Tapping it is a
 * user action, so the same confirmation screen opens.
 *
 * The check runs in a PROCESS-lifetime scope ([scope]), not the service's:
 * the system unbinds the autofill service right after the save callback,
 * and a service-scoped coroutine would be cancelled with it.
 *
 * Without the notification permission (Android 13+), no notification is
 * posted; the waiting login is shown in the app instead the next time it is
 * opened, while the draft is still valid ([SaveRequestRegistry]
 * .firstPendingUnopened, banner in MainActivity). The draft itself stays
 * memory-only with its 5-minute limit and is lost if Android stops the
 * process (documented in D-0629).
 */

/** Pure watchdog decision, unit-tested on the JVM (SaveRequestRegistryTest). */
internal fun needsReminder(draftOpened: Boolean, draftStillValid: Boolean): Boolean =
    !draftOpened && draftStillValid

object SaveReminder {

    private const val CHANNEL_ID = "save_reminder"
    private const val CHECK_DELAY_MS = 3_000L

    /** Process-lifetime: outlives the autofill service (see KDoc above). */
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    /** Notification id AND PendingIntent request code for one save draft. */
    private fun idFor(saveId: Long): Int = (saveId and 0x7fffffff).toInt()

    /**
     * Arm the ~3 s check for one save draft. Safe to call from the service:
     * only the application context is captured, never the service instance.
     */
    fun watch(context: Context, saveId: Long) {
        val appContext = context.applicationContext
        scope.launch {
            delay(CHECK_DELAY_MS)
            val stillValid = SaveRequestRegistry.peek(saveId) != null
            if (needsReminder(SaveRequestRegistry.isOpened(saveId), stillValid)) {
                show(appContext, saveId)
            }
        }
    }

    /**
     * Post the reminder notification. No-op without the POST_NOTIFICATIONS
     * permission (API 33+): the in-app banner covers that case. The text
     * never contains the website, username or password.
     */
    fun show(context: Context, saveId: Long) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        ensureChannel(context)
        // Request code derived from the save id: the same draft always maps
        // to the same PendingIntent, different drafts never share one (the
        // A4 fixed-request-code bug must not come back here). Immutable;
        // UPDATE_CURRENT only ever rewrites the same save id's extra.
        val intent = Intent(context, SaveConfirmActivity::class.java)
            .putExtra(SaveConfirmActivity.EXTRA_SAVE_ID, saveId)
        val pending = PendingIntent.getActivity(
            context,
            idFor(saveId),
            intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val notification = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_save_reminder)
            .setContentTitle(context.getString(R.string.save_reminder_title))
            .setContentText(context.getString(R.string.save_reminder_text))
            .setContentIntent(pending)
            .setAutoCancel(true)
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .build()
        val manager = context.getSystemService(NotificationManager::class.java)
        manager.notify(idFor(saveId), notification)
    }

    /** Cancel the reminder for one draft (screen opened, saved or discarded). */
    fun cancel(context: Context, saveId: Long) {
        val manager = context.getSystemService(NotificationManager::class.java)
        manager.cancel(idFor(saveId))
    }

    private fun ensureChannel(context: Context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val manager = context.getSystemService(NotificationManager::class.java)
            if (manager.getNotificationChannel(CHANNEL_ID) == null) {
                manager.createNotificationChannel(
                    NotificationChannel(
                        CHANNEL_ID,
                        context.getString(R.string.save_reminder_channel),
                        NotificationManager.IMPORTANCE_DEFAULT,
                    ),
                )
            }
        }
    }
}
