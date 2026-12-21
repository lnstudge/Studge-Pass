package com.studge.pass.ui

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Handler
import android.os.Looper
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner

/** SharedPreferences keys for the auto-lock configuration. */
object AutoLockPrefs {
    const val PREFS = "studge_autolock"
    const val KEY_IDLE_MINUTES = "idle_minutes"
    const val KEY_GRACE_SECONDS = "grace_seconds"

    fun read(context: Context): AutoLockConfig {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        return AutoLockConfig(
            idleTimeoutMinutes = prefs.getInt(KEY_IDLE_MINUTES, AutoLockConfig.DEFAULT_IDLE_MINUTES),
            backgroundGraceSeconds = prefs.getInt(KEY_GRACE_SECONDS, AutoLockConfig.DEFAULT_GRACE_SECONDS),
        )
    }

    fun write(context: Context, config: AutoLockConfig) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putInt(KEY_IDLE_MINUTES, config.idleTimeoutMinutes)
            .putInt(KEY_GRACE_SECONDS, config.backgroundGraceSeconds)
            .apply()
    }
}

/**
 * Wires [AutoLockPolicy] to Android: app-level background detection via
 * [ProcessLifecycleOwner] (so rotation and in-app navigation never lock),
 * an idle timer that resets on user interaction, and an immediate lock on
 * screen off / device lock. The config is re-read from prefs on every
 * evaluation so Settings changes take effect live.
 *
 * Locking itself is the caller's job: [onLock] must drop the session through
 * core-ffi `lock()` (zeroizes in-memory keys) and clear decrypted view state.
 */
class AutoLockManager(
    private val context: Context,
    private val isUnlocked: () -> Boolean,
    private val onLock: () -> Unit,
    private val clock: () -> Long = System::currentTimeMillis,
    private val handler: Handler = Handler(Looper.getMainLooper()),
) {
    private var lastInteractionMs: Long = clock()
    private var backgroundedAtMs: Long? = null
    private var started = false

    private val idleCheck = object : Runnable {
        override fun run() {
            val config = AutoLockPrefs.read(context)
            if (AutoLockPolicy.idleExpired(isUnlocked(), lastInteractionMs, clock(), config) &&
                backgroundedAtMs == null
            ) {
                onLock()
            }
            handler.postDelayed(this, IDLE_CHECK_MS)
        }
    }

    private val lifecycleObserver = LifecycleEventObserver { _, event ->
        when (event) {
            Lifecycle.Event.ON_STOP -> {
                // App-level background (ProcessLifecycleOwner): rotation and
                // in-app navigation never reach this.
                backgroundedAtMs = clock()
            }
            Lifecycle.Event.ON_START -> {
                val backgroundedAt = backgroundedAtMs
                backgroundedAtMs = null
                lastInteractionMs = clock()
                val config = AutoLockPrefs.read(context)
                if (backgroundedAt != null &&
                    AutoLockPolicy.backgroundExpired(isUnlocked(), backgroundedAt, clock(), config)
                ) {
                    onLock()
                }
            }
            else -> {}
        }
    }

    private val screenOffReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action == Intent.ACTION_SCREEN_OFF &&
                AutoLockPolicy.screenOffLocks(isUnlocked())
            ) {
                // Device lock / screen off: always immediate, no grace.
                onLock()
            }
        }
    }

    fun start(owner: LifecycleOwner = ProcessLifecycleOwner.get()) {
        if (started) return
        started = true
        lastInteractionMs = clock()
        owner.lifecycle.addObserver(lifecycleObserver)
        val filter = IntentFilter(Intent.ACTION_SCREEN_OFF)
        androidx.core.content.ContextCompat.registerReceiver(
            context,
            screenOffReceiver,
            filter,
            androidx.core.content.ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        handler.postDelayed(idleCheck, IDLE_CHECK_MS)
    }

    fun stop(owner: LifecycleOwner = ProcessLifecycleOwner.get()) {
        if (!started) return
        started = false
        owner.lifecycle.removeObserver(lifecycleObserver)
        runCatching { context.unregisterReceiver(screenOffReceiver) }
        handler.removeCallbacks(idleCheck)
    }

    /** Any user interaction resets the idle timer. */
    fun noteInteraction() {
        lastInteractionMs = clock()
    }

    companion object {
        private const val IDLE_CHECK_MS = 1_000L
    }
}
