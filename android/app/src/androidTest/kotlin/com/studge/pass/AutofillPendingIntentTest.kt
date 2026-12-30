package com.studge.pass

import android.content.Intent
import android.os.ParcelFileDescriptor
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.UiDevice
import com.studge.pass.autofill.AutofillPendingIntents
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Work-order A4 regression test: two open requests at the same time must not
 * overwrite each other.
 *
 * The A4 bug: the service created its auth/save PendingIntents with one fixed
 * request code per purpose plus FLAG_UPDATE_CURRENT, so creating the second
 * request's PendingIntent overwrote the first request's extras (origin,
 * field ids, save id). This test creates two PendingIntents through the same
 * factory the service uses, sends the FIRST after the second exists, and
 * asserts the probe activity receives the FIRST request's marker.
 *
 * Pre-fix (fixed code + FLAG_UPDATE_CURRENT) the probe receives "second" and
 * the test fails — that red CI run is the test-first evidence. Post-fix
 * (own request code per request, one-shot, immutable) it receives "first".
 *
 * The probe activity is debug-source-set only; the markers are plain test
 * strings, nothing secret.
 *
 * History (2026-12-30): the first version failed pre-fix with "probe not
 * launched (seen 0)" — Android 10+ drops PendingIntent.send() activity
 * starts while the app is in the background, so the sends never launched
 * anything and the run proved nothing about A4. This version keeps a
 * visible MainActivity in the foreground for the sends and dumps recent
 * logcat lines into the failure message so a CI red says why.
 */
@RunWith(AndroidJUnit4::class)
class AutofillPendingIntentTest {

    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val device = UiDevice.getInstance(instrumentation)

    @Before
    fun resetProbe() {
        PendingIntentProbeActivity.reset()
    }

    @Test
    fun twoOpenAuthRequestsDoNotOverwriteEachOther() {
        twoOpenRequestsDoNotOverwriteEachOther(auth = true)
    }

    @Test
    fun twoOpenSaveRequestsDoNotOverwriteEachOther() {
        twoOpenRequestsDoNotOverwriteEachOther(auth = false)
    }

    private fun twoOpenRequestsDoNotOverwriteEachOther(auth: Boolean) {
        // Android 10+ drops activity starts made while the app is in the
        // background: a PendingIntent.send() with no visible app activity is
        // silently blocked (verified 2026-12-30 — the first version of this
        // test saw the probe never launch, "seen 0"). Keep a visible app
        // activity in the foreground for the sends. The production flow is
        // unaffected: the system sends the auth PendingIntent with system
        // identity, which is exempt.
        ActivityScenario.launch(MainActivity::class.java).use { foreground ->
            val first = Intent(context, PendingIntentProbeActivity::class.java)
                .putExtra(PendingIntentProbeActivity.EXTRA_MARKER, "first")
            val second = Intent(context, PendingIntentProbeActivity::class.java)
                .putExtra(PendingIntentProbeActivity.EXTRA_MARKER, "second")
            val create: (Intent) -> android.app.PendingIntent = {
                if (auth) AutofillPendingIntents.createAuth(context, it)
                else AutofillPendingIntents.createSave(context, it)
            }

            // Two open requests at the same time: both PendingIntents exist
            // before either is sent (the A4 scenario).
            val pi1 = create(first)
            val pi2 = create(second)

            // Send the FIRST after the second was created. Pre-fix the second
            // creation overwrote the first's extras (same request code +
            // FLAG_UPDATE_CURRENT), so the probe would receive "second".
            pi1.send()
            waitForProbeLaunches(1)
            assertEquals(
                "the first open request must deliver its own data (A4)",
                "first",
                PendingIntentProbeActivity.lastMarker,
            )
            device.pressBack()
            Thread.sleep(500L)

            // The second request must still deliver its own data too.
            pi2.send()
            waitForProbeLaunches(2)
            assertEquals(
                "the second open request must deliver its own data (A4)",
                "second",
                PendingIntentProbeActivity.lastMarker,
            )
            device.pressBack()
        }
    }

    private fun waitForProbeLaunches(expectedCount: Int) {
        val deadline = System.currentTimeMillis() + 10_000
        while (System.currentTimeMillis() < deadline) {
            if (PendingIntentProbeActivity.launchCount >= expectedCount) return
            Thread.sleep(200L)
        }
        // Diagnostic so a CI failure says WHY the launch did not happen
        // (e.g. a blocked background start) instead of only "seen 0".
        // Test strings only — no secrets, no origins, no ids.
        val log = ParcelFileDescriptor.AutoCloseInputStream(
            instrumentation.uiAutomation.executeShellCommand("logcat -d -t 400"),
        ).bufferedReader().readText()
        val relevant = log.lineSequence()
            .filter {
                it.contains("PendingIntentProbe") ||
                    it.contains("Background") ||
                    it.contains("blocked", ignoreCase = true)
            }
            .toList()
            .takeLast(12)
            .joinToString("\n")
        throw AssertionError(
            "probe activity not launched $expectedCount time(s) " +
                "(seen ${PendingIntentProbeActivity.launchCount}); recent logcat:\n$relevant"
        )
    }
}
