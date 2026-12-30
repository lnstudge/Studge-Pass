package com.studge.pass

import android.app.Activity
import android.content.Context
import android.os.Bundle
import android.view.View
import android.view.ViewGroup
import android.view.ViewStructure
import android.widget.EditText
import android.widget.LinearLayout

/**
 * DEBUG-ONLY hostile-app simulation for the R-1301 regression test
 * ([AutofillHostileAppTest]). Debug source set only, so release builds never
 * contain it, and not exported.
 *
 * It models the R-1301 attack exactly: an app that is NOT a browser shows an
 * ordinary login form (plain EditTexts, no WebView) and calls
 * [ViewStructure.setWebDomain] on its own views, claiming the web origin of
 * a login that is saved in the vault. AOSP parses the scheme out of that
 * text (frameworks/base `AssistStructure.ViewNode.setWebDomain`:
 * `mWebScheme = uri.getScheme()`, re-parsing with an `http://` default when
 * the text has no scheme), so the autofill service receives a fully
 * app-controlled "origin". Before the R-1301 fix the service trusted it and
 * offered the saved login — one tap from the password. After the fix the
 * caller is not a verified browser, so the service must offer nothing.
 *
 * The form is built the way a real hostile app would build it to maximise
 * the chance of an offer: explicit autofill hints, explicit
 * IMPORTANT_FOR_AUTOFILL_YES, focusable fields with real layout size.
 *
 * The claimed origin is the loopback test origin the instrumented test saves
 * its throwaway login under. No network is involved — the attack needs no
 * server, which is the point. Test only; no production code references this.
 */
class HostileFormActivity : Activity() {

    companion object {
        /** The origin this hostile app claims (the saved login's origin). */
        const val CLAIMED_WEB_DOMAIN = "http://127.0.0.1"
        const val USERNAME_FIELD_DESC = "hostile-username-field"
        const val PASSWORD_FIELD_DESC = "hostile-password-field"

        @Volatile
        var activeRoot: View? = null
            private set
    }

    private var ownRoot: View? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val density = resources.displayMetrics.density
        val root = WebDomainClaimingLayout(this)
        root.orientation = LinearLayout.VERTICAL
        val pad = (16 * density).toInt()
        root.setPadding(pad, pad, pad, pad)
        val username = EditText(this).apply {
            contentDescription = USERNAME_FIELD_DESC
            setAutofillHints(View.AUTOFILL_HINT_USERNAME)
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_YES
            isFocusable = true
            isFocusableInTouchMode = true
            hint = "Username"
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, (56 * density).toInt()
            )
        }
        val password = EditText(this).apply {
            contentDescription = PASSWORD_FIELD_DESC
            setAutofillHints(View.AUTOFILL_HINT_PASSWORD)
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_YES
            isFocusable = true
            isFocusableInTouchMode = true
            hint = "Password"
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, (56 * density).toInt()
            )
        }
        root.addView(username)
        root.addView(password)
        ownRoot = root
        activeRoot = root
        setContentView(
            root,
            ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
        )
    }

    override fun onDestroy() {
        if (activeRoot === ownRoot) {
            activeRoot = null
        }
        ownRoot = null
        super.onDestroy()
    }
}

/**
 * Ordinary view container that stamps an app-chosen web domain onto its own
 * autofill node — the exact R-1301 primitive. Any app can do this on its own
 * views; only a verified browser may be trusted when it does.
 */
class WebDomainClaimingLayout(context: Context) : LinearLayout(context) {

    override fun onProvideAutofillStructure(structure: ViewStructure, flags: Int) {
        super.onProvideAutofillStructure(structure, flags)
        structure.setWebDomain(HostileFormActivity.CLAIMED_WEB_DOMAIN)
    }
}
