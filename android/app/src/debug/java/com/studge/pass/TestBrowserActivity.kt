package com.studge.pass

import android.annotation.SuppressLint
import android.app.Activity
import android.os.Bundle
import android.view.autofill.AutofillManager
import android.webkit.WebView
import android.webkit.WebViewClient

/**
 * Debug-only WebView host for the Phase 13b autofill instrumented smoke
 * test (see src/debug/AndroidManifest.xml). Never present in release
 * builds and not exported.
 *
 * A real WebView is used because it reports a web domain and scheme the
 * way a real browser does. Corrected 2026-12-30 (R-1301):
 * ViewStructure.setWebDomain() CAN set both the web domain and the web
 * scheme from app-supplied text (AOSP parses both out of the one string),
 * so an ordinary app could fake an origin — which is exactly why the
 * service verifies the caller (D-1318) instead of trusting structure
 * strings. This WebView exists to exercise the happy path end-to-end,
 * not because faking is impossible.
 *
 * The active WebView is exposed through [activeWebView] so the
 * instrumented test (same process) can drive and assert page state with
 * evaluateJavascript. Test only; no production code references this.
 */
class TestBrowserActivity : Activity() {

    companion object {
        const val EXTRA_URL = "com.studge.pass.debug.extra.URL"

        @Volatile
        var activeWebView: WebView? = null
            private set
    }

    private var ownWebView: WebView? = null

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val webView = WebView(this)
        ownWebView = webView
        webView.settings.javaScriptEnabled = true
        webView.settings.domStorageEnabled = true
        webView.webViewClient = WebViewClient()
        setContentView(webView)
        activeWebView = webView
        val url = intent.getStringExtra(EXTRA_URL)
        if (url != null) {
            webView.loadUrl(url)
        }
    }

    /**
     * Explicitly commit the current form state to the autofill framework
     * (the API apps call when their UI finishes) — a deterministic save
     * trigger for the 13b e2e test, instead of relying on Chromium's
     * form-submission heuristics.
     */
    fun commitAutofill() {
        val manager = getSystemService(AutofillManager::class.java)
        if (manager != null && manager.isAutofillSupported) {
            manager.commit()
        }
    }

    override fun onDestroy() {
        // Only clear the shared reference if it is still OUR view: a second
        // TestBrowserActivity may already have replaced it, and the old
        // instance's destruction must not blank the new one (3.4).
        if (activeWebView === ownWebView) {
            activeWebView = null
        }
        ownWebView = null
        super.onDestroy()
    }
}
