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
 * WebView is the only component that reports both a web domain and a web
 * scheme into the autofill structure (ViewStructure has setWebDomain but
 * no setWebScheme), so the fail-closed origin rules of the service can
 * only be exercised end-to-end through a real web view.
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
