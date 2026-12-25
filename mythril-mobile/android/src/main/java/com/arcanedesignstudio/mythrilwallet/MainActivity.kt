package com.arcanedesignstudio.mythrilwallet

import android.annotation.SuppressLint
import android.app.Activity
import android.os.Bundle
import android.view.WindowManager
import android.webkit.JavascriptInterface
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.webkit.WebViewAssetLoader
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * Standalone Native Android App for Mythril Wallet & Dark Arts Exchange (v1.0.0).
 * - Enforces permanent FLAG_SECURE anti-screenshot / anti-recording lock
 * - Embeds native Tor 0.4.8.16 daemon (libtor.so) on 127.0.0.1:9050
 * - Serves encrypted WebCrypto UI strictly from local appassets /assets/ origin (zero clearnet egress)
 * - Routes Electrum & Atomic Swap .onion RPC asynchronously over Tor SOCKS5 via MythrilBridge
 */
class MainActivity : Activity() {
    private lateinit var torEngine: MythrilTorEngine
    private lateinit var webView: WebView
    private val bridgeExecutor: ExecutorService = Executors.newSingleThreadExecutor()

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )

        val assetLoader = WebViewAssetLoader.Builder()
            .addPathHandler("/assets/", WebViewAssetLoader.AssetsPathHandler(this))
            .build()

        WebView.setWebContentsDebuggingEnabled(false)

        webView = WebView(this)
        val s: WebSettings = webView.settings
        s.javaScriptEnabled = true
        s.domStorageEnabled = true
        s.allowFileAccess = false
        s.allowContentAccess = false
        s.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
        s.cacheMode = WebSettings.LOAD_NO_CACHE

        torEngine = MythrilTorEngine(this) { pct, statusText, ready ->
            val safeText = JSONObject.quote(statusText)
            webView.post {
                webView.evaluateJavascript(
                    "window.__onMythrilTorState && window.__onMythrilTorState($pct, $safeText, $ready);",
                    null
                )
            }
        }

        webView.addJavascriptInterface(object {
            @JavascriptInterface
            fun torPingOnionAsync(requestId: String, onionHost: String, port: Int) {
                bridgeExecutor.execute {
                    val result = torEngine.pingOnionOverTor(onionHost, port)
                    val safeId = JSONObject.quote(requestId)
                    val safeRes = JSONObject.quote(result)
                    webView.post {
                        webView.evaluateJavascript(
                            "window.__onMythrilTorPing && window.__onMythrilTorPing($safeId, $safeRes);",
                            null
                        )
                    }
                }
            }

            @JavascriptInterface
            fun sendNewNymAsync(requestId: String) {
                bridgeExecutor.execute {
                    val result = torEngine.sendNewNymSync()
                    val safeId = JSONObject.quote(requestId)
                    val safeRes = JSONObject.quote(result)
                    webView.post {
                        webView.evaluateJavascript(
                            "window.__onMythrilNewNym && window.__onMythrilNewNym($safeId, $safeRes);",
                            null
                        )
                    }
                }
            }
        }, "MythrilBridge")

        webView.webViewClient = object : WebViewClient() {
            override fun shouldInterceptRequest(
                view: WebView,
                request: WebResourceRequest
            ): WebResourceResponse {
                val url = request.url
                if (url.host == "appassets.androidplatform.net" &&
                    (url.path?.startsWith("/assets/") == true)
                ) {
                    val assetResp = assetLoader.shouldInterceptRequest(url)
                    if (assetResp != null) {
                        return assetResp
                    }
                }
                // Fail-closed: NEVER return null (which would allow clearnet fallback)
                return WebResourceResponse(
                    "text/plain",
                    "utf-8",
                    403,
                    "Blocked External Request",
                    mapOf("Cache-Control" to "no-store"),
                    ByteArrayInputStream(ByteArray(0))
                )
            }

            override fun shouldOverrideUrlLoading(
                view: WebView,
                request: WebResourceRequest
            ): Boolean {
                val url = request.url
                return !(url.host == "appassets.androidplatform.net" &&
                    (url.path?.startsWith("/assets/") == true))
            }
        }

        setContentView(webView)
        webView.loadUrl("https://appassets.androidplatform.net/assets/www/index.html")
        torEngine.start()
    }

    override fun onPause() {
        if (::webView.isInitialized) {
            webView.post {
                webView.evaluateJavascript(
                    "window.__onMythrilBackgroundLock && window.__onMythrilBackgroundLock();",
                    null
                )
            }
        }
        super.onPause()
    }

    override fun onDestroy() {
        bridgeExecutor.shutdownNow()
        if (::torEngine.isInitialized) {
            torEngine.stop()
        }
        super.onDestroy()
    }
}
