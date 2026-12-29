
package com.joshiestylesx.nvxsecure

import android.annotation.SuppressLint
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Color
import android.os.Bundle
import android.os.Debug
import android.view.Gravity
import android.view.WindowManager
import android.webkit.CookieManager
import android.webkit.SslErrorHandler
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.swiperefreshlayout.widget.SwipeRefreshLayout
import androidx.webkit.WebViewCompat
import androidx.webkit.WebViewFeature
import org.json.JSONObject
import java.security.MessageDigest

class MainActivity : AppCompatActivity() {

    private lateinit var webView: WebView
    private lateinit var refresh: SwipeRefreshLayout

    private val trustedHost = android.net.Uri.parse(BuildConfig.START_URL).host ?: error("Invalid backend URL")

    private var securityBlocked = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        window.statusBarColor = Color.rgb(7, 17, 31)
        window.navigationBarColor = Color.rgb(7, 17, 31)
        window.setSoftInputMode(
            WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE
        )

        if (!integrityChecksPass()) {
            blockApp()
            return
        }

        refresh = SwipeRefreshLayout(this).apply {
            setColorSchemeColors(Color.rgb(0, 215, 255))
            setProgressBackgroundColorSchemeColor(Color.rgb(7, 17, 31))
        }

        webView = WebView(this)

        refresh.addView(
            webView,
            android.view.ViewGroup.LayoutParams(
                android.view.ViewGroup.LayoutParams.MATCH_PARENT,
                android.view.ViewGroup.LayoutParams.MATCH_PARENT
            )
        )

        setContentView(refresh)

        configureWebView()
        refresh.setOnRefreshListener {
            webView.reload()
        }

        // Enrollment runs off the UI thread. Protected API calls are unavailable until
        // the server has verified this installation's hardware-backed signing key.
        Thread {
            try {
                val deviceId = AttestationBridge.enroll(applicationContext)
                runOnUiThread {
                    if (!isFinishing && !securityBlocked) {
                        if (!installOriginRestrictedBridge(AttestationBridge(deviceId))) {
                            blockApp("DEVICE VERIFICATION FAILED\n\nThis Android WebView does not support the required secure message bridge. Update Android System WebView and try again.")
                            return@runOnUiThread
                        }
                        webView.loadUrl(BuildConfig.START_URL)
                    }
                }
            } catch (e: Exception) {
                runOnUiThread { blockApp("DEVICE VERIFICATION FAILED\n\n${e.message ?: "This device could not be verified."}") }
            }
        }.start()
    }

    private fun installOriginRestrictedBridge(bridge: AttestationBridge): Boolean {
        if (!WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)) return false
        val trustedOrigin = "https://$trustedHost"
        return try {
            WebViewCompat.addWebMessageListener(
                webView,
                "NVXDeviceAuth",
                setOf(trustedOrigin)
            ) { _, message, sourceOrigin, isMainFrame, replyProxy ->
                try {
                    if (!isMainFrame || sourceOrigin.scheme != "https" || sourceOrigin.host != trustedHost ||
                        (sourceOrigin.port != -1 && sourceOrigin.port != 443)) {
                        replyProxy.postMessage(JSONObject().put("ok", false).put("error", "Untrusted frame or origin").toString())
                    } else {
                        val request = JSONObject(message.data ?: "{}")
                        val requestId = request.optString("requestId")
                        val method = request.optString("method")
                        val path = request.optString("path")
                        val body = request.optString("body")
                        val proof = JSONObject(bridge.signRequest(method, path, body))
                        proof.put("requestId", requestId)
                        replyProxy.postMessage(proof.toString())
                    }
                } catch (e: Exception) {
                    replyProxy.postMessage(JSONObject().put("ok", false).put("error", "Device signing request rejected").toString())
                }
            }
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun integrityChecksPass(): Boolean {

        // Development builds are allowed to run without release checks.
        if (BuildConfig.DEBUG) return true

        // Reject attached or waiting debuggers.
        if (
            Debug.isDebuggerConnected() ||
            Debug.waitingForDebugger()
        ) return false

        // Release application must not be debuggable.
        if (
            applicationInfo.flags and
            ApplicationInfo.FLAG_DEBUGGABLE != 0
        ) return false

        // A missing fingerprint must fail closed.
        val expected = BuildConfig.EXPECTED_CERT_SHA256
            .replace(":", "")
            .trim()

        if (
            expected.isBlank() ||
            !expected.matches(Regex("[A-Fa-f0-9]{64}"))
        ) return false

        val actual = try {

            val packageInfo =
                if (android.os.Build.VERSION.SDK_INT >= 28) {

                    packageManager.getPackageInfo(
                        packageName,
                        PackageManager.GET_SIGNING_CERTIFICATES
                    )

                } else {

                    @Suppress("DEPRECATION")
                    packageManager.getPackageInfo(
                        packageName,
                        PackageManager.GET_SIGNATURES
                    )
                }

            val signatures =
                if (android.os.Build.VERSION.SDK_INT >= 28) {

                    packageInfo.signingInfo?.apkContentsSigners

                } else {

                    @Suppress("DEPRECATION")
                    packageInfo.signatures
                }

            val certBytes =
                signatures?.firstOrNull()?.toByteArray()
                    ?: return false

            MessageDigest.getInstance("SHA-256")
                .digest(certBytes)
                .joinToString("") {
                    "%02X".format(it)
                }

        } catch (_: Exception) {
            return false
        }

        return actual.equals(expected, ignoreCase = true)
    }

    override fun onResume() {
        super.onResume()

        if (
            !securityBlocked &&
            !integrityChecksPass()
        ) {
            blockApp()
        }
    }

    private fun blockApp(messageText: String = "NVX SECURITY CHECK FAILED\n\nThis application could not verify its integrity.\n\nInstall the original secured version.") {

        if (securityBlocked) return

        securityBlocked = true

        if (::webView.isInitialized) {
            webView.stopLoading()
            webView.destroy()
        }

        val message = TextView(this).apply {
            text = messageText

            setTextColor(Color.WHITE)
            textSize = 17f
            gravity = Gravity.CENTER
            setPadding(32, 32, 32, 32)
            setBackgroundColor(Color.rgb(7, 17, 31))
        }

        setContentView(
            FrameLayout(this).apply {
                addView(
                    message,
                    FrameLayout.LayoutParams(-1, -1)
                )
            }
        )
    }

    @SuppressLint("SetJavaScriptEnabled")
    private fun configureWebView() {

        webView.setBackgroundColor(Color.rgb(7, 17, 31))
        webView.isLongClickable = false
        webView.setOnLongClickListener { true }

        webView.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            databaseEnabled = true
            allowFileAccess = false
            allowContentAccess = false
            javaScriptCanOpenWindowsAutomatically = false
            setSupportMultipleWindows(false)
            mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
            cacheMode = WebSettings.LOAD_DEFAULT
            userAgentString = "$userAgentString NVXSecureAndroid"

            if (android.os.Build.VERSION.SDK_INT >= 26) {
                safeBrowsingEnabled = true
            }
        }

        CookieManager.getInstance().setAcceptCookie(true)

        CookieManager.getInstance()
            .setAcceptThirdPartyCookies(webView, false)

        webView.webChromeClient = WebChromeClient()

        webView.webViewClient = object : WebViewClient() {

            override fun shouldOverrideUrlLoading(
                view: WebView,
                request: WebResourceRequest
            ): Boolean {

                val uri = request.url

                if (
                    uri.scheme == "https" &&
                    uri.host == trustedHost
                ) return false

                if (
                    uri.scheme == "https" ||
                    uri.scheme == "mailto" ||
                    uri.scheme == "tel"
                ) {
                    try {
                        startActivity(
                            Intent(Intent.ACTION_VIEW, uri)
                        )
                    } catch (_: Exception) {
                    }
                }

                return true
            }

            override fun onReceivedSslError(
                view: WebView,
                handler: SslErrorHandler,
                error: android.net.http.SslError
            ) {
                handler.cancel()
            }

            override fun onPageFinished(
                view: WebView,
                url: String
            ) {
                if (::refresh.isInitialized) {
                    refresh.isRefreshing = false
                }
            }

            override fun onReceivedError(
                view: WebView,
                request: WebResourceRequest,
                error: android.webkit.WebResourceError
            ) {
                if (
                    request.isForMainFrame &&
                    ::refresh.isInitialized
                ) {
                    refresh.isRefreshing = false
                }
            }
        }
    }

    @Deprecated("Deprecated in Android")
    override fun onBackPressed() {

        if (
            ::webView.isInitialized &&
            !securityBlocked &&
            webView.canGoBack()
        ) {
            webView.goBack()
        } else {
            super.onBackPressed()
        }
    }

    override fun onDestroy() {
        if (::webView.isInitialized) {
            webView.stopLoading()
            webView.destroy()
        }
        super.onDestroy()
    }
}
