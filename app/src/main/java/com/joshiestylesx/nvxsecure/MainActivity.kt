
package com.joshiestylesx.nvxsecure

import android.annotation.SuppressLint
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Color
import android.os.Bundle
import android.os.Debug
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
import java.security.MessageDigest

class MainActivity : AppCompatActivity() {

    private lateinit var webView: WebView
    private lateinit var refresh: SwipeRefreshLayout

    private val trustedHost = "joshiestylesx-1.onrender.com"

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        window.statusBarColor = Color.rgb(7, 17, 31)
        window.navigationBarColor = Color.rgb(7, 17, 31)
        window.setSoftInputMode(
            WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE
        )

        if (!integrityChecksPass()) {
            showBlockedScreen()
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

        webView.loadUrl(BuildConfig.START_URL)
    }

    private fun integrityChecksPass(): Boolean {

        if (BuildConfig.DEBUG) return true

        if (Debug.isDebuggerConnected() ||
            Debug.waitingForDebugger()
        ) return false

        if (
            applicationInfo.flags and
            ApplicationInfo.FLAG_DEBUGGABLE != 0
        ) return false

        val expected = BuildConfig.EXPECTED_CERT_SHA256

        if (expected.isNotBlank()) {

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

            if (!actual.equals(expected, ignoreCase = true)) {
                return false
            }
        }

        return true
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
                refresh.isRefreshing = false
            }

            override fun onReceivedError(
                view: WebView,
                request: WebResourceRequest,
                error: android.webkit.WebResourceError
            ) {
                if (request.isForMainFrame) {
                    refresh.isRefreshing = false
                }
            }
        }
    }

    private fun showBlockedScreen() {

        val message = TextView(this).apply {
            text = "NVX security check failed.\n\nThis build cannot be trusted. Install the original secured build."
            setTextColor(Color.WHITE)
            textSize = 17f
            gravity = android.view.Gravity.CENTER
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

    @Deprecated("Deprecated in Android")
    override fun onBackPressed() {

        if (
            ::webView.isInitialized &&
            webView.canGoBack()
        ) {
            webView.goBack()
        } else {
            super.onBackPressed()
        }
    }
}
