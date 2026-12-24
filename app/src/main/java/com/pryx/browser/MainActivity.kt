package com.pryx.browser

import android.annotation.SuppressLint
import android.graphics.Bitmap
import android.os.Bundle
import android.view.KeyEvent
import android.view.View
import android.view.inputmethod.EditorInfo
import android.webkit.JavascriptInterface
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.EditText
import android.widget.ProgressBar
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import java.io.BufferedReader
import java.io.InputStreamReader

class MainActivity : AppCompatActivity() {

    private lateinit var webView: WebView
    private lateinit var urlInput: EditText
    private lateinit var btnGo: Button
    private lateinit var btnReload: Button
    private lateinit var progressBar: ProgressBar
    private var analyzerJs: String = ""

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        webView = findViewById(R.id.webView)
        urlInput = findViewById(R.id.urlInput)
        btnGo = findViewById(R.id.btnGo)
        btnReload = findViewById(R.id.btnReload)
        progressBar = findViewById(R.id.progressBar)

        analyzerJs = loadAssetText("webanalyzer_pryx.js")

        setupWebView()
        setupControls()

        val initialUrl = "https://example.com"
        urlInput.setText(initialUrl)
        webView.loadUrl(initialUrl)

        Toast.makeText(this, "Pryx Rust Engine: ${RustBridge.getEngineVersion()}", Toast.LENGTH_SHORT).show()
    }

    @SuppressLint("SetJavaScriptEnabled")
    private fun setupWebView() {
        val settings: WebSettings = webView.settings
        settings.javaScriptEnabled = true
        settings.domStorageEnabled = true
        settings.databaseEnabled = true
        settings.useWideViewPort = true
        settings.loadWithOverviewMode = true
        settings.mixedContentMode = WebSettings.MIXED_CONTENT_ALWAYS_ALLOW
        settings.userAgentString = settings.userAgentString + " PryxBrowser/1.0"

        // Bridge JS <-> Rust Native
        webView.addJavascriptInterface(PryxJsInterface(), "PryxNative")

        webView.webChromeClient = object : WebChromeClient() {
            override fun onProgressChanged(view: WebView?, newProgress: Int) {
                if (newProgress < 100) {
                    progressBar.visibility = View.VISIBLE
                    progressBar.progress = newProgress
                } else {
                    progressBar.visibility = View.GONE
                }
            }
        }

        webView.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean {
                return false
            }

            override fun onPageStarted(view: WebView?, url: String?, favicon: Bitmap?) {
                super.onPageStarted(view, url, favicon)
                url?.let { urlInput.setText(it) }
            }

            override fun onPageFinished(view: WebView?, url: String?) {
                super.onPageFinished(view, url)
                // Injeksi otomatis WebAnalyzer-Pryx v12.2 setelah halaman selesai dimuat
                if (analyzerJs.isNotEmpty()) {
                    view?.evaluateJavascript(analyzerJs, null)
                }
            }
        }
    }

    private fun setupControls() {
        btnGo.setOnClickListener { navigateTo(urlInput.text.toString()) }
        btnReload.setOnClickListener { webView.reload() }

        urlInput.setOnEditorActionListener { _, actionId, event ->
            if (actionId == EditorInfo.IME_ACTION_GO ||
                (event != null && event.keyCode == KeyEvent.KEYCODE_ENTER && event.action == KeyEvent.ACTION_DOWN)
            ) {
                navigateTo(urlInput.text.toString())
                true
            } else {
                false
            }
        }
    }

    private fun navigateTo(raw: String) {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return
        val url = if (trimmed.startsWith("http://") || trimmed.startsWith("https://")) {
            trimmed
        } else {
            "https://$trimmed"
        }
        webView.loadUrl(url)
    }

    private fun loadAssetText(filename: String): String {
        return try {
            val sb = StringBuilder()
            BufferedReader(InputStreamReader(assets.open(filename))).use { reader ->
                var line = reader.readLine()
                while (line != null) {
                    sb.append(line).append('\n')
                    line = reader.readLine()
                }
            }
            sb.toString()
        } catch (e: Exception) {
            ""
        }
    }

    override fun onBackPressed() {
        if (webView.canGoBack()) {
            webView.goBack()
        } else {
            super.onBackPressed()
        }
    }

    inner class PryxJsInterface {
        @JavascriptInterface
        fun scanSecrets(text: String, sourceUrl: String): String {
            return RustBridge.scanTextForSecrets(text, sourceUrl)
        }

        @JavascriptInterface
        fun scanEndpoints(text: String, baseOrigin: String): String {
            return RustBridge.scanEndpoints(text, baseOrigin)
        }

        @JavascriptInterface
        fun getEngineVersion(): String {
            return RustBridge.getEngineVersion()
        }
    }
}
