// Copyright 2026 John "topjohnwu" Wu
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package com.topjohnwu.samloader

import android.annotation.SuppressLint
import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.graphics.Color
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.util.Log
import android.view.View
import android.view.ViewGroup
import android.view.WindowInsets
import android.view.WindowInsetsController
import android.view.WindowManager
import android.webkit.ConsoleMessage
import android.webkit.JsResult
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import android.window.OnBackInvokedCallback
import android.window.OnBackInvokedDispatcher
import androidx.webkit.JavaScriptReplyProxy
import androidx.webkit.WebMessageCompat
import androidx.webkit.WebViewCompat
import androidx.webkit.WebViewFeature
import org.json.JSONObject
import java.nio.ByteBuffer
import java.nio.ByteOrder

class MainActivity : Activity() {

  private lateinit var rootContainer: FrameLayout
  private lateinit var webView: WebView
  private lateinit var appUrl: String
  private lateinit var appOrigin: String

  private val fusRelay = FusRelay()
  private lateinit var usbBridge: UsbBridge
  private lateinit var safBridge: SafBridge

  @Volatile
  private var replyProxy: JavaScriptReplyProxy? = null

  @Volatile
  private var wakeLockActive = false

  private var pendingFileCallback: ValueCallback<Array<Uri>>? = null

  private var backInvokedCallback: Any? = null
  private var backCallbackRegistered = false

  @SuppressLint("SetJavaScriptEnabled")
  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)

    appUrl = resolveAppUrl(intent)
    appOrigin = originOf(Uri.parse(appUrl)) ?: originOf(Uri.parse(BuildConfig.APP_URL))!!

    rootContainer = FrameLayout(this)
    webView = WebView(this)
    rootContainer.addView(
      webView,
      FrameLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT,
        ViewGroup.LayoutParams.MATCH_PARENT,
      ),
    )
    setContentView(rootContainer)
    setupEdgeToEdgeInsets()
    initPredictiveBackCallback()

    usbBridge = UsbBridge(this, ::postJsonToJs, ::postBinaryToJs)
    safBridge = SafBridge(this, ::postJsonToJs, ::postBinaryToJs)
    usbBridge.register()

    if (!checkWebViewSupport()) {
      showUnsupportedWebViewPage()
      return
    }

    configureWebView()
    usbBridge.handleAttachedIntent(intent)
    webView.loadUrl(appUrl)
  }

  override fun onNewIntent(intent: Intent) {
    super.onNewIntent(intent)
    setIntent(intent)
    if (BuildConfig.DEBUG) {
      val resolved = resolveAppUrl(intent)
      if (resolved != appUrl) {
        recreate()
        return
      }
    }
    usbBridge.handleAttachedIntent(intent)
  }

  @Deprecated("Deprecated in Java")
  override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
    @Suppress("DEPRECATION")
    super.onActivityResult(requestCode, resultCode, data)

    if (requestCode == REQ_FILE_CHOOSER) {
      val cb = pendingFileCallback
      pendingFileCallback = null
      if (cb != null) {
        cb.onReceiveValue(extractSelectedUris(resultCode, data))
      }
      return
    }
    if (safBridge.onActivityResult(requestCode, resultCode, data)) {
      return
    }
  }

  @Deprecated("Deprecated in Java")
  override fun onBackPressed() {
    if (handleBackNavigation()) return
    @Suppress("DEPRECATION")
    super.onBackPressed()
  }

  override fun onDestroy() {
    unregisterPredictiveBackCallback()
    pendingFileCallback?.onReceiveValue(null)
    pendingFileCallback = null
    replyProxy = null
    if (::usbBridge.isInitialized) usbBridge.unregister()
    if (::safBridge.isInitialized) safBridge.shutdown()
    fusRelay.shutdown()
    if (::webView.isInitialized) {
      rootContainer.removeView(webView)
      webView.destroy()
    }
    super.onDestroy()
  }

  private fun initPredictiveBackCallback() {
    if (Build.VERSION.SDK_INT >= 33) {
      backInvokedCallback = OnBackInvokedCallback {
        if (!handleBackNavigation()) {
          unregisterPredictiveBackCallback()
          finish()
        }
      }
    }
  }

  private fun updateBackCallback() {
    if (Build.VERSION.SDK_INT < 33) return
    val cb = backInvokedCallback as? OnBackInvokedCallback ?: return
    if (wakeLockActive && !backCallbackRegistered) {
      onBackInvokedDispatcher.registerOnBackInvokedCallback(
        OnBackInvokedDispatcher.PRIORITY_DEFAULT,
        cb,
      )
      backCallbackRegistered = true
    } else if (!wakeLockActive && backCallbackRegistered) {
      unregisterPredictiveBackCallback()
    }
  }

  private fun unregisterPredictiveBackCallback() {
    if (Build.VERSION.SDK_INT < 33 || !backCallbackRegistered) return
    val cb = backInvokedCallback as? OnBackInvokedCallback ?: return
    try {
      onBackInvokedDispatcher.unregisterOnBackInvokedCallback(cb)
    } catch (_: Throwable) {
    }
    backCallbackRegistered = false
  }

  private fun handleBackNavigation(): Boolean {
    if (!wakeLockActive) return false
    if (isFinishing || isDestroyed) return true
    AlertDialog.Builder(this)
      .setTitle("Operation in progress")
      .setMessage("A firmware download or flash is currently active. Exit anyway?")
      .setPositiveButton("Exit") { _, _ ->
        wakeLockActive = false
        updateBackCallback()
        finish()
      }
      .setNegativeButton("Stay", null)
      .show()
    return true
  }

  private fun resolveAppUrl(launchIntent: Intent?): String {
    if (BuildConfig.DEBUG) {
      val override = launchIntent?.getStringExtra("url")?.trim()
      if (!override.isNullOrEmpty()) {
        val uri = Uri.parse(override)
        val scheme = uri.scheme?.lowercase()
        val host = uri.host?.lowercase()
        if (scheme == "https" || (scheme == "http" && (host == "127.0.0.1" || host == "localhost"))) {
          return override
        }
      }
    }
    return BuildConfig.APP_URL
  }

  private fun originOf(uri: Uri?): String? {
    if (uri == null) return null
    val scheme = uri.scheme?.lowercase()?.takeIf { it.isNotBlank() } ?: return null
    val host = uri.host?.lowercase()?.takeIf { it.isNotBlank() } ?: return null
    val port = uri.port
    val isDefaultPort = port == -1 ||
      (scheme == "https" && port == 443) ||
      (scheme == "http" && port == 80)
    return if (isDefaultPort) "$scheme://$host" else "$scheme://$host:$port"
  }

  private fun checkWebViewSupport(): Boolean {
    return WebViewFeature.isFeatureSupported(WebViewFeature.DOCUMENT_START_SCRIPT) &&
      WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER) &&
      WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_ARRAY_BUFFER)
  }

  @SuppressLint("SetJavaScriptEnabled")
  private fun configureWebView() {
    if (BuildConfig.DEBUG) {
      WebView.setWebContentsDebuggingEnabled(true)
    }

    webView.settings.apply {
      javaScriptEnabled = true
      domStorageEnabled = true
      cacheMode = WebSettings.LOAD_DEFAULT
      mediaPlaybackRequiresUserGesture = false
      setSupportMultipleWindows(false)
      allowFileAccess = false
      allowContentAccess = true
    }

    val prodOrigin = originOf(Uri.parse(BuildConfig.APP_URL))!!
    val allowedOrigins = if (BuildConfig.DEBUG) {
      setOf(prodOrigin, appOrigin)
    } else {
      setOf(prodOrigin)
    }

    val bridgeScript = assets.open("samloader_bridge.js").bufferedReader().use { it.readText() }
      .replace("/*__SAMLOADER_APP_VERSION__*/ 0", BuildConfig.VERSION_CODE.toString())
    WebViewCompat.addDocumentStartJavaScript(webView, bridgeScript, allowedOrigins)

    WebViewCompat.addWebMessageListener(
      webView,
      "__samloaderNative",
      allowedOrigins,
    ) { _, message, _, isMainFrame, proxy ->
      if (!isMainFrame) return@addWebMessageListener
      replyProxy = proxy
      handleWebMessage(message)
    }

    webView.webViewClient = object : WebViewClient() {
      override fun shouldInterceptRequest(
        view: WebView,
        request: WebResourceRequest,
      ): WebResourceResponse? {
        val uri = request.url
        val reqOrigin = originOf(uri)
        if (reqOrigin != null && reqOrigin in allowedOrigins && uri.path?.endsWith("/__fus_relay") == true) {
          return fusRelay.intercept(uri)
        }
        return super.shouldInterceptRequest(view, request)
      }

      override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
        val uri = request.url
        val reqOrigin = originOf(uri)
        if (reqOrigin != null && reqOrigin in allowedOrigins) {
          return false
        }
        val scheme = uri.scheme?.lowercase()
        if (scheme == "http" || scheme == "https") {
          try {
            startActivity(Intent(Intent.ACTION_VIEW, uri))
          } catch (_: Throwable) {
          }
        }
        // Block any off-origin or non-HTTP(S) navigation inside the WebView
        return true
      }

      override fun onReceivedError(
        view: WebView,
        request: WebResourceRequest,
        error: WebResourceError,
      ) {
        if (request.isForMainFrame) {
          showOfflineFallback(error.description?.toString() ?: "Unable to load samloader-web")
        }
      }
    }

    webView.webChromeClient = object : WebChromeClient() {
      override fun onShowFileChooser(
        webView: WebView,
        filePathCallback: ValueCallback<Array<Uri>>,
        fileChooserParams: FileChooserParams,
      ): Boolean {
        pendingFileCallback?.onReceiveValue(null)
        pendingFileCallback = filePathCallback
        val multiple = fileChooserParams.mode == FileChooserParams.MODE_OPEN_MULTIPLE
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
          addCategory(Intent.CATEGORY_OPENABLE)
          type = "*/*"
          putExtra(Intent.EXTRA_ALLOW_MULTIPLE, multiple)
        }
        return try {
          @Suppress("DEPRECATION")
          startActivityForResult(intent, REQ_FILE_CHOOSER)
          true
        } catch (_: Throwable) {
          pendingFileCallback = null
          false
        }
      }

      override fun onJsConfirm(
        view: WebView,
        url: String,
        message: String,
        result: JsResult,
      ): Boolean {
        if (isFinishing || isDestroyed) {
          result.cancel()
          return true
        }
        var settled = false
        val settle: (Boolean) -> Unit = { confirmed ->
          if (!settled) {
            settled = true
            if (confirmed) result.confirm() else result.cancel()
          }
        }
        AlertDialog.Builder(this@MainActivity)
          .setMessage(message)
          .setPositiveButton(android.R.string.ok) { _, _ -> settle(true) }
          .setNegativeButton(android.R.string.cancel) { _, _ -> settle(false) }
          .setOnCancelListener { settle(false) }
          .show()
        return true
      }

      override fun onJsAlert(
        view: WebView,
        url: String,
        message: String,
        result: JsResult,
      ): Boolean {
        if (isFinishing || isDestroyed) {
          result.cancel()
          return true
        }
        var settled = false
        val settle = {
          if (!settled) {
            settled = true
            result.confirm()
          }
        }
        AlertDialog.Builder(this@MainActivity)
          .setMessage(message)
          .setPositiveButton(android.R.string.ok) { _, _ -> settle() }
          .setOnCancelListener { settle() }
          .show()
        return true
      }

      override fun onConsoleMessage(consoleMessage: ConsoleMessage): Boolean {
        if (BuildConfig.DEBUG) {
          Log.d(
            TAG,
            "[${consoleMessage.messageLevel()}] ${consoleMessage.message()} " +
              "(${consoleMessage.sourceId()}:${consoleMessage.lineNumber()})",
          )
        }
        return super.onConsoleMessage(consoleMessage)
      }
    }
  }

  private fun handleWebMessage(message: WebMessageCompat) {
    try {
      when (message.type) {
        WebMessageCompat.TYPE_STRING -> {
          val text = message.data ?: return
          val json = try {
            JSONObject(text)
          } catch (_: Throwable) {
            return
          }
          val type = json.optString("type")
          when {
            type == "hello" -> {
              // Reset per-document native state on page load/reload so stale claimed USB
              // interfaces, open SAF descriptors, or wake locks never leak across reloads.
              setWakeLockActive(false)
              fusRelay.resetPage()
              usbBridge.resetPage()
              safBridge.resetPage()
            }
            type == "fus_prepare" -> handleFusPrepare(json)
            type == "fus_abort" -> {
              val reqId = json.optString("reqId")
              if (reqId.isNotEmpty()) fusRelay.abort(reqId)
            }
            type == "wake_lock" -> setWakeLockActive(json.optBoolean("active", false))
            type == "theme_color" -> applyThemeColor(json.optString("color"))
            type.startsWith("usb_") -> usbBridge.handleControlMessage(json)
            type.startsWith("saf_") -> safBridge.handleControlMessage(json)
          }
        }

        WebMessageCompat.TYPE_ARRAY_BUFFER -> {
          val bytes = message.arrayBuffer
          if (bytes.size < UsbBridge.BIN_REQ_HEADER_SIZE) return
          val hdr = ByteBuffer.wrap(bytes, 0, UsbBridge.BIN_REQ_HEADER_SIZE)
            .order(ByteOrder.LITTLE_ENDIAN)
          val op = hdr.int
          val reqId = hdr.int
          val targetId = hdr.int
          val p1 = hdr.int
          val p2 = hdr.int
          val p3 = hdr.int
          when (op) {
            UsbBridge.OP_USB_TRANSFER_OUT,
            UsbBridge.OP_USB_TRANSFER_IN,
            UsbBridge.OP_USB_CONTROL_OUT,
            UsbBridge.OP_USB_CONTROL_IN,
            -> usbBridge.handleBinaryMessage(op, reqId, targetId, p1, p2, bytes)

            SafBridge.OP_SAF_WRITE,
            SafBridge.OP_SAF_READ,
            SafBridge.OP_SAVE_BLOB,
            -> safBridge.handleBinaryMessage(op, reqId, targetId, p1, p2, p3, bytes)
          }
        }
      }
    } catch (e: Throwable) {
      if (BuildConfig.DEBUG) {
        Log.e(TAG, "Unhandled error in WebMessage listener", e)
      }
    }
  }

  private fun handleFusPrepare(msg: JSONObject) {
    val id = msg.optInt("id", 0)
    try {
      val method = msg.optString("method", "GET")
      val url = msg.getString("url")
      val headersJson = msg.optJSONArray("headers")
      val headers = ArrayList<Pair<String, String>>(headersJson?.length() ?: 0)
      if (headersJson != null) {
        for (i in 0 until headersJson.length()) {
          val pair = headersJson.optJSONArray(i) ?: continue
          if (pair.length() >= 2) {
            headers.add(pair.getString(0) to pair.getString(1))
          }
        }
      }
      val body = if (msg.isNull("body")) null else msg.optString("body")
      val reqId = fusRelay.prepare(method, url, headers, body)
      postJsonToJs(JSONObject().put("id", id).put("ok", true).put("reqId", reqId))
    } catch (e: Throwable) {
      postJsonToJs(
        JSONObject()
          .put("id", id)
          .put("ok", false)
          .put("error", e.message ?: "Failed to prepare FUS request"),
      )
    }
  }

  private fun postJsonToJs(obj: JSONObject) {
    val payload = obj.toString()
    runOnUiThread {
      try {
        replyProxy?.postMessage(payload)
      } catch (_: Throwable) {
      }
    }
  }

  private fun postBinaryToJs(bytes: ByteArray) {
    runOnUiThread {
      try {
        replyProxy?.postMessage(bytes)
      } catch (_: Throwable) {
      }
    }
  }

  private fun setWakeLockActive(active: Boolean) {
    wakeLockActive = active
    runOnUiThread {
      if (active) {
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
      } else {
        window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
      }
      updateBackCallback()
    }
  }

  private fun applyThemeColor(hex: String?) {
    if (hex.isNullOrBlank()) return
    val color = try {
      Color.parseColor(hex.trim())
    } catch (_: Throwable) {
      return
    }
    val luminance =
      0.2126 * Color.red(color) + 0.7152 * Color.green(color) + 0.0722 * Color.blue(color)
    val isLight = luminance > 128.0

    runOnUiThread {
      rootContainer.setBackgroundColor(color)
      @Suppress("DEPRECATION")
      window.statusBarColor = color
      @Suppress("DEPRECATION")
      window.navigationBarColor = color
      if (Build.VERSION.SDK_INT >= 30) {
        val mask = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or
          WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
        window.insetsController?.setSystemBarsAppearance(if (isLight) mask else 0, mask)
      } else {
        @Suppress("DEPRECATION")
        var flags = window.decorView.systemUiVisibility
        @Suppress("DEPRECATION")
        var lightMask = View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR
        if (Build.VERSION.SDK_INT >= 27) {
          @Suppress("DEPRECATION")
          lightMask = lightMask or View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR
        }
        flags = if (isLight) flags or lightMask else flags and lightMask.inv()
        @Suppress("DEPRECATION")
        window.decorView.systemUiVisibility = flags
      }
    }
  }

  private fun setupEdgeToEdgeInsets() {
    if (Build.VERSION.SDK_INT >= 30) {
      @Suppress("DEPRECATION")
      window.setDecorFitsSystemWindows(false)
      rootContainer.setOnApplyWindowInsetsListener { view, insets ->
        val bars = insets.getInsets(
          WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout(),
        )
        val ime = insets.getInsets(WindowInsets.Type.ime())
        view.setPadding(bars.left, bars.top, bars.right, maxOf(bars.bottom, ime.bottom))
        WindowInsets.CONSUMED
      }
    }
  }

  private fun extractSelectedUris(resultCode: Int, data: Intent?): Array<Uri>? {
    if (resultCode != RESULT_OK || data == null) return null
    val clip = data.clipData
    if (clip != null && clip.itemCount > 0) {
      return Array(clip.itemCount) { i -> clip.getItemAt(i).uri }
    }
    val single = data.data ?: return null
    return arrayOf(single)
  }

  private fun escapeHtml(text: String): String {
    return text
      .replace("&", "&amp;")
      .replace("<", "&lt;")
      .replace(">", "&gt;")
      .replace("\"", "&quot;")
      .replace("'", "&#39;")
  }

  private fun showOfflineFallback(reason: String) {
    val safeReason = escapeHtml(reason)
    val safeUrl = escapeHtml(appUrl)
    val html = """
      <!DOCTYPE html>
      <html>
      <head>
        <meta name="viewport" content="width=device-width,initial-scale=1">
        <style>
          body { font-family: sans-serif; display: flex; align-items: center; justify-content: center;
                 min-height: 100vh; margin: 0; padding: 24px; box-sizing: border-box;
                 background: #f8f9fa; color: #1f1f1f; text-align: center; }
          @media (prefers-color-scheme: dark) {
            body { background: #1b1c1d; color: #e3e3e3; }
            button { background: #8ab4f8; color: #062e6f; }
          }
          h2 { margin: 0 0 8px; font-size: 20px; }
          p { margin: 0 0 20px; opacity: 0.75; font-size: 14px; }
          button { border: none; border-radius: 999px; padding: 10px 24px; font-size: 14px;
                   font-weight: 600; background: #0b57d0; color: #fff; }
        </style>
      </head>
      <body>
        <div>
          <h2>Offline</h2>
          <p>$safeReason</p>
          <button data-url="$safeUrl" onclick="location.replace(this.dataset.url)">Retry</button>
        </div>
      </body>
      </html>
    """.trimIndent()
    webView.loadDataWithBaseURL(appUrl, html, "text/html", "utf-8", null)
  }

  private fun showUnsupportedWebViewPage() {
    val html = """
      <!DOCTYPE html>
      <html>
      <head><meta name="viewport" content="width=device-width,initial-scale=1"></head>
      <body style="font-family:sans-serif;padding:24px;">
        <h2>Android System WebView Update Required</h2>
        <p>Please update Android System WebView (Chromium 116+) from Google Play to run samloader-rs.</p>
      </body>
      </html>
    """.trimIndent()
    webView.loadData(html, "text/html", "utf-8")
  }

  companion object {
    private const val TAG = "SamloaderWeb"
    private const val REQ_FILE_CHOOSER = 1001
  }
}
