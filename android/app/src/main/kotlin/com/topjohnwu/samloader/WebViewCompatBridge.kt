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

import android.os.Build
import android.webkit.WebView
import java.lang.reflect.InvocationHandler
import java.lang.reflect.Method

/**
 * Zero-dependency bridge to Android System WebView's stable Chromium support-lib reflection
 * boundary (`org.chromium.support_lib_glue.SupportLibReflectionUtil`).
 *
 * Implements only the three WebView APIs needed by samloader:
 * `DOCUMENT_START_SCRIPT`, `WEB_MESSAGE_LISTENER`, and `WEB_MESSAGE_ARRAY_BUFFER`.
 */
object WebViewCompatBridge {

  class ReplyProxy internal constructor(private val handler: InvocationHandler) {
    fun postMessage(text: String) {
      val glue = glue ?: return
      call(handler, glue.replyPostString, text)
    }

    fun postMessage(bytes: ByteArray) {
      val glue = glue ?: return
      val payloadHandler = InvocationHandler { proxy, method, args ->
        when (method.name) {
          "getSupportedFeatures" -> EMPTY_STRINGS
          "getType" -> TYPE_ARRAY_BUFFER
          "getAsArrayBuffer" -> bytes
          "getAsString" -> null
          "equals" -> proxy === args?.get(0)
          "hashCode" -> System.identityHashCode(proxy)
          "toString" -> "WebMessagePayload(bytes=${bytes.size})"
          else -> null
        }
      }
      call(handler, glue.replyPostPayload, payloadHandler)
    }
  }

  private class Glue(
    val factory: InvocationHandler,
    val supportedFeatures: Set<String>,
    val createWebView: Method,
    val addDocStartJs: Method,
    val addWebMsgListener: Method,
    val getMessagePayload: Method,
    val payloadGetType: Method,
    val payloadGetAsString: Method,
    val payloadGetAsArrayBuffer: Method,
    val replyPostString: Method,
    val replyPostPayload: Method,
  )

  private fun call(handler: InvocationHandler, method: Method, vararg args: Any?): Any? {
    return handler.invoke(null, method, if (args.isEmpty()) null else args)
  }

  private val glue: Glue? by lazy { loadGlue() }

  fun isSupported(): Boolean {
    val g = glue ?: return false
    return REQUIRED_FEATURES.all { feat ->
      feat in g.supportedFeatures || "$feat:dev" in g.supportedFeatures
    }
  }

  fun addDocumentStartJavaScript(
    webView: WebView,
    script: String,
    allowedOrigins: Set<String>,
  ) {
    val g = glue ?: return
    val provider = call(g.factory, g.createWebView, webView) as InvocationHandler
    call(provider, g.addDocStartJs, script, allowedOrigins.toTypedArray())
  }

  fun addWebMessageListener(
    webView: WebView,
    jsObjectName: String,
    allowedOrigins: Set<String>,
    onString: (String, ReplyProxy) -> Unit,
    onBinary: (ByteArray, ReplyProxy) -> Unit,
  ) {
    val g = glue ?: return
    val provider = call(g.factory, g.createWebView, webView) as InvocationHandler
    val listener = InvocationHandler { proxy, method, args ->
      when (method.name) {
        "getSupportedFeatures" -> LISTENER_FEATURES
        "onPostMessage" -> {
          val isMainFrame = args?.get(3) as? Boolean == true
          if (isMainFrame) {
            val msgHandler = args[1] as? InvocationHandler
            val replyHandler = args[4] as? InvocationHandler
            if (msgHandler != null && replyHandler != null) {
              val payloadHandler = call(msgHandler, g.getMessagePayload) as? InvocationHandler
              if (payloadHandler != null) {
                val reply = ReplyProxy(replyHandler)
                when (call(payloadHandler, g.payloadGetType) as? Int) {
                  TYPE_STRING -> {
                    val text = call(payloadHandler, g.payloadGetAsString) as? String
                    if (text != null) onString(text, reply)
                  }
                  TYPE_ARRAY_BUFFER -> {
                    val bytes = call(payloadHandler, g.payloadGetAsArrayBuffer) as? ByteArray
                    if (bytes != null) onBinary(bytes, reply)
                  }
                }
              }
            }
          }
          null
        }
        "equals" -> proxy === args?.get(0)
        "hashCode" -> System.identityHashCode(proxy)
        "toString" -> "SamloaderWebMessageListener"
        else -> null
      }
    }
    call(provider, g.addWebMsgListener, jsObjectName, allowedOrigins.toTypedArray(), listener)
  }

  private fun loadGlue(): Glue? {
    return try {
      val cl = getWebViewClassLoader()
      val factory = Class.forName(
        "org.chromium.support_lib_glue.SupportLibReflectionUtil",
        false,
        cl,
      ).getDeclaredMethod("createWebViewProviderFactory").invoke(null) as InvocationHandler

      val factoryIface = Class.forName("$BOUNDARY_PKG.WebViewProviderFactoryBoundaryInterface", false, cl)
      val providerIface = Class.forName("$BOUNDARY_PKG.WebViewProviderBoundaryInterface", false, cl)
      val msgIface = Class.forName("$BOUNDARY_PKG.WebMessageBoundaryInterface", false, cl)
      val payloadIface = Class.forName("$BOUNDARY_PKG.WebMessagePayloadBoundaryInterface", false, cl)
      val replyIface = Class.forName("$BOUNDARY_PKG.JsReplyProxyBoundaryInterface", false, cl)

      val getFeatures = factoryIface.getDeclaredMethod("getSupportedFeatures")
      @Suppress("UNCHECKED_CAST")
      val features = (factory.invoke(null, getFeatures, null) as? Array<String>)?.toSet()
        ?: emptySet()

      Glue(
        factory = factory,
        supportedFeatures = features,
        createWebView = factoryIface.getDeclaredMethod("createWebView", WebView::class.java),
        addDocStartJs = providerIface.getDeclaredMethod(
          "addDocumentStartJavaScript",
          String::class.java,
          Array<String>::class.java,
        ),
        addWebMsgListener = providerIface.getDeclaredMethod(
          "addWebMessageListener",
          String::class.java,
          Array<String>::class.java,
          InvocationHandler::class.java,
        ),
        getMessagePayload = msgIface.getDeclaredMethod("getMessagePayload"),
        payloadGetType = payloadIface.getDeclaredMethod("getType"),
        payloadGetAsString = payloadIface.getDeclaredMethod("getAsString"),
        payloadGetAsArrayBuffer = payloadIface.getDeclaredMethod("getAsArrayBuffer"),
        replyPostString = replyIface.getDeclaredMethod("postMessage", String::class.java),
        replyPostPayload = replyIface.getDeclaredMethod(
          "postMessageWithPayload",
          InvocationHandler::class.java,
        ),
      )
    } catch (_: Throwable) {
      null
    }
  }

  private fun getWebViewClassLoader(): ClassLoader {
    if (Build.VERSION.SDK_INT >= 28) {
      return WebView.getWebViewClassLoader()
    }
    val factory = WebView::class.java.getDeclaredMethod("getFactory").apply {
      isAccessible = true
    }.invoke(null)!!
    return factory.javaClass.classLoader!!
  }

  private const val BOUNDARY_PKG = "org.chromium.support_lib_boundary"
  private const val TYPE_STRING = 0
  private const val TYPE_ARRAY_BUFFER = 1
  private val EMPTY_STRINGS = emptyArray<String>()
  private val LISTENER_FEATURES = arrayOf("WEB_MESSAGE_LISTENER", "WEB_MESSAGE_ARRAY_BUFFER")
  private val REQUIRED_FEATURES = arrayOf(
    "DOCUMENT_START_SCRIPT:1",
    "WEB_MESSAGE_LISTENER",
    "WEB_MESSAGE_ARRAY_BUFFER",
  )
}
