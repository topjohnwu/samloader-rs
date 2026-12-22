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

import android.net.Uri
import android.util.Base64
import android.webkit.WebResourceResponse
import org.json.JSONArray
import java.io.ByteArrayInputStream
import java.io.FilterInputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException

/**
 * Native HTTP/HTTPS streaming relay for Samsung's allowlisted FUS endpoints.
 *
 * Metadata and small XML POST bodies are registered via [prepare] over the origin-locked
 * WebMessageListener, then fetched via same-origin `/__fus_relay?id=<reqId>` so
 * `WebViewClient.shouldInterceptRequest` can stream responses directly into Chromium's
 * `ReadableStream` without Base64 overhead.
 */
class FusRelay {

  private data class PreparedRequest(
    val method: String,
    val url: String,
    val host: String,
    val headers: List<Pair<String, String>>,
    val body: ByteArray?,
  )

  private class RequestState(val prepared: PreparedRequest) {
    var started = false
    var aborted = false
    var conn: HttpURLConnection? = null
  }

  private val requests = ConcurrentHashMap<String, RequestState>()
  private val cookieJar = ConcurrentHashMap<String, ConcurrentHashMap<String, String>>()
  private val abortExecutor = Executors.newCachedThreadPool()

  fun prepare(
    method: String,
    rawUrl: String,
    headers: List<Pair<String, String>>,
    body: String?,
  ): String {
    val upperMethod = method.uppercase()
    require(upperMethod == "GET" || upperMethod == "POST") {
      "Unsupported HTTP method: $upperMethod"
    }
    val (validatedUrl, host) = validateAllowedUrl(rawUrl, upperMethod)
    val reqId = UUID.randomUUID().toString()
    val bodyBytes = body?.toByteArray(Charsets.UTF_8)
    requests[reqId] = RequestState(
      PreparedRequest(upperMethod, validatedUrl, host, headers, bodyBytes),
    )
    return reqId
  }

  fun abort(reqId: String) {
    val state = requests.remove(reqId) ?: return
    val connToClose: HttpURLConnection?
    synchronized(state) {
      state.aborted = true
      connToClose = state.conn
    }
    if (connToClose != null) {
      disconnectAsync(connToClose)
    }
  }

  fun resetPage() {
    val snapshot = ArrayList<RequestState>()
    val iter = requests.entries.iterator()
    while (iter.hasNext()) {
      val entry = iter.next()
      if (requests.remove(entry.key, entry.value)) {
        snapshot.add(entry.value)
      }
    }
    for (state in snapshot) {
      val connToClose: HttpURLConnection?
      synchronized(state) {
        state.aborted = true
        connToClose = state.conn
      }
      if (connToClose != null) {
        disconnectAsync(connToClose)
      }
    }
    cookieJar.clear()
  }

  fun intercept(uri: Uri): WebResourceResponse {
    val reqId = uri.getQueryParameter("id")
      ?: return errorResponse(400, "Missing FUS request id")
    val state = requests[reqId]
      ?: return errorResponse(404, "Unknown or aborted FUS request id")

    synchronized(state) {
      if (state.started || state.aborted) {
        requests.remove(reqId, state)
        return errorResponse(404, "Request already started or aborted")
      }
      state.started = true
    }

    val req = state.prepared
    var conn: HttpURLConnection? = null
    try {
      val opened = (URL(req.url).openConnection() as HttpURLConnection).apply {
        requestMethod = req.method
        instanceFollowRedirects = false
        useCaches = false
        connectTimeout = CONNECT_TIMEOUT_MS
        readTimeout = READ_TIMEOUT_MS
        doInput = true
      }
      synchronized(state) {
        if (state.aborted) {
          requests.remove(reqId, state)
          try {
            opened.disconnect()
          } catch (_: Throwable) {
          }
          return errorResponse(499, "Request aborted")
        }
        state.conn = opened
      }
      conn = opened

      var hasCookie = false
      var hasAcceptEncoding = false
      for ((k, v) in req.headers) {
        val kl = k.lowercase()
        if (kl == "host" || kl == "content-length") continue
        if (kl == "cookie") {
          if (req.host == GATEWAY_HOST) continue
          hasCookie = true
        }
        if (kl == "accept-encoding") hasAcceptEncoding = true
        conn.addRequestProperty(k, v)
      }
      if (!hasAcceptEncoding) {
        conn.setRequestProperty("Accept-Encoding", "identity")
      }
      if (!hasCookie && req.host != GATEWAY_HOST) {
        val hostCookies = cookieJar[req.host]
        if (!hostCookies.isNullOrEmpty()) {
          val cookieHeader = hostCookies.entries.joinToString("; ") { "${it.key}=${it.value}" }
          conn.setRequestProperty("Cookie", cookieHeader)
        }
      }

      if (req.method == "POST") {
        val payload = req.body ?: ByteArray(0)
        conn.doOutput = true
        conn.setFixedLengthStreamingMode(payload.size)
        conn.outputStream.use { out ->
          if (payload.isNotEmpty()) {
            out.write(payload)
          }
          out.flush()
        }
      }

      val status = conn.responseCode
      val headersJson = JSONArray()
      val headerFields = conn.headerFields
      if (headerFields != null) {
        for ((name, values) in headerFields) {
          if (name == null || values == null) continue
          val isSetCookie = name.equals("Set-Cookie", ignoreCase = true)
          for (value in values) {
            if (value == null) continue
            if (isSetCookie && req.host != GATEWAY_HOST) {
              storeCookie(req.host, value)
            }
            headersJson.put(JSONArray().put(name).put(value))
          }
        }
      }

      val rawStream: InputStream =
        (if (status >= 400) conn.errorStream else conn.inputStream)
          ?: ByteArrayInputStream(ByteArray(0))

      val activeConn = conn
      val closingStream = object : FilterInputStream(rawStream) {
        @Volatile
        private var closed = false

        override fun close() {
          if (closed) return
          closed = true
          requests.remove(reqId, state)
          try {
            super.close()
          } finally {
            try {
              activeConn.disconnect()
            } catch (_: Throwable) {
            }
          }
        }
      }

      val headersB64 = Base64.encodeToString(
        headersJson.toString().toByteArray(Charsets.UTF_8),
        Base64.NO_WRAP,
      )
      val responseHeaders = HashMap<String, String>(4).apply {
        put("Cache-Control", "no-store")
        put("X-Fus-Status", status.toString())
        put("X-Fus-Headers-B64", headersB64)
      }
      return WebResourceResponse(
        "application/octet-stream",
        null,
        200,
        "OK",
        responseHeaders,
        closingStream,
      )
    } catch (e: Throwable) {
      requests.remove(reqId, state)
      try {
        conn?.disconnect()
      } catch (_: Throwable) {
      }
      return errorResponse(502, e.message ?: e.javaClass.simpleName)
    }
  }

  fun shutdown() {
    resetPage()
    abortExecutor.shutdown()
  }

  private fun disconnectAsync(conn: HttpURLConnection) {
    try {
      abortExecutor.execute {
        try {
          conn.disconnect()
        } catch (_: Throwable) {
        }
      }
    } catch (_: RejectedExecutionException) {
      // Executor already shut down during Activity teardown
    }
  }

  private fun storeCookie(host: String, setCookieHeader: String) {
    val pair = setCookieHeader.substringBefore(';').trim()
    val eq = pair.indexOf('=')
    if (eq <= 0) return
    val name = pair.substring(0, eq).trim()
    val value = pair.substring(eq + 1).trim()
    if (name.isNotEmpty()) {
      cookieJar.computeIfAbsent(host) { ConcurrentHashMap() }[name] = value
    }
  }

  private fun errorResponse(statusCode: Int, message: String): WebResourceResponse {
    val bytes = message.toByteArray(Charsets.UTF_8)
    val reason = when (statusCode) {
      400 -> "Bad Request"
      404 -> "Not Found"
      499 -> "Client Closed Request"
      else -> "Bad Gateway"
    }
    return WebResourceResponse(
      "text/plain",
      "utf-8",
      statusCode,
      reason,
      mapOf("Cache-Control" to "no-store"),
      ByteArrayInputStream(bytes),
    )
  }

  private fun validateAllowedUrl(rawUrl: String, method: String): Pair<String, String> {
    require(rawUrl.isNotBlank()) { "Missing request URL" }
    val uri = try {
      URI(rawUrl)
    } catch (_: Throwable) {
      throw IllegalArgumentException("Invalid URL: $rawUrl")
    }
    if (uri.rawUserInfo != null) {
      throw IllegalArgumentException("URL credentials are not allowed")
    }
    val scheme = uri.scheme?.lowercase() ?: ""
    val host = uri.host?.lowercase() ?: ""
    val port = uri.port
    val download = method == "GET" && uri.rawPath == "/NF_SmartDownloadBinaryForMass.do"
    // Upgrade requests from a cached older web app without permitting cleartext traffic.
    if (download && host == GLOBAL_CDN && scheme == "http" && (port == -1 || port == 80)) {
      val query = uri.rawQuery?.let { "?$it" }.orEmpty()
      return "https://$host${uri.rawPath}$query" to host
    }
    val allowed = scheme == "https" && (port == -1 || port == 443) && when (host) {
      "neofussvr.sslcs.cdngc.net", "fota-cloud-dn.ospserver.net" -> true
      "cnfussvr.sslcs.cdngc.net" -> method == "POST" && uri.rawPath in CHINA_CONTROL_PATHS
      GLOBAL_CDN, "cloud-cnfussvr.sslcs.cdngc.net" -> download
      GATEWAY_HOST -> method == "GET" && uri.rawPath == "/api/ipaddr" &&
        uri.rawQuery == null && uri.rawFragment == null
      else -> false
    }
    if (!allowed) {
      throw IllegalArgumentException("Blocked request to disallowed URL: $scheme://$host")
    }
    return uri.toASCIIString() to host
  }

  companion object {
    private const val GLOBAL_CDN = "cloud-neofussvr.samsungmobile.com"
    private const val GATEWAY_HOST = "neofusgate.samsung.com.cn"
    private val CHINA_CONTROL_PATHS = setOf(
      "/SmartHistory.do",
      "/NF_SmartDownloadGenerateNonce.do",
      "/NF_SmartDownloadBinaryInform.do",
      "/NF_SmartDownloadBinaryInitForMass.do",
    )
    private const val CONNECT_TIMEOUT_MS = 15_000
    private const val READ_TIMEOUT_MS = 30_000
  }
}
