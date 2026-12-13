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

import android.app.Activity
import android.app.AlertDialog
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.usb.UsbConfiguration
import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbInterface
import android.hardware.usb.UsbManager
import android.hardware.usb.UsbRequest
import android.os.Build
import org.json.JSONArray
import org.json.JSONObject
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicInteger

/**
 * Android [UsbManager] backend implementing the WebUSB surface required by `nusb` and
 * `samloader-web` (`device.js`).
 *
 * Each open device uses three independent single-threaded executors:
 * - `ctrlExecutor`: FIFO interface/control calls (`claimInterface`, `releaseInterface`, control)
 * - `outExecutor`: bulk OUT transfers (`bulkTransfer` with zero-copy offset + short-timeout ZLP)
 * - `inExecutor`: bulk IN transfers (`UsbRequest.queue` + `requestWait`, synchronized cancel/close)
 *
 * Device `open`, `close`, `forget`, detach, and page-reset transitions are serialized on
 * `lifecycleExecutor` so a close always finishes before any subsequent open on the same device.
 */
class UsbBridge(
  private val activity: Activity,
  private val postJson: (JSONObject) -> Unit,
  private val postBinary: (ByteArray) -> Unit,
) {

  private class ActiveInTransfer(val req: UsbRequest) {
    var cancelled = false
  }

  private class OpenDeviceState(
    val device: UsbDevice,
    val connection: UsbDeviceConnection,
    @Volatile var activeConfigValue: Int,
  ) {
    val claimedInterfaces = ConcurrentHashMap<Int, UsbInterface>()
    val ctrlExecutor: ExecutorService = Executors.newSingleThreadExecutor()
    val outExecutor: ExecutorService = Executors.newSingleThreadExecutor()
    val inExecutor: ExecutorService = Executors.newSingleThreadExecutor()
    val inLock = Any()
    var activeIn: ActiveInTransfer? = null

    @Volatile
    var closed = false

    fun findEndpoint(endpointNumber: Int, direction: Int): UsbEndpoint? {
      for (iface in claimedInterfaces.values) {
        for (i in 0 until iface.endpointCount) {
          val ep = iface.getEndpoint(i)
          if (ep.endpointNumber == endpointNumber && ep.direction == direction) {
            return ep
          }
        }
      }
      val cfg = activeConfiguration() ?: return null
      for (i in 0 until cfg.interfaceCount) {
        val iface = cfg.getInterface(i)
        for (j in 0 until iface.endpointCount) {
          val ep = iface.getEndpoint(j)
          if (ep.endpointNumber == endpointNumber && ep.direction == direction) {
            return ep
          }
        }
      }
      return null
    }

    fun activeConfiguration(): UsbConfiguration? {
      for (i in 0 until device.configurationCount) {
        val cfg = device.getConfiguration(i)
        if (cfg.id == activeConfigValue) return cfg
      }
      return if (device.configurationCount > 0) device.getConfiguration(0) else null
    }

    fun cancelPendingIn() {
      synchronized(inLock) {
        val cur = activeIn
        if (cur != null && !cur.cancelled) {
          cur.cancelled = true
          try {
            cur.req.cancel()
          } catch (_: Throwable) {
          }
        }
      }
    }

    fun closeNow() {
      synchronized(inLock) {
        if (closed) return
        closed = true
        val cur = activeIn
        if (cur != null && !cur.cancelled) {
          cur.cancelled = true
          try {
            cur.req.cancel()
          } catch (_: Throwable) {
          }
        }
      }
      for (iface in claimedInterfaces.values) {
        try {
          connection.releaseInterface(iface)
        } catch (_: Throwable) {
        }
      }
      claimedInterfaces.clear()
      try {
        connection.close()
      } catch (_: Throwable) {
      }
      ctrlExecutor.shutdown()
      outExecutor.shutdown()
      inExecutor.shutdown()
    }
  }

  private val usbManager = activity.getSystemService(Context.USB_SERVICE) as UsbManager
  private val pairedDeviceIds = ConcurrentHashMap.newKeySet<Int>()
  private val openDevices = ConcurrentHashMap<Int, OpenDeviceState>()
  private val pendingPermissions = ConcurrentHashMap<Int, (Boolean) -> Unit>()
  private val permReqCounter = AtomicInteger(1)
  private val lifecycleExecutor: ExecutorService = Executors.newSingleThreadExecutor()

  private val permissionReceiver = object : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
      if (intent.action != ACTION_USB_PERMISSION) return
      val reqCode = intent.getIntExtra(EXTRA_REQ_CODE, -1)
      val granted = intent.getBooleanExtra(UsbManager.EXTRA_PERMISSION_GRANTED, false)
      pendingPermissions.remove(reqCode)?.invoke(granted)
    }
  }

  private val hotplugReceiver = object : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
      val device = extractUsbDevice(intent) ?: return
      when (intent.action) {
        UsbManager.ACTION_USB_DEVICE_ATTACHED -> {
          if (usbManager.hasPermission(device)) {
            pairedDeviceIds.add(device.deviceId)
            emitConnect(device)
          }
        }
        UsbManager.ACTION_USB_DEVICE_DETACHED -> {
          val id = device.deviceId
          val wasKnown = pairedDeviceIds.remove(id)
          val hadOpen = openDevices.containsKey(id)
          runOn(lifecycleExecutor) { openDevices.remove(id)?.closeNow() }
          if (wasKnown || hadOpen) {
            postJson(JSONObject().put("event", "usb_disconnect").put("deviceId", id))
          }
        }
      }
    }
  }

  fun register() {
    val permFilter = IntentFilter(ACTION_USB_PERMISSION)
    val hotplugFilter = IntentFilter().apply {
      addAction(UsbManager.ACTION_USB_DEVICE_ATTACHED)
      addAction(UsbManager.ACTION_USB_DEVICE_DETACHED)
    }
    if (Build.VERSION.SDK_INT >= 33) {
      activity.registerReceiver(permissionReceiver, permFilter, Context.RECEIVER_NOT_EXPORTED)
      activity.registerReceiver(hotplugReceiver, hotplugFilter, Context.RECEIVER_EXPORTED)
    } else {
      @Suppress("UnspecifiedRegisterReceiverFlag")
      activity.registerReceiver(permissionReceiver, permFilter)
      @Suppress("UnspecifiedRegisterReceiverFlag")
      activity.registerReceiver(hotplugReceiver, hotplugFilter)
    }
  }

  fun handleAttachedIntent(intent: Intent?) {
    if (intent?.action != UsbManager.ACTION_USB_DEVICE_ATTACHED) return
    val device = extractUsbDevice(intent) ?: return
    if (usbManager.hasPermission(device)) {
      pairedDeviceIds.add(device.deviceId)
      emitConnect(device)
    }
  }

  fun resetPage() {
    runOn(lifecycleExecutor) {
      val snapshot = ArrayList(openDevices.entries)
      for ((id, state) in snapshot) {
        if (openDevices.remove(id, state)) state.closeNow()
      }
    }
  }

  fun unregister() {
    try {
      activity.unregisterReceiver(permissionReceiver)
    } catch (_: Throwable) {
    }
    try {
      activity.unregisterReceiver(hotplugReceiver)
    } catch (_: Throwable) {
    }
    for (cb in pendingPermissions.values) {
      cb(false)
    }
    pendingPermissions.clear()
    lifecycleExecutor.shutdown()
    val snapshot = ArrayList(openDevices.values)
    openDevices.clear()
    for (state in snapshot) {
      state.closeNow()
    }
  }

  fun handleControlMessage(msg: JSONObject) {
    val id = msg.optInt("id", 0)
    try {
      when (msg.optString("type")) {
        "usb_get_devices" -> {
          val arr = JSONArray()
          val connected = usbManager.deviceList.values
          val connectedIds = HashSet<Int>(connected.size)
          for (dev in connected) {
            connectedIds.add(dev.deviceId)
            if (pairedDeviceIds.contains(dev.deviceId) && usbManager.hasPermission(dev)) {
              arr.put(deviceToJson(dev, openDevices[dev.deviceId]))
            }
          }
          pairedDeviceIds.retainAll(connectedIds)
          replyOk(id, JSONObject().put("devices", arr))
        }

        "usb_request_device" -> {
          val filters = msg.optJSONArray("filters")
          handleRequestDevice(id, filters)
        }

        "usb_open" -> {
          val deviceId = msg.getInt("deviceId")
          runOn(lifecycleExecutor, { replyError(id, it, "InvalidStateError") }) {
            val existing = openDevices[deviceId]
            if (existing != null && !existing.closed) {
              replyOk(id, JSONObject().put("device", deviceToJson(existing.device, existing)))
              return@runOn
            }
            val dev = findConnectedDevice(deviceId)
            if (dev == null) {
              replyError(id, "USB device not connected", "NotFoundError")
              return@runOn
            }
            if (!usbManager.hasPermission(dev)) {
              replyError(id, "USB permission denied", "SecurityError")
              return@runOn
            }
            val conn = usbManager.openDevice(dev)
            if (conn == null) {
              replyError(id, "Failed to open USB device", "NetworkError")
              return@runOn
            }
            val defaultCfg = if (dev.configurationCount > 0) dev.getConfiguration(0).id else 0
            val state = OpenDeviceState(dev, conn, defaultCfg)
            openDevices[deviceId] = state
            replyOk(id, JSONObject().put("device", deviceToJson(dev, state)))
          }
        }

        "usb_close" -> {
          val deviceId = msg.getInt("deviceId")
          runOn(lifecycleExecutor, { replyOk(id) }) {
            openDevices.remove(deviceId)?.closeNow()
            replyOk(id)
          }
        }

        "usb_forget" -> {
          val deviceId = msg.getInt("deviceId")
          pairedDeviceIds.remove(deviceId)
          runOn(lifecycleExecutor, { replyOk(id) }) {
            openDevices.remove(deviceId)?.closeNow()
            replyOk(id)
          }
        }

        "usb_select_config" -> {
          val deviceId = msg.getInt("deviceId")
          val configValue = msg.getInt("configValue")
          val state = openDevices[deviceId]
          if (state == null || state.closed) {
            replyError(id, "USB device is not open", "InvalidStateError")
            return
          }
          runOn(state.ctrlExecutor, { replyError(id, it, "NetworkError") }) {
            if (state.closed) {
              replyError(id, "USB device is closed", "InvalidStateError")
              return@runOn
            }
            var target: UsbConfiguration? = null
            for (i in 0 until state.device.configurationCount) {
              val c = state.device.getConfiguration(i)
              if (c.id == configValue) {
                target = c
                break
              }
            }
            if (target == null) {
              replyError(id, "Configuration $configValue not found", "NotFoundError")
              return@runOn
            }
            state.cancelPendingIn()
            if (state.connection.setConfiguration(target)) {
              state.claimedInterfaces.clear()
              state.activeConfigValue = configValue
              replyOk(id)
            } else {
              replyError(id, "Failed to select configuration $configValue", "NetworkError")
            }
          }
        }

        "usb_claim_interface" -> {
          val deviceId = msg.getInt("deviceId")
          val ifaceNum = msg.getInt("interfaceNumber")
          val state = openDevices[deviceId]
          if (state == null || state.closed) {
            replyError(id, "USB device is not open", "InvalidStateError")
            return
          }
          runOn(state.ctrlExecutor, { replyError(id, it, "NetworkError") }) {
            if (state.closed) {
              replyError(id, "USB device is closed", "InvalidStateError")
              return@runOn
            }
            if (state.claimedInterfaces.containsKey(ifaceNum)) {
              replyOk(id)
              return@runOn
            }
            val iface = findInterface(state, ifaceNum, 0)
              ?: findInterface(state, ifaceNum, null)
            if (iface == null) {
              replyError(id, "Interface $ifaceNum not found", "NotFoundError")
              return@runOn
            }
            if (state.connection.claimInterface(iface, true)) {
              state.claimedInterfaces[ifaceNum] = iface
              replyOk(id)
            } else {
              replyError(id, "Failed to claim interface $ifaceNum", "NetworkError")
            }
          }
        }

        "usb_release_interface" -> {
          val deviceId = msg.getInt("deviceId")
          val ifaceNum = msg.getInt("interfaceNumber")
          val state = openDevices[deviceId]
          if (state == null || state.closed) {
            replyOk(id)
            return
          }
          runOn(state.ctrlExecutor, { replyOk(id) }) {
            if (!state.closed) {
              state.cancelPendingIn()
              state.claimedInterfaces.remove(ifaceNum)?.let { iface ->
                try {
                  state.connection.releaseInterface(iface)
                } catch (_: Throwable) {
                }
              }
            }
            replyOk(id)
          }
        }

        "usb_select_alt" -> {
          val deviceId = msg.getInt("deviceId")
          val ifaceNum = msg.getInt("interfaceNumber")
          val altSetting = msg.getInt("altSetting")
          val state = openDevices[deviceId]
          if (state == null || state.closed) {
            replyError(id, "USB device is not open", "InvalidStateError")
            return
          }
          runOn(state.ctrlExecutor, { replyError(id, it, "NetworkError") }) {
            if (state.closed) {
              replyError(id, "USB device is closed", "InvalidStateError")
              return@runOn
            }
            val iface = findInterface(state, ifaceNum, altSetting)
            if (iface == null) {
              replyError(id, "Alternate setting $altSetting not found", "NotFoundError")
              return@runOn
            }
            if (state.connection.setInterface(iface)) {
              state.claimedInterfaces[ifaceNum] = iface
              replyOk(id)
            } else {
              replyError(id, "Failed to select alternate interface", "NetworkError")
            }
          }
        }

        "usb_clear_halt" -> {
          val deviceId = msg.getInt("deviceId")
          val direction = msg.optString("direction", "in")
          val epNum = msg.getInt("endpointNumber")
          val state = openDevices[deviceId]
          if (state == null || state.closed) {
            replyError(id, "USB device is not open", "InvalidStateError")
            return
          }
          runOn(state.ctrlExecutor, { replyError(id, it, "NetworkError") }) {
            if (state.closed) {
              replyError(id, "USB device is closed", "InvalidStateError")
              return@runOn
            }
            val epAddr = (epNum and 0x7F) or (if (direction == "in") 0x80 else 0x00)
            // Standard USB CLEAR_FEATURE(ENDPOINT_HALT)
            val res = state.connection.controlTransfer(
              0x02, // OUT | STANDARD | ENDPOINT
              0x01, // CLEAR_FEATURE
              0x00, // ENDPOINT_HALT
              epAddr,
              null,
              0,
              CONTROL_TIMEOUT_MS,
            )
            if (res >= 0) {
              replyOk(id)
            } else {
              replyError(id, "clearHalt failed ($res)", "NetworkError")
            }
          }
        }

        "usb_reset" -> {
          replyOk(id)
        }
      }
    } catch (e: Throwable) {
      replyError(id, e.message ?: "USB control error")
    }
  }

  fun handleBinaryMessage(op: Int, reqId: Int, deviceId: Int, p1: Int, p2: Int, data: ByteArray) {
    val state = openDevices[deviceId]
    if (state == null || state.closed) {
      sendBinaryError(reqId, STATUS_DISCONNECTED, "USB device is not open")
      return
    }
    val onBinErr: (String) -> Unit = { sendBinaryError(reqId, STATUS_DISCONNECTED, it) }
    when (op) {
      OP_USB_TRANSFER_OUT -> {
        val epNum = p1 and 0x7F
        runOn(state.outExecutor, onBinErr) { handleBulkOut(state, reqId, epNum, data) }
      }
      OP_USB_TRANSFER_IN -> {
        val epNum = p1 and 0x7F
        val length = p2.coerceAtLeast(0)
        runOn(state.inExecutor, onBinErr) { handleBulkIn(state, reqId, epNum, length) }
      }
      OP_USB_CONTROL_OUT -> {
        val bmRequestType = p1 and 0xFF
        val request = (p1 ushr 8) and 0xFF
        val value = (p1 ushr 16) and 0xFFFF
        val index = p2 and 0xFFFF
        runOn(state.ctrlExecutor, onBinErr) {
          handleControlOut(state, reqId, bmRequestType, request, value, index, data)
        }
      }
      OP_USB_CONTROL_IN -> {
        val bmRequestType = p1 and 0xFF
        val request = (p1 ushr 8) and 0xFF
        val value = (p1 ushr 16) and 0xFFFF
        val index = p2 and 0xFFFF
        val length = (p2 ushr 16) and 0xFFFF
        runOn(state.ctrlExecutor, onBinErr) {
          handleControlIn(state, reqId, bmRequestType, request, value, index, length)
        }
      }
    }
  }

  private fun runOn(
    executor: ExecutorService,
    onError: ((String) -> Unit)? = null,
    block: () -> Unit,
  ) {
    try {
      executor.execute {
        try {
          block()
        } catch (e: Throwable) {
          onError?.invoke(e.message ?: "USB operation failed")
        }
      }
    } catch (_: RejectedExecutionException) {
      onError?.invoke("USB device is closed")
    }
  }

  private fun handleBulkOut(state: OpenDeviceState, reqId: Int, epNum: Int, frame: ByteArray) {
    if (state.closed) {
      sendBinaryError(reqId, STATUS_DISCONNECTED, "Device closed")
      return
    }
    val ep = state.findEndpoint(epNum, UsbConstants.USB_DIR_OUT)
    if (ep == null) {
      sendBinaryError(reqId, STATUS_ERROR, "OUT endpoint $epNum not found")
      return
    }
    val payloadLen = (frame.size - BIN_REQ_HEADER_SIZE).coerceAtLeast(0)
    if (payloadLen == 0) {
      // Explicit zero-length packet with short timeout (Odin uses 100ms EMPTY_PACKET_TIMEOUT)
      val written = state.connection.bulkTransfer(ep, EMPTY_BYTES, 0, 0, ZLP_OUT_TIMEOUT_MS)
      if (written < 0) {
        sendBinaryError(reqId, STATUS_DISCONNECTED, "ZLP bulkTransfer failed ($written)")
      } else {
        sendBinaryResponse(reqId, STATUS_OK, 0, null, 0)
      }
      return
    }

    var totalWritten = 0
    while (totalWritten < payloadLen) {
      if (state.closed) {
        sendBinaryError(reqId, STATUS_DISCONNECTED, "Device closed")
        return
      }
      val remaining = payloadLen - totalWritten
      val chunkLen = if (Build.VERSION.SDK_INT < 28) {
        remaining.coerceAtMost(MAX_LEGACY_BULK_CHUNK)
      } else {
        remaining
      }
      val written = state.connection.bulkTransfer(
        ep,
        frame,
        BIN_REQ_HEADER_SIZE + totalWritten,
        chunkLen,
        BULK_OUT_TIMEOUT_MS,
      )
      if (written < 0) {
        sendBinaryError(reqId, STATUS_DISCONNECTED, "bulkTransfer OUT failed ($written)")
        return
      }
      totalWritten += written
      if (written < chunkLen) {
        break
      }
    }
    sendBinaryResponse(reqId, STATUS_OK, totalWritten, null, 0)
  }

  private fun handleBulkIn(state: OpenDeviceState, reqId: Int, epNum: Int, length: Int) {
    if (state.closed) {
      sendBinaryError(reqId, STATUS_DISCONNECTED, "Device closed")
      return
    }
    if (length == 0) {
      sendBinaryResponse(reqId, STATUS_OK, 0, null, 0)
      return
    }
    val ep = state.findEndpoint(epNum, UsbConstants.USB_DIR_IN)
    if (ep == null) {
      sendBinaryError(reqId, STATUS_ERROR, "IN endpoint $epNum not found")
      return
    }
    val readLen = if (Build.VERSION.SDK_INT < 28) {
      length.coerceAtMost(MAX_LEGACY_BULK_CHUNK)
    } else {
      length
    }
    val req = UsbRequest()
    val directBuf = ByteBuffer.allocateDirect(readLen)
    val transfer = ActiveInTransfer(req)
    var queued = false

    try {
      synchronized(state.inLock) {
        if (state.closed) {
          sendBinaryError(reqId, STATUS_DISCONNECTED, "Device closed")
          return
        }
        if (!req.initialize(state.connection, ep)) {
          sendBinaryError(reqId, STATUS_DISCONNECTED, "Failed to initialize UsbRequest")
          return
        }
        if (!req.queue(directBuf)) {
          sendBinaryError(reqId, STATUS_DISCONNECTED, "Failed to queue IN UsbRequest")
          return
        }
        state.activeIn = transfer
        queued = true
      }

      val completed = state.connection.requestWait()
      val wasCancelled: Boolean
      synchronized(state.inLock) {
        if (state.activeIn === transfer) {
          state.activeIn = null
        }
        wasCancelled = transfer.cancelled || state.closed
        try {
          req.close()
        } catch (_: Throwable) {
        }
        queued = false
      }

      if (completed == null || wasCancelled) {
        sendBinaryError(reqId, STATUS_DISCONNECTED, "USB IN transfer aborted or disconnected")
        return
      }
      val actualLen = directBuf.position().coerceIn(0, readLen)
      directBuf.flip()
      val out = ByteArray(BIN_RESP_HEADER_SIZE + actualLen)
      writeRespHeader(out, reqId, STATUS_OK, actualLen)
      if (actualLen > 0) {
        directBuf.get(out, BIN_RESP_HEADER_SIZE, actualLen)
      }
      postBinary(out)
    } catch (e: Throwable) {
      sendBinaryError(reqId, STATUS_DISCONNECTED, e.message ?: "USB IN transfer failed")
    } finally {
      if (queued) {
        synchronized(state.inLock) {
          if (state.activeIn === transfer) {
            state.activeIn = null
          }
          try {
            req.close()
          } catch (_: Throwable) {
          }
        }
      } else {
        try {
          req.close()
        } catch (_: Throwable) {
        }
      }
    }
  }

  private fun handleControlOut(
    state: OpenDeviceState,
    reqId: Int,
    bmRequestType: Int,
    request: Int,
    value: Int,
    index: Int,
    frame: ByteArray,
  ) {
    if (state.closed) {
      sendBinaryError(reqId, STATUS_DISCONNECTED, "Device closed")
      return
    }
    val payloadLen = (frame.size - BIN_REQ_HEADER_SIZE).coerceAtLeast(0)
    val buf = if (payloadLen > 0) {
      frame.copyOfRange(BIN_REQ_HEADER_SIZE, BIN_REQ_HEADER_SIZE + payloadLen)
    } else {
      null
    }
    val written = state.connection.controlTransfer(
      bmRequestType,
      request,
      value,
      index,
      buf,
      payloadLen,
      CONTROL_TIMEOUT_MS,
    )
    if (written < 0) {
      sendBinaryError(reqId, STATUS_DISCONNECTED, "controlTransfer OUT failed ($written)")
    } else {
      sendBinaryResponse(reqId, STATUS_OK, written, null, 0)
    }
  }

  private fun handleControlIn(
    state: OpenDeviceState,
    reqId: Int,
    bmRequestType: Int,
    request: Int,
    value: Int,
    index: Int,
    length: Int,
  ) {
    if (state.closed) {
      sendBinaryError(reqId, STATUS_DISCONNECTED, "Device closed")
      return
    }
    val buf = ByteArray(length)
    val read = state.connection.controlTransfer(
      bmRequestType,
      request,
      value,
      index,
      buf,
      length,
      CONTROL_TIMEOUT_MS,
    )
    if (read >= 0) {
      sendBinaryResponse(reqId, STATUS_OK, read, buf, read)
      return
    }
    // Fallback for GET_DESCRIPTOR: slice raw descriptors cached by the kernel
    if ((bmRequestType and 0xFF) == 0x80 && request == 0x06) {
      val fallback = extractRawDescriptor(state.connection.rawDescriptors, value, length)
      if (fallback != null) {
        sendBinaryResponse(reqId, STATUS_OK, fallback.size, fallback, fallback.size)
        return
      }
    }
    sendBinaryError(reqId, STATUS_DISCONNECTED, "controlTransfer IN failed ($read)")
  }

  private fun extractRawDescriptor(raw: ByteArray?, wValue: Int, maxLen: Int): ByteArray? {
    if (raw == null || raw.size < 18) return null
    val descType = (wValue ushr 8) and 0xFF
    val descIndex = wValue and 0xFF
    if (descType == 1 && descIndex == 0) {
      val len = (raw[0].toInt() and 0xFF).coerceAtMost(raw.size).coerceAtMost(maxLen)
      return raw.copyOfRange(0, len)
    }
    if (descType == 2) {
      var pos = raw[0].toInt() and 0xFF
      var cfgIdx = 0
      while (pos + 4 <= raw.size) {
        val type = raw[pos + 1].toInt() and 0xFF
        if (type == 2) {
          val totalLen = (raw[pos + 2].toInt() and 0xFF) or
            ((raw[pos + 3].toInt() and 0xFF) shl 8)
          if (totalLen < 9 || pos + totalLen > raw.size) break
          if (cfgIdx == descIndex) {
            val outLen = totalLen.coerceAtMost(maxLen)
            return raw.copyOfRange(pos, pos + outLen)
          }
          cfgIdx++
          pos += totalLen
        } else {
          val bLen = raw[pos].toInt() and 0xFF
          if (bLen <= 0) break
          pos += bLen
        }
      }
    }
    return null
  }

  private fun handleRequestDevice(reqId: Int, filters: JSONArray?) {
    val matches = usbManager.deviceList.values
      .filter { matchesAnyFilter(it, filters) }
      .sortedBy { it.deviceName }

    if (matches.isEmpty()) {
      activity.runOnUiThread {
        if (activity.isFinishing || activity.isDestroyed) {
          replyError(reqId, "Activity is finishing.", "NotFoundError")
          return@runOnUiThread
        }
        AlertDialog.Builder(activity)
          .setTitle("Select USB Device")
          .setMessage("No compatible Samsung USB device found.\n\nConnect a device via USB OTG and try again.")
          .setNegativeButton("Cancel") { _, _ ->
            replyError(reqId, "No device selected.", "NotFoundError")
          }
          .setOnCancelListener {
            replyError(reqId, "No device selected.", "NotFoundError")
          }
          .show()
      }
      return
    }

    val grantAndReturn: (UsbDevice) -> Unit = { selected ->
      if (usbManager.hasPermission(selected)) {
        pairedDeviceIds.add(selected.deviceId)
        replyOk(reqId, JSONObject().put("device", deviceToJson(selected, openDevices[selected.deviceId])))
      } else {
        requestUsbPermission(selected) { granted ->
          if (granted) {
            pairedDeviceIds.add(selected.deviceId)
            replyOk(reqId, JSONObject().put("device", deviceToJson(selected, openDevices[selected.deviceId])))
          } else {
            replyError(reqId, "USB permission denied.", "NotFoundError")
          }
        }
      }
    }

    if (matches.size == 1 && !usbManager.hasPermission(matches[0])) {
      grantAndReturn(matches[0])
      return
    }

    val labels = matches.map { dev ->
      val name = dev.productName?.takeIf { it.isNotBlank() } ?: "USB Device"
      val vid = dev.vendorId.toString(16).padStart(4, '0')
      val pid = dev.productId.toString(16).padStart(4, '0')
      "$name ($vid:$pid)"
    }.toTypedArray()

    activity.runOnUiThread {
      if (activity.isFinishing || activity.isDestroyed) {
        replyError(reqId, "Activity is finishing.", "NotFoundError")
        return@runOnUiThread
      }
      AlertDialog.Builder(activity)
        .setTitle("Select USB Device")
        .setItems(labels) { _, which ->
          grantAndReturn(matches[which])
        }
        .setNegativeButton("Cancel") { _, _ ->
          replyError(reqId, "No device selected.", "NotFoundError")
        }
        .setOnCancelListener {
          replyError(reqId, "No device selected.", "NotFoundError")
        }
        .show()
    }
  }

  private fun requestUsbPermission(device: UsbDevice, callback: (Boolean) -> Unit) {
    val code = permReqCounter.getAndIncrement()
    pendingPermissions[code] = callback
    val intent = Intent(ACTION_USB_PERMISSION)
      .setPackage(activity.packageName)
      .putExtra(EXTRA_REQ_CODE, code)
    val flags = if (Build.VERSION.SDK_INT >= 31) {
      PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
    } else {
      PendingIntent.FLAG_UPDATE_CURRENT
    }
    val pi = PendingIntent.getBroadcast(activity, code, intent, flags)
    usbManager.requestPermission(device, pi)
  }

  private fun matchesAnyFilter(device: UsbDevice, filters: JSONArray?): Boolean {
    if (filters == null || filters.length() == 0) return true
    for (i in 0 until filters.length()) {
      val f = filters.optJSONObject(i) ?: continue
      if (matchesFilter(device, f)) return true
    }
    return false
  }

  private fun optNullableInt(obj: JSONObject, key: String): Int? {
    if (obj.isNull(key)) return null
    val raw = obj.opt(key)
    return if (raw is Number) raw.toInt() else null
  }

  private fun matchesFilter(device: UsbDevice, filter: JSONObject): Boolean {
    val vid = optNullableInt(filter, "vendorId")
    if (vid != null && device.vendorId != vid) return false
    val pid = optNullableInt(filter, "productId")
    if (pid != null && device.productId != pid) return false
    if (!filter.isNull("serialNumber")) {
      val wanted = filter.optString("serialNumber", "")
      val actual = safeSerialNumber(device)
      if (actual != wanted) return false
    }
    val cls = optNullableInt(filter, "classCode")
    val sub = optNullableInt(filter, "subclassCode")
    val proto = optNullableInt(filter, "protocolCode")
    if (cls != null || sub != null || proto != null) {
      val devMatch = (cls == null || device.deviceClass == cls) &&
        (sub == null || device.deviceSubclass == sub) &&
        (proto == null || device.deviceProtocol == proto)
      if (devMatch) return true
      for (i in 0 until device.interfaceCount) {
        val iface = device.getInterface(i)
        val ifMatch = (cls == null || iface.interfaceClass == cls) &&
          (sub == null || iface.interfaceSubclass == sub) &&
          (proto == null || iface.interfaceProtocol == proto)
        if (ifMatch) return true
      }
      return false
    }
    return true
  }

  private fun findConnectedDevice(deviceId: Int): UsbDevice? {
    return usbManager.deviceList.values.firstOrNull { it.deviceId == deviceId }
  }

  private fun findInterface(state: OpenDeviceState, ifaceNum: Int, altSetting: Int?): UsbInterface? {
    val cfg = state.activeConfiguration() ?: return null
    for (i in 0 until cfg.interfaceCount) {
      val iface = cfg.getInterface(i)
      if (iface.id == ifaceNum && (altSetting == null || iface.alternateSetting == altSetting)) {
        return iface
      }
    }
    return null
  }

  private fun safeSerialNumber(device: UsbDevice): String? {
    if (!usbManager.hasPermission(device)) return null
    return try {
      device.serialNumber
    } catch (_: SecurityException) {
      null
    }
  }

  private fun emitConnect(device: UsbDevice) {
    postJson(
      JSONObject()
        .put("event", "usb_connect")
        .put("device", deviceToJson(device, openDevices[device.deviceId])),
    )
  }

  private fun deviceToJson(device: UsbDevice, openState: OpenDeviceState?): JSONObject {
    var usbMajor = 2
    var usbMinor = 0
    var usbSubminor = 0
    var devMajor = 0
    var devMinor = 0
    var devSubminor = 0

    val raw = openState?.connection?.rawDescriptors
    if (raw != null && raw.size >= 14) {
      val bcdUsb = (raw[2].toInt() and 0xFF) or ((raw[3].toInt() and 0xFF) shl 8)
      usbMajor = (bcdUsb ushr 8) and 0xFF
      usbMinor = (bcdUsb ushr 4) and 0x0F
      usbSubminor = bcdUsb and 0x0F
      val bcdDev = (raw[12].toInt() and 0xFF) or ((raw[13].toInt() and 0xFF) shl 8)
      devMajor = (bcdDev ushr 8) and 0xFF
      devMinor = (bcdDev ushr 4) and 0x0F
      devSubminor = bcdDev and 0x0F
    }

    val activeCfgValue = openState?.activeConfigValue
      ?: if (device.configurationCount > 0) device.getConfiguration(0).id else 0

    val configsJson = JSONArray()
    for (i in 0 until device.configurationCount) {
      val cfg = device.getConfiguration(i)
      configsJson.put(configToJson(cfg, openState))
    }

    return JSONObject().apply {
      put("deviceId", device.deviceId)
      put("vendorId", device.vendorId)
      put("productId", device.productId)
      put("deviceClass", device.deviceClass)
      put("deviceSubclass", device.deviceSubclass)
      put("deviceProtocol", device.deviceProtocol)
      put("usbVersionMajor", usbMajor)
      put("usbVersionMinor", usbMinor)
      put("usbVersionSubminor", usbSubminor)
      put("deviceVersionMajor", devMajor)
      put("deviceVersionMinor", devMinor)
      put("deviceVersionSubminor", devSubminor)
      put("manufacturerName", device.manufacturerName ?: JSONObject.NULL)
      put("productName", device.productName ?: JSONObject.NULL)
      put("serialNumber", safeSerialNumber(device) ?: JSONObject.NULL)
      put("opened", openState != null && !openState.closed)
      put("activeConfigurationValue", activeCfgValue)
      put("configurations", configsJson)
    }
  }

  private fun configToJson(cfg: UsbConfiguration, openState: OpenDeviceState?): JSONObject {
    val grouped = LinkedHashMap<Int, MutableList<UsbInterface>>()
    for (i in 0 until cfg.interfaceCount) {
      val iface = cfg.getInterface(i)
      grouped.getOrPut(iface.id) { ArrayList() }.add(iface)
    }
    val interfacesJson = JSONArray()
    for ((ifaceNum, alts) in grouped) {
      val claimed = openState?.claimedInterfaces?.containsKey(ifaceNum) == true
      val activeAlt = openState?.claimedInterfaces?.get(ifaceNum)?.alternateSetting
        ?: alts[0].alternateSetting
      val altsJson = JSONArray()
      for (alt in alts) {
        val epsJson = JSONArray()
        for (e in 0 until alt.endpointCount) {
          val ep = alt.getEndpoint(e)
          val epType = when (ep.type) {
            UsbConstants.USB_ENDPOINT_XFER_BULK -> "bulk"
            UsbConstants.USB_ENDPOINT_XFER_INT -> "interrupt"
            UsbConstants.USB_ENDPOINT_XFER_ISOC -> "isochronous"
            else -> "control"
          }
          epsJson.put(
            JSONObject()
              .put("endpointNumber", ep.endpointNumber)
              .put("direction", if (ep.direction == UsbConstants.USB_DIR_IN) "in" else "out")
              .put("type", epType)
              .put("packetSize", ep.maxPacketSize),
          )
        }
        altsJson.put(
          JSONObject()
            .put("alternateSetting", alt.alternateSetting)
            .put("interfaceClass", alt.interfaceClass)
            .put("interfaceSubclass", alt.interfaceSubclass)
            .put("interfaceProtocol", alt.interfaceProtocol)
            .put("interfaceName", alt.name ?: JSONObject.NULL)
            .put("endpoints", epsJson),
        )
      }
      interfacesJson.put(
        JSONObject()
          .put("interfaceNumber", ifaceNum)
          .put("claimed", claimed)
          .put("alternateSetting", activeAlt)
          .put("alternates", altsJson),
      )
    }
    return JSONObject()
      .put("configurationValue", cfg.id)
      .put("configurationName", cfg.name ?: JSONObject.NULL)
      .put("interfaces", interfacesJson)
  }

  private fun extractUsbDevice(intent: Intent): UsbDevice? {
    return if (Build.VERSION.SDK_INT >= 33) {
      intent.getParcelableExtra(UsbManager.EXTRA_DEVICE, UsbDevice::class.java)
    } else {
      @Suppress("DEPRECATION")
      intent.getParcelableExtra(UsbManager.EXTRA_DEVICE)
    }
  }

  private fun replyOk(id: Int, extra: JSONObject? = null) {
    val obj = extra ?: JSONObject()
    obj.put("id", id)
    obj.put("ok", true)
    postJson(obj)
  }

  private fun replyError(id: Int, message: String, errorName: String? = null) {
    val obj = JSONObject()
      .put("id", id)
      .put("ok", false)
      .put("error", message)
    if (errorName != null) obj.put("errorName", errorName)
    postJson(obj)
  }

  private fun sendBinaryResponse(
    reqId: Int,
    status: Int,
    count: Int,
    payload: ByteArray?,
    payloadLen: Int,
  ) {
    val len = if (payload != null && payloadLen > 0) payloadLen else 0
    val out = ByteArray(BIN_RESP_HEADER_SIZE + len)
    writeRespHeader(out, reqId, status, count)
    if (len > 0 && payload != null) {
      System.arraycopy(payload, 0, out, BIN_RESP_HEADER_SIZE, len)
    }
    postBinary(out)
  }

  private fun sendBinaryError(reqId: Int, status: Int, message: String) {
    val msgBytes = message.toByteArray(Charsets.UTF_8)
    sendBinaryResponse(reqId, status, 0, msgBytes, msgBytes.size)
  }

  companion object {
    const val OP_USB_TRANSFER_OUT = 1
    const val OP_USB_TRANSFER_IN = 2
    const val OP_USB_CONTROL_OUT = 3
    const val OP_USB_CONTROL_IN = 4

    const val BIN_REQ_HEADER_SIZE = 24
    const val BIN_RESP_HEADER_SIZE = 16

    const val STATUS_OK = 0
    const val STATUS_DISCONNECTED = 3
    const val STATUS_ERROR = 4

    private const val ACTION_USB_PERMISSION = "com.topjohnwu.samloader.USB_PERMISSION"
    private const val EXTRA_REQ_CODE = "req_code"
    private const val CONTROL_TIMEOUT_MS = 5_000
    private const val BULK_OUT_TIMEOUT_MS = 30_000
    private const val ZLP_OUT_TIMEOUT_MS = 500
    private const val MAX_LEGACY_BULK_CHUNK = 16_384
    private val EMPTY_BYTES = ByteArray(0)

    fun writeRespHeader(out: ByteArray, reqId: Int, status: Int, count: Int) {
      ByteBuffer.wrap(out, 0, BIN_RESP_HEADER_SIZE)
        .order(ByteOrder.LITTLE_ENDIAN)
        .putInt(reqId)
        .putInt(status)
        .putInt(count)
        .putInt(0)
    }
  }
}
