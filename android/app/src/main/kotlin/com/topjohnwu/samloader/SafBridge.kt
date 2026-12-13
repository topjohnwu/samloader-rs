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
import android.content.Intent
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.system.Os
import android.webkit.MimeTypeMap
import org.json.JSONObject
import java.io.FileNotFoundException
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicInteger

/**
 * Storage Access Framework (SAF) bridge powering `window.showDirectoryPicker()` (Download Only +
 * Load into Local Flash) and `<a download href="blob:...">` file saving (Save PIT / Save Log).
 *
 * Uses `ParcelFileDescriptor` + `android.system.Os.pwrite` / `pread` / `ftruncate` / `fstat` for
 * zero-copy, swap-file-free random-access I/O on multi-GB firmware archives.
 */
class SafBridge(
  private val activity: Activity,
  private val postJson: (JSONObject) -> Unit,
  private val postBinary: (ByteArray) -> Unit,
) {

  private data class DirEntry(
    val treeUri: Uri,
    val treeDocId: String,
    val parentDocUri: Uri,
    val displayName: String,
    val childDocIds: HashMap<String, String> = HashMap(),
  )

  private data class FileEntry(
    val dirId: Int,
    val name: String,
    val docUri: Uri,
  )

  private data class PendingBlobSave(
    val reqId: Int,
    val bytes: ByteArray,
  )

  private val idCounter = AtomicInteger(1)
  private val dirs = HashMap<Int, DirEntry>()
  private val files = HashMap<Int, FileEntry>()
  private val openStreams = HashMap<Int, ParcelFileDescriptor>()
  // Single-threaded executor serializes all SAF file/FD ops without per-stream locks.
  private val ioExecutor = Executors.newSingleThreadExecutor()

  @Volatile
  private var pendingDirPickReqId: Int? = null

  @Volatile
  private var pendingBlobSave: PendingBlobSave? = null

  fun handleControlMessage(msg: JSONObject) {
    val id = msg.optInt("id", 0)
    try {
      when (msg.optString("type")) {
        "saf_pick_dir" -> {
          if (pendingDirPickReqId != null) {
            replyError(id, "Directory picker is already open", "AbortError")
            return
          }
          pendingDirPickReqId = id
          activity.runOnUiThread {
            if (activity.isFinishing || activity.isDestroyed) {
              pendingDirPickReqId = null
              replyError(id, "Activity is finishing", "AbortError")
              return@runOnUiThread
            }
            try {
              val intent = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).apply {
                addFlags(
                  Intent.FLAG_GRANT_READ_URI_PERMISSION or
                    Intent.FLAG_GRANT_WRITE_URI_PERMISSION or
                    Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION,
                )
              }
              @Suppress("DEPRECATION")
              activity.startActivityForResult(intent, REQ_PICK_DIR)
            } catch (e: Throwable) {
              pendingDirPickReqId = null
              replyError(id, e.message ?: "Failed to open folder picker", "AbortError")
            }
          }
        }

        "saf_get_file" -> {
          val dirId = msg.getInt("dirId")
          val name = msg.getString("name")
          val create = msg.optBoolean("create", false)
          runIo({ replyError(id, it) }) { handleGetFile(id, dirId, name, create) }
        }

        "saf_remove" -> {
          val dirId = msg.getInt("dirId")
          val name = msg.getString("name")
          runIo({ replyError(id, it) }) { handleRemoveEntry(id, dirId, name) }
        }

        "saf_stat" -> {
          val fileId = msg.getInt("fileId")
          runIo({ replyError(id, it) }) { handleStat(id, fileId) }
        }

        "saf_open_writable" -> {
          val fileId = msg.getInt("fileId")
          val keepExistingData = msg.optBoolean("keepExistingData", false)
          runIo({ replyError(id, it) }) { handleOpenWritable(id, fileId, keepExistingData) }
        }

        "saf_truncate" -> {
          val streamId = msg.getInt("streamId")
          val size = msg.getLong("size")
          runIo({ replyError(id, it) }) { handleTruncate(id, streamId, size) }
        }

        "saf_close_writable" -> {
          val streamId = msg.getInt("streamId")
          val abort = msg.optBoolean("abort", false)
          runIo({ replyError(id, it) }) { handleCloseWritable(id, streamId, abort) }
        }

        "saf_release_streams" -> {
          val arr = msg.optJSONArray("streamIds") ?: return
          val ids = IntArray(arr.length()) { arr.optInt(it, -1) }
          runIo {
            for (sid in ids) {
              if (sid >= 0) closeQuietly(openStreams.remove(sid))
            }
          }
        }
      }
    } catch (e: Throwable) {
      replyError(id, e.message ?: "SAF control error")
    }
  }

  fun handleBinaryMessage(
    op: Int,
    reqId: Int,
    targetId: Int,
    p1: Int,
    p2: Int,
    p3: Int,
    frame: ByteArray,
  ) {
    when (op) {
      OP_SAF_WRITE -> {
        val offset = (p1.toLong() and 0xFFFF_FFFFL) or ((p2.toLong() and 0xFFFF_FFFFL) shl 32)
        runIo({ sendBinaryError(reqId, it) }) { handleWrite(reqId, targetId, offset, frame) }
      }
      OP_SAF_READ -> {
        val offset = (p1.toLong() and 0xFFFF_FFFFL) or ((p2.toLong() and 0xFFFF_FFFFL) shl 32)
        val length = p3.coerceAtLeast(0)
        runIo({ sendBinaryError(reqId, it) }) { handleRead(reqId, targetId, offset, length) }
      }
      OP_SAVE_BLOB -> {
        try {
          val metaLen = targetId.coerceAtLeast(0)
          val payloadStart = UsbBridge.BIN_REQ_HEADER_SIZE + metaLen
          if (payloadStart > frame.size) {
            sendBinaryError(reqId, "Malformed save blob frame")
            return
          }
          val metaJson = String(frame, UsbBridge.BIN_REQ_HEADER_SIZE, metaLen, Charsets.UTF_8)
          val meta = JSONObject(metaJson)
          val filename = meta.optString("filename", "download.bin")
          val mimeType = meta.optString("mimeType", "application/octet-stream")
            .ifBlank { "application/octet-stream" }
          val bytes = frame.copyOfRange(payloadStart, frame.size)
          launchSaveBlob(reqId, filename, mimeType, bytes)
        } catch (e: Throwable) {
          sendBinaryError(reqId, e.message ?: "Invalid save blob metadata")
        }
      }
    }
  }

  fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?): Boolean {
    when (requestCode) {
      REQ_PICK_DIR -> {
        val reqId = pendingDirPickReqId ?: return true
        pendingDirPickReqId = null
        val treeUri = if (resultCode == Activity.RESULT_OK) data?.data else null
        if (treeUri == null) {
          replyError(reqId, "The user aborted a request.", "AbortError")
          return true
        }
        runIo({ replyError(reqId, it) }) {
          try {
            val takeFlags = (data?.flags ?: 0) and
              (Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
            if (takeFlags != 0) {
              try {
                activity.contentResolver.takePersistableUriPermission(treeUri, takeFlags)
              } catch (_: SecurityException) {
              }
            }
            val treeDocId = DocumentsContract.getTreeDocumentId(treeUri)
            val parentDocUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, treeDocId)
            val name = queryDisplayName(parentDocUri)
              ?: treeDocId.substringAfterLast('/').substringAfterLast(':').ifBlank { "Selected Folder" }
            val dirId = idCounter.getAndIncrement()
            dirs[dirId] = DirEntry(treeUri, treeDocId, parentDocUri, name)
            replyOk(reqId, JSONObject().put("dirId", dirId).put("name", name))
          } catch (e: Throwable) {
            replyError(reqId, e.message ?: "Failed to open selected folder")
          }
        }
        return true
      }

      REQ_SAVE_BLOB -> {
        val pending = pendingBlobSave ?: return true
        pendingBlobSave = null
        val destUri = if (resultCode == Activity.RESULT_OK) data?.data else null
        if (destUri == null) {
          sendBinaryResponse(pending.reqId, UsbBridge.STATUS_OK, 0, null, 0)
          return true
        }
        runIo({ sendBinaryError(pending.reqId, it) }) {
          try {
            activity.contentResolver.openOutputStream(destUri, "wt")?.use { out ->
              out.write(pending.bytes)
              out.flush()
            } ?: throw FileNotFoundException("Could not open destination file")
            sendBinaryResponse(pending.reqId, UsbBridge.STATUS_OK, pending.bytes.size, null, 0)
          } catch (e: Throwable) {
            sendBinaryError(pending.reqId, e.message ?: "Failed to save file")
          }
        }
        return true
      }
    }
    return false
  }

  fun resetPage() {
    runIo {
      for (pfd in openStreams.values) closeQuietly(pfd)
      openStreams.clear()
      dirs.clear()
      files.clear()
    }
  }

  fun shutdown() {
    resetPage()
    ioExecutor.shutdown()
  }

  private fun runIo(onError: ((String) -> Unit)? = null, block: () -> Unit) {
    try {
      ioExecutor.execute {
        try {
          block()
        } catch (e: Throwable) {
          onError?.invoke(e.message ?: "SAF I/O error")
        }
      }
    } catch (_: RejectedExecutionException) {
      onError?.invoke("SAF bridge shut down")
    }
  }

  private fun launchSaveBlob(reqId: Int, filename: String, mimeType: String, bytes: ByteArray) {
    if (pendingBlobSave != null) {
      sendBinaryError(reqId, "Another save dialog is already open")
      return
    }
    pendingBlobSave = PendingBlobSave(reqId, bytes)
    activity.runOnUiThread {
      if (activity.isFinishing || activity.isDestroyed) {
        pendingBlobSave = null
        sendBinaryError(reqId, "Activity is finishing")
        return@runOnUiThread
      }
      try {
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
          addCategory(Intent.CATEGORY_OPENABLE)
          type = mimeType
          putExtra(Intent.EXTRA_TITLE, filename)
        }
        @Suppress("DEPRECATION")
        activity.startActivityForResult(intent, REQ_SAVE_BLOB)
      } catch (e: Throwable) {
        pendingBlobSave = null
        sendBinaryError(reqId, e.message ?: "Failed to open save dialog")
      }
    }
  }

  private fun mimeTypeForCreate(name: String): String {
    val ext = name.substringAfterLast('.', "").lowercase()
    if (ext.isNotEmpty()) {
      val mapped = MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext)
      if (!mapped.isNullOrBlank()) return mapped
    }
    // Unmapped MIME type prevents ExternalStorageProvider (API 26-33) from appending `.bin`
    // to unknown extensions like `.tar.md5`, `.part.meta`, or `.pit`.
    return "application/x-samloader-raw"
  }

  private fun handleGetFile(reqId: Int, dirId: Int, name: String, create: Boolean) {
    val dir = dirs[dirId]
    if (dir == null) {
      replyError(reqId, "Directory handle is no longer valid", "NotFoundError")
      return
    }
    try {
      var docId = findChildDocumentId(dir, name)
      if (docId == null) {
        if (!create) {
          replyError(reqId, "File not found: $name", "NotFoundError")
          return
        }
        val createdUri = DocumentsContract.createDocument(
          activity.contentResolver,
          dir.parentDocUri,
          mimeTypeForCreate(name),
          name,
        ) ?: throw IllegalStateException("Failed to create file '$name'")
        docId = DocumentsContract.getDocumentId(createdUri)
        dir.childDocIds[name] = docId
      }
      val docUri = DocumentsContract.buildDocumentUriUsingTree(dir.treeUri, docId)
      val fileId = idCounter.getAndIncrement()
      files[fileId] = FileEntry(dirId, name, docUri)
      replyOk(reqId, JSONObject().put("fileId", fileId).put("name", name))
    } catch (e: Throwable) {
      replyError(reqId, e.message ?: "getFileHandle failed")
    }
  }

  private fun handleRemoveEntry(reqId: Int, dirId: Int, name: String) {
    val dir = dirs[dirId]
    if (dir == null) {
      replyError(reqId, "Directory handle is no longer valid", "NotFoundError")
      return
    }
    try {
      val docId = findChildDocumentId(dir, name)
      if (docId == null) {
        replyError(reqId, "File not found: $name", "NotFoundError")
        return
      }
      val docUri = DocumentsContract.buildDocumentUriUsingTree(dir.treeUri, docId)
      if (!DocumentsContract.deleteDocument(activity.contentResolver, docUri)) {
        replyError(reqId, "Failed to delete file: $name")
        return
      }
      dir.childDocIds.remove(name)
      replyOk(reqId)
    } catch (_: FileNotFoundException) {
      dir.childDocIds.remove(name)
      replyError(reqId, "File not found: $name", "NotFoundError")
    } catch (e: Throwable) {
      dir.childDocIds.remove(name)
      replyError(reqId, e.message ?: "removeEntry failed")
    }
  }

  private fun handleStat(reqId: Int, fileId: Int) {
    val entry = files[fileId]
    if (entry == null) {
      replyError(reqId, "File handle not found", "NotFoundError")
      return
    }
    try {
      val size = activity.contentResolver.openFileDescriptor(entry.docUri, "r")?.use { pfd ->
        Os.fstat(pfd.fileDescriptor).st_size
      } ?: throw FileNotFoundException("Cannot open file '${entry.name}'")
      replyOk(reqId, JSONObject().put("size", size))
    } catch (_: FileNotFoundException) {
      replyError(reqId, "File not found: ${entry.name}", "NotFoundError")
    } catch (e: Throwable) {
      replyError(reqId, e.message ?: "stat failed")
    }
  }

  private fun handleOpenWritable(reqId: Int, fileId: Int, keepExistingData: Boolean) {
    val entry = files[fileId]
    if (entry == null) {
      replyError(reqId, "File handle not found", "NotFoundError")
      return
    }
    try {
      val pfd = activity.contentResolver.openFileDescriptor(entry.docUri, "rw")
        ?: throw FileNotFoundException("Cannot open '${entry.name}' for writing")
      if (!keepExistingData) {
        try {
          Os.ftruncate(pfd.fileDescriptor, 0L)
        } catch (e: Throwable) {
          closeQuietly(pfd)
          throw e
        }
      }
      val streamId = idCounter.getAndIncrement()
      openStreams[streamId] = pfd
      replyOk(reqId, JSONObject().put("streamId", streamId))
    } catch (e: Throwable) {
      replyError(reqId, e.message ?: "openWritable failed")
    }
  }

  private fun handleTruncate(reqId: Int, streamId: Int, size: Long) {
    val pfd = openStreams[streamId]
    if (pfd == null) {
      replyError(reqId, "Writable stream is closed")
      return
    }
    try {
      Os.ftruncate(pfd.fileDescriptor, size.coerceAtLeast(0L))
      replyOk(reqId)
    } catch (e: Throwable) {
      replyError(reqId, e.message ?: "truncate failed")
    }
  }

  private fun handleCloseWritable(reqId: Int, streamId: Int, abort: Boolean) {
    val pfd = openStreams.remove(streamId)
    if (pfd == null) {
      replyOk(reqId)
      return
    }
    try {
      if (!abort) {
        try {
          Os.fsync(pfd.fileDescriptor)
        } catch (_: Throwable) {
        }
      }
      pfd.close()
      replyOk(reqId)
    } catch (e: Throwable) {
      replyError(reqId, e.message ?: "close failed")
    }
  }

  private fun handleWrite(reqId: Int, streamId: Int, offset: Long, frame: ByteArray) {
    val pfd = openStreams[streamId]
    if (pfd == null) {
      sendBinaryError(reqId, "Writable stream is closed")
      return
    }
    val payloadLen = (frame.size - UsbBridge.BIN_REQ_HEADER_SIZE).coerceAtLeast(0)
    try {
      var written = 0
      while (written < payloadLen) {
        val n = Os.pwrite(
          pfd.fileDescriptor,
          frame,
          UsbBridge.BIN_REQ_HEADER_SIZE + written,
          payloadLen - written,
          offset + written,
        )
        if (n <= 0) {
          throw IllegalStateException("Short SAF write at offset ${offset + written}")
        }
        written += n
      }
      sendBinaryResponse(reqId, UsbBridge.STATUS_OK, written, null, 0)
    } catch (e: Throwable) {
      sendBinaryError(reqId, e.message ?: "SAF write failed")
    }
  }

  private fun handleRead(reqId: Int, fileId: Int, offset: Long, length: Int) {
    val entry = files[fileId]
    if (entry == null) {
      sendBinaryError(reqId, "File handle not found")
      return
    }
    if (length == 0) {
      sendBinaryResponse(reqId, UsbBridge.STATUS_OK, 0, null, 0)
      return
    }
    try {
      val pfd = activity.contentResolver.openFileDescriptor(entry.docUri, "r")
        ?: throw FileNotFoundException("Cannot open '${entry.name}' for reading")
      pfd.use { fdHolder ->
        val fileSize = Os.fstat(fdHolder.fileDescriptor).st_size
        if (offset >= fileSize) {
          sendBinaryResponse(reqId, UsbBridge.STATUS_OK, 0, null, 0)
          return
        }
        val toRead = minOf(length.toLong(), fileSize - offset).toInt()
        val out = ByteArray(UsbBridge.BIN_RESP_HEADER_SIZE + toRead)
        var totalRead = 0
        while (totalRead < toRead) {
          val n = Os.pread(
            fdHolder.fileDescriptor,
            out,
            UsbBridge.BIN_RESP_HEADER_SIZE + totalRead,
            toRead - totalRead,
            offset + totalRead,
          )
          if (n <= 0) break
          totalRead += n
        }
        val finalOut = if (totalRead == toRead) {
          out
        } else {
          out.copyOf(UsbBridge.BIN_RESP_HEADER_SIZE + totalRead)
        }
        UsbBridge.writeRespHeader(finalOut, reqId, UsbBridge.STATUS_OK, totalRead)
        postBinary(finalOut)
      }
    } catch (e: Throwable) {
      sendBinaryError(reqId, e.message ?: "SAF read failed")
    }
  }

  private fun findChildDocumentId(dir: DirEntry, name: String): String? {
    val cached = dir.childDocIds[name]
    if (cached != null) {
      val uri = DocumentsContract.buildDocumentUriUsingTree(dir.treeUri, cached)
      if (documentExists(uri)) return cached
      dir.childDocIds.remove(name, cached)
    }
    val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(dir.treeUri, dir.treeDocId)
    val projection = arrayOf(
      DocumentsContract.Document.COLUMN_DOCUMENT_ID,
      DocumentsContract.Document.COLUMN_DISPLAY_NAME,
    )
    activity.contentResolver.query(childrenUri, projection, null, null, null)?.use { cursor ->
      val idCol = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_DOCUMENT_ID)
      val nameCol = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_DISPLAY_NAME)
      while (cursor.moveToNext()) {
        if (idCol < 0 || nameCol < 0) break
        val docName = cursor.getString(nameCol)
        if (docName == name) {
          val docId = cursor.getString(idCol)
          dir.childDocIds[name] = docId
          return docId
        }
      }
    }
    return null
  }

  private fun documentExists(docUri: Uri): Boolean {
    return try {
      activity.contentResolver.query(
        docUri,
        arrayOf(DocumentsContract.Document.COLUMN_DOCUMENT_ID),
        null,
        null,
        null,
      )?.use { it.moveToFirst() } == true
    } catch (_: Throwable) {
      false
    }
  }

  private fun queryDisplayName(docUri: Uri): String? {
    return try {
      activity.contentResolver.query(
        docUri,
        arrayOf(OpenableColumns.DISPLAY_NAME),
        null,
        null,
        null,
      )?.use { c ->
        if (c.moveToFirst()) c.getString(0) else null
      }
    } catch (_: Throwable) {
      null
    }
  }

  private fun closeQuietly(pfd: ParcelFileDescriptor?) {
    try {
      pfd?.close()
    } catch (_: Throwable) {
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
    val out = ByteArray(UsbBridge.BIN_RESP_HEADER_SIZE + len)
    UsbBridge.writeRespHeader(out, reqId, status, count)
    if (len > 0 && payload != null) {
      System.arraycopy(payload, 0, out, UsbBridge.BIN_RESP_HEADER_SIZE, len)
    }
    postBinary(out)
  }

  private fun sendBinaryError(reqId: Int, message: String) {
    val msgBytes = message.toByteArray(Charsets.UTF_8)
    sendBinaryResponse(reqId, UsbBridge.STATUS_ERROR, 0, msgBytes, msgBytes.size)
  }

  companion object {
    const val OP_SAF_WRITE = 10
    const val OP_SAF_READ = 11
    const val OP_SAVE_BLOB = 20

    private const val REQ_PICK_DIR = 2001
    private const val REQ_SAVE_BLOB = 2002
  }
}
