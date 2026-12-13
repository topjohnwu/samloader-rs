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

import {
  initWasm,
  setProgressCallback,
  setVerbose,
  fusDownload,
} from "../app/bridge.js";
import { createFusHttpTransport, toTransferableBuffer } from "../app/fus_bridge.js";
import { markOpfsBuildComplete, prepareOpfsBuild } from "../app/opfs.js";

let activeAbortController = null;
let isRunning = false;

function closePortQuietly(p) {
  if (!p) return;
  try {
    p.close();
  } catch {
    // Ignore close errors
  }
}

function createPortDirectoryHandle(port, meta = {}) {
  let nextId = 1;
  const pending = new Map();

  const rejectAll = (err) => {
    for (const entry of pending.values()) {
      entry.reject(err);
    }
    pending.clear();
  };

  port.onmessage = ({ data: msg }) => {
    if (!msg || typeof msg !== "object") return;
    const entry = pending.get(msg.id);
    if (!entry) return;
    pending.delete(msg.id);
    if (msg.ok) {
      entry.resolve(msg);
    } else if (msg.errorName && typeof DOMException !== "undefined") {
      entry.reject(new DOMException(msg.error || msg.errorName, msg.errorName));
    } else {
      const err = new Error(msg.error || "Directory channel error");
      if (msg.errorName) err.name = msg.errorName;
      entry.reject(err);
    }
  };
  port.onmessageerror = () => {
    rejectAll(new Error("Directory channel deserialization failed"));
  };
  port.start?.();

  const call = (payload, transfer = null) =>
    new Promise((resolve, reject) => {
      const id = nextId++;
      pending.set(id, { resolve, reject });
      try {
        if (transfer) {
          port.postMessage({ ...payload, id }, transfer);
        } else {
          port.postMessage({ ...payload, id });
        }
      } catch (err) {
        pending.delete(id);
        reject(err);
      }
    });

  const makeBlobSlice = (fileId, start, end) => {
    const length = Math.max(0, end - start);
    const blob = typeof Blob !== "undefined" ? Object.create(Blob.prototype) : {};
    Object.defineProperties(blob, {
      size: { value: length, enumerable: true },
      type: { value: "", enumerable: true },
      arrayBuffer: {
        value: async () => {
          if (length === 0) return new ArrayBuffer(0);
          const res = await call({ op: "read", fileId, offset: start, length });
          return res.data instanceof ArrayBuffer ? res.data : new ArrayBuffer(0);
        },
      },
      slice: {
        value: (s = 0, e = length) => {
          const cs = Math.max(0, Math.min(length, s < 0 ? length + s : s));
          const ce = Math.max(cs, Math.min(length, e < 0 ? length + e : e));
          return makeBlobSlice(fileId, start + cs, start + ce);
        },
      },
    });
    return blob;
  };

  const makeFile = (fileId, name, size) => {
    const file = typeof File !== "undefined" ? Object.create(File.prototype) : {};
    Object.defineProperties(file, {
      name: { value: name, enumerable: true },
      size: { value: size, enumerable: true },
      type: { value: "", enumerable: true },
      lastModified: { value: 0, enumerable: true },
      arrayBuffer: {
        value: async () => {
          if (size === 0) return new ArrayBuffer(0);
          const res = await call({ op: "read", fileId, offset: 0, length: size });
          return res.data instanceof ArrayBuffer ? res.data : new ArrayBuffer(0);
        },
      },
      slice: {
        value: (s = 0, e = size) => {
          const cs = Math.max(0, Math.min(size, s < 0 ? size + s : s));
          const ce = Math.max(cs, Math.min(size, e < 0 ? size + e : e));
          return makeBlobSlice(fileId, cs, ce);
        },
      },
    });
    return file;
  };

  const makeWritable = (streamId) => {
    let cursor = 0;
    const writable =
      typeof FileSystemWritableFileStream !== "undefined"
        ? Object.create(FileSystemWritableFileStream.prototype)
        : {};
    Object.defineProperties(writable, {
      write: {
        value: async (chunk) => {
          let position = cursor;
          let rawData = chunk;
          if (
            chunk &&
            typeof chunk === "object" &&
            !(chunk instanceof ArrayBuffer) &&
            !ArrayBuffer.isView(chunk)
          ) {
            if (chunk.type === "truncate") {
              const size = Number(chunk.size) || 0;
              await call({ op: "truncate", streamId, size });
              cursor = Math.min(cursor, size);
              return;
            }
            if (chunk.type === "seek") {
              cursor = Number(chunk.position) || 0;
              return;
            }
            if (chunk.position !== undefined && chunk.position !== null) {
              position = Number(chunk.position);
            }
            rawData = chunk.data;
          }
          if (typeof rawData === "string") {
            rawData = new TextEncoder().encode(rawData);
          }
          if (rawData == null) return;
          const ab = toTransferableBuffer(rawData);
          const len = ab.byteLength;
          await call({ op: "write", streamId, position, data: ab }, [ab]);
          cursor = position + len;
        },
      },
      truncate: {
        value: async (size) => {
          const newSize = Number(size) || 0;
          await call({ op: "truncate", streamId, size: newSize });
          cursor = Math.min(cursor, newSize);
        },
      },
      seek: {
        value: async (position) => {
          cursor = Number(position) || 0;
        },
      },
      close: {
        value: async () => {
          await call({ op: "closeWritable", streamId, abort: false });
        },
      },
      abort: {
        value: async () => {
          await call({ op: "closeWritable", streamId, abort: true });
        },
      },
    });
    return writable;
  };

  const makeFileHandle = (fileId, name) => {
    const fh =
      typeof FileSystemFileHandle !== "undefined"
        ? Object.create(FileSystemFileHandle.prototype)
        : {};
    Object.defineProperties(fh, {
      kind: { value: "file", enumerable: true },
      name: { value: name, enumerable: true },
      getFile: {
        value: async () => {
          const res = await call({ op: "stat", fileId });
          return makeFile(fileId, name, Number(res.size) || 0);
        },
      },
      createWritable: {
        value: async (options = {}) => {
          const res = await call({
            op: "openWritable",
            fileId,
            keepExistingData: Boolean(options?.keepExistingData),
          });
          return makeWritable(res.streamId);
        },
      },
    });
    return fh;
  };

  const dir =
    typeof FileSystemDirectoryHandle !== "undefined"
      ? Object.create(FileSystemDirectoryHandle.prototype)
      : {};
  Object.defineProperties(dir, {
    kind: { value: "directory", enumerable: true },
    name: { value: String(meta?.name || ""), enumerable: true },
    getFileHandle: {
      value: async (name, options = {}) => {
        const res = await call({
          op: "getFileHandle",
          name: String(name),
          create: Boolean(options?.create),
        });
        return makeFileHandle(res.fileId, res.name || String(name));
      },
    },
    removeEntry: {
      value: async (name, options = {}) => {
        await call({
          op: "removeEntry",
          name: String(name),
          recursive: Boolean(options?.recursive),
        });
      },
    },
  });
  return dir;
}

async function handleStart({ port, target, params, verbose }) {
  const dirPort = target?.kind === "directory" ? (target.dirChannel ?? null) : null;
  if (isRunning) {
    closePortQuietly(port);
    closePortQuietly(dirPort);
    self.postMessage({
      type: "ERROR",
      error: "A download is already running in this worker",
    });
    return;
  }
  if (!port || !target || !params) {
    closePortQuietly(port);
    closePortQuietly(dirPort);
    self.postMessage({
      type: "ERROR",
      error: "Invalid START message: missing port, target, or download params",
    });
    return;
  }

  isRunning = true;
  const abortController = new AbortController();
  activeAbortController = abortController;
  let transport = null;
  let outgoing;

  const cleanup = () => {
    if (activeAbortController === abortController) {
      activeAbortController = null;
    }
    isRunning = false;
    try {
      transport?.dispose?.();
    } catch {
      // Ignore close errors
    }
    if (!transport) {
      closePortQuietly(port);
    }
    closePortQuietly(dirPort);
  };

  try {
    await initWasm();
    await setProgressCallback((event) => {
      if (event?.type === "log" && event.message) {
        self.postMessage({ type: "LOG", message: event.message });
      }
    });
    await setVerbose(Boolean(verbose));

    if (abortController.signal.aborted) {
      outgoing = { type: "CANCELLED" };
    } else {
      let resolvedTarget = target;
      if (target.kind === "opfs") {
        const dirHandle = await prepareOpfsBuild(target.meta);
        resolvedTarget = { kind: "opfs", dirHandle };
      } else if (dirPort) {
        resolvedTarget = {
          kind: "directory",
          dirHandle: createPortDirectoryHandle(dirPort, target.dirMeta),
        };
      }

      if (abortController.signal.aborted) {
        outgoing = { type: "CANCELLED" };
      } else {
        transport = createFusHttpTransport(port);

        const onProgress = (event) => {
          if (event && typeof event === "object") {
            switch (event.type) {
              case "progress":
                self.postMessage({ ...event, type: "PROGRESS" });
                break;
              case "file_done":
                self.postMessage({ ...event, type: "FILE_DONE" });
                break;
              case "warning":
                self.postMessage({ ...event, type: "WARNING" });
                break;
            }
          }
        };

        const result = await fusDownload(
          params,
          resolvedTarget,
          transport,
          onProgress,
          abortController.signal
        );

        if (target.kind === "opfs" && !abortController.signal.aborted) {
          await markOpfsBuildComplete(target.buildKey, result.files);
        }

        outgoing = { type: "COMPLETE", result };
      }
    }
  } catch (err) {
    outgoing = abortController.signal.aborted
      ? { type: "CANCELLED" }
      : { type: "ERROR", error: err?.message || String(err) };
  } finally {
    cleanup();
  }

  self.postMessage(outgoing);
}

self.onmessage = ({ data }) => {
  if (!data || typeof data !== "object") return;
  if (data.type === "START") {
    void handleStart(data);
  } else if (data.type === "CANCEL") {
    activeAbortController?.abort();
  }
};
