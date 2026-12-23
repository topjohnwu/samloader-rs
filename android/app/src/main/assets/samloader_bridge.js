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

(function () {
  "use strict";

  if (window.__samloaderAndroidVersion) return;
  const native = window.__samloaderNative;
  if (!native || typeof native.postMessage !== "function") return;
  window.__samloaderAndroidVersion = /*__SAMLOADER_APP_VERSION__*/ 0;

  // --- Shared WebMessageListener Transport (JSON control + Binary ArrayBuffer) ---
  const BIN_REQ_HEADER_SIZE = 24;
  const BIN_RESP_HEADER_SIZE = 16;

  const OP_USB_TRANSFER_OUT = 1;
  const OP_USB_TRANSFER_IN = 2;
  const OP_USB_CONTROL_OUT = 3;
  const OP_USB_CONTROL_IN = 4;
  const OP_SAF_WRITE = 10;
  const OP_SAF_READ = 11;
  const OP_SAVE_BLOB = 20;

  let nextJsonId = 1;
  let nextBinId = 1;
  const pendingJson = new Map();
  const pendingBin = new Map();
  const textEncoder = new TextEncoder();
  const textDecoder = new TextDecoder();

  function makeNativeError(message, errorName) {
    if (errorName && typeof DOMException !== "undefined") {
      return new DOMException(message || errorName, errorName);
    }
    const err = new Error(message || "Native bridge error");
    if (errorName) err.name = errorName;
    return err;
  }

  function postJson(payload) {
    native.postMessage(JSON.stringify(payload));
  }

  function callJson(type, fields = {}) {
    return new Promise((resolve, reject) => {
      const id = nextJsonId++;
      pendingJson.set(id, { resolve, reject });
      try {
        native.postMessage(JSON.stringify({ ...fields, type, id }));
      } catch (err) {
        pendingJson.delete(id);
        reject(err);
      }
    });
  }

  function toUint8View(data) {
    if (data == null) return null;
    if (data instanceof Uint8Array) return data;
    if (ArrayBuffer.isView(data)) {
      return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
    }
    if (data instanceof ArrayBuffer) return new Uint8Array(data);
    return null;
  }

  function callBinary(op, targetId, p1, p2, p3, payload = null, metaBytes = null) {
    return new Promise((resolve, reject) => {
      const reqId = nextBinId++;
      const payloadView = toUint8View(payload);
      const metaLen = metaBytes ? metaBytes.byteLength : 0;
      const payloadLen = payloadView ? payloadView.byteLength : 0;
      const buf = new ArrayBuffer(BIN_REQ_HEADER_SIZE + metaLen + payloadLen);
      const hdr = new DataView(buf, 0, BIN_REQ_HEADER_SIZE);
      hdr.setUint32(0, op >>> 0, true);
      hdr.setUint32(4, reqId >>> 0, true);
      hdr.setUint32(8, targetId >>> 0, true);
      hdr.setUint32(12, p1 >>> 0, true);
      hdr.setUint32(16, p2 >>> 0, true);
      hdr.setUint32(20, p3 >>> 0, true);
      if (metaLen > 0) {
        new Uint8Array(buf, BIN_REQ_HEADER_SIZE, metaLen).set(metaBytes);
      }
      if (payloadLen > 0) {
        new Uint8Array(buf, BIN_REQ_HEADER_SIZE + metaLen, payloadLen).set(payloadView);
      }
      pendingBin.set(reqId, { resolve, reject });
      try {
        native.postMessage(buf);
      } catch (err) {
        pendingBin.delete(reqId);
        reject(err);
      }
    });
  }

  function splitOffset64(offset) {
    const n = Math.max(0, Math.floor(Number(offset) || 0));
    const low = n % 0x100000000;
    const high = Math.floor(n / 0x100000000);
    return [low >>> 0, high >>> 0];
  }

  // Forward declarations populated below for USB hotplug events
  let onUsbConnectEvent = null;
  let onUsbDisconnectEvent = null;

  native.onmessage = (event) => {
    const data = event.data;
    if (typeof data === "string") {
      let msg;
      try {
        msg = JSON.parse(data);
      } catch {
        return;
      }
      if (msg.id != null) {
        const entry = pendingJson.get(msg.id);
        if (!entry) return;
        pendingJson.delete(msg.id);
        if (msg.ok) {
          entry.resolve(msg);
        } else {
          entry.reject(makeNativeError(msg.error, msg.errorName));
        }
        return;
      }
      if (msg.event === "usb_connect" && onUsbConnectEvent) {
        onUsbConnectEvent(msg.device);
      } else if (msg.event === "usb_disconnect" && onUsbDisconnectEvent) {
        onUsbDisconnectEvent(msg.deviceId);
      }
      return;
    }

    if (data instanceof ArrayBuffer && data.byteLength >= BIN_RESP_HEADER_SIZE) {
      const hdr = new DataView(data, 0, BIN_RESP_HEADER_SIZE);
      const reqId = hdr.getUint32(0, true);
      const status = hdr.getUint32(4, true);
      const count = hdr.getUint32(8, true);
      const entry = pendingBin.get(reqId);
      if (!entry) return;
      pendingBin.delete(reqId);

      if (status === 0) {
        entry.resolve({
          status: "ok",
          count,
          buffer: data.byteLength > BIN_RESP_HEADER_SIZE ? data.slice(BIN_RESP_HEADER_SIZE) : new ArrayBuffer(0),
        });
      } else if (status === 1) {
        entry.resolve({ status: "stall", count, buffer: new ArrayBuffer(0) });
      } else if (status === 2) {
        entry.resolve({
          status: "babble",
          count,
          buffer: data.byteLength > BIN_RESP_HEADER_SIZE ? data.slice(BIN_RESP_HEADER_SIZE) : new ArrayBuffer(0),
        });
      } else if (status === 3) {
        const msg =
          data.byteLength > BIN_RESP_HEADER_SIZE
            ? textDecoder.decode(new Uint8Array(data, BIN_RESP_HEADER_SIZE))
            : "USB transfer disconnected";
        entry.reject(makeNativeError(msg, "NetworkError"));
      } else {
        const msg =
          data.byteLength > BIN_RESP_HEADER_SIZE
            ? textDecoder.decode(new Uint8Array(data, BIN_RESP_HEADER_SIZE))
            : "Native binary operation failed";
        entry.reject(new Error(msg));
      }
    }
  };

  // Handshake immediately so Kotlin captures JavaScriptReplyProxy for unsolicited events
  postJson({ type: "hello" });

  // --- 1. Built-in FUS Bridge (window.__samloaderFusBridge) ---
  function installFusBridge() {
    if (window.__samloaderFusBridge) return;

    const fusBridge = Object.freeze({
      version: "1.0.0",
      builtin: true,
      regionalFus: true,
      responseTypeStream: "stream",
      request(details) {
        if (!details || typeof details !== "object") {
          throw new Error("Missing request details");
        }
        const method = String(details.method || "GET").toUpperCase();
        const url = String(details.url || "");
        const headersObj = details.headers || {};
        const headerPairs = Object.entries(headersObj).map(([k, v]) => [String(k), String(v)]);
        const body = details.data !== undefined && details.data !== null ? String(details.data) : null;
        const responseType = details.responseType || "text";
        const { onloadstart, onreadystatechange, onload, onerror, onabort } = details;

        let aborted = false;
        let settled = false;
        let preparedReqId = null;
        const controller = new AbortController();

        const notifyAbort = () => {
          if (settled) return;
          settled = true;
          if (typeof onabort === "function") onabort({ error: "Aborted" });
        };

        const handle = {
          abort() {
            if (aborted) return;
            aborted = true;
            controller.abort();
            if (preparedReqId) {
              postJson({ type: "fus_abort", reqId: preparedReqId });
            }
          },
        };

        (async () => {
          const prep = await callJson("fus_prepare", {
            method,
            url,
            headers: headerPairs,
            body,
          });
          preparedReqId = prep.reqId;
          if (aborted) {
            postJson({ type: "fus_abort", reqId: preparedReqId });
            notifyAbort();
            return;
          }

          const resp = await fetch(`./__fus_relay?id=${encodeURIComponent(preparedReqId)}`, {
            method: "GET",
            cache: "no-store",
            signal: controller.signal,
          });
          if (!resp.ok) {
            const text = await resp.text().catch(() => resp.statusText);
            throw new Error(text || `FUS relay HTTP ${resp.status}`);
          }

          const upstreamStatus = Number(resp.headers.get("X-Fus-Status") || "0");
          let pairs = [];
          try {
            const headersB64 = resp.headers.get("X-Fus-Headers-B64");
            if (headersB64) {
              const bin = atob(headersB64);
              const bytes = new Uint8Array(bin.length);
              for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
              pairs = JSON.parse(textDecoder.decode(bytes));
            } else {
              pairs = JSON.parse(resp.headers.get("X-Fus-Headers") || "[]");
            }
          } catch {
            pairs = [];
          }
          const rawHeaders = pairs.map(([k, v]) => `${k}: ${v}`).join("\r\n");

          if (responseType === "stream" && resp.body) {
            settled = true;
            if (typeof onloadstart === "function") {
              onloadstart({
                status: upstreamStatus,
                statusText: "",
                responseHeaders: rawHeaders,
                response: resp.body,
                readyState: 2,
              });
            }
            return;
          }

          if (typeof onreadystatechange === "function") {
            onreadystatechange({
              status: upstreamStatus,
              statusText: "",
              responseHeaders: rawHeaders,
              readyState: 2,
            });
          }

          const payload =
            responseType === "arraybuffer" ? await resp.arrayBuffer() : await resp.text();
          if (aborted) {
            notifyAbort();
            return;
          }
          settled = true;
          if (typeof onload === "function") {
            onload({
              status: upstreamStatus,
              statusText: "",
              responseHeaders: rawHeaders,
              response: payload,
              responseText: typeof payload === "string" ? payload : "",
              readyState: 4,
            });
          }
        })().catch((err) => {
          if (aborted || err?.name === "AbortError") {
            notifyAbort();
          } else if (!settled) {
            settled = true;
            if (typeof onerror === "function") {
              onerror({ error: err?.message || String(err) });
            }
          }
        });

        return handle;
      },
    });

    Object.defineProperty(window, "__samloaderFusBridge", {
      value: fusBridge,
      configurable: false,
      enumerable: false,
      writable: false,
    });
    window.dispatchEvent(new CustomEvent("samloader-fus-bridge-ready"));
  }

  // --- 2. WebUSB Shim (navigator.usb) ---
  function installWebUsbShim() {
    if ("usb" in navigator) return;

    const REQUEST_TYPE_BITS = { standard: 0, class: 1, vendor: 2 };
    const RECIPIENT_BITS = { device: 0, interface: 1, endpoint: 2, other: 3 };
    const deviceCache = new Map();

    function buildConfigurations(rawConfigs) {
      return (rawConfigs || []).map((cfg) => ({
        configurationValue: cfg.configurationValue,
        configurationName: cfg.configurationName ?? null,
        interfaces: (cfg.interfaces || []).map((iface) => {
          const alternates = (iface.alternates || []).map((alt) => ({
            alternateSetting: alt.alternateSetting,
            interfaceClass: alt.interfaceClass,
            interfaceSubclass: alt.interfaceSubclass,
            interfaceProtocol: alt.interfaceProtocol,
            interfaceName: alt.interfaceName ?? null,
            endpoints: (alt.endpoints || []).map((ep) => ({
              endpointNumber: ep.endpointNumber,
              direction: ep.direction,
              type: ep.type,
              packetSize: ep.packetSize,
            })),
          }));
          const activeAlt =
            alternates.find((a) => a.alternateSetting === iface.alternateSetting) ||
            alternates[0] ||
            null;
          return {
            interfaceNumber: iface.interfaceNumber,
            claimed: Boolean(iface.claimed),
            alternate: activeAlt,
            alternates,
          };
        }),
      }));
    }

    function applyDeviceInfo(dev, info) {
      dev.vendorId = info.vendorId;
      dev.productId = info.productId;
      dev.deviceClass = info.deviceClass;
      dev.deviceSubclass = info.deviceSubclass;
      dev.deviceProtocol = info.deviceProtocol;
      dev.usbVersionMajor = info.usbVersionMajor;
      dev.usbVersionMinor = info.usbVersionMinor;
      dev.usbVersionSubminor = info.usbVersionSubminor;
      dev.deviceVersionMajor = info.deviceVersionMajor;
      dev.deviceVersionMinor = info.deviceVersionMinor;
      dev.deviceVersionSubminor = info.deviceVersionSubminor;
      dev.manufacturerName = info.manufacturerName ?? null;
      dev.productName = info.productName ?? null;
      dev.serialNumber = info.serialNumber ?? null;
      dev.opened = Boolean(info.opened);
      dev.configurations = buildConfigurations(info.configurations);
      dev.configuration =
        dev.configurations.find((c) => c.configurationValue === info.activeConfigurationValue) ||
        dev.configurations[0] ||
        null;
      return dev;
    }

    function getOrCreateDevice(info) {
      let dev = deviceCache.get(info.deviceId);
      if (dev) {
        return applyDeviceInfo(dev, info);
      }

      const deviceId = info.deviceId;
      dev = {
        async open() {
          const res = await callJson("usb_open", { deviceId });
          if (res.device) applyDeviceInfo(dev, res.device);
          dev.opened = true;
        },
        async close() {
          await callJson("usb_close", { deviceId });
          dev.opened = false;
          for (const cfg of dev.configurations || []) {
            for (const iface of cfg.interfaces || []) iface.claimed = false;
          }
        },
        async forget() {
          await callJson("usb_forget", { deviceId });
          dev.opened = false;
          for (const cfg of dev.configurations || []) {
            for (const iface of cfg.interfaces || []) iface.claimed = false;
          }
          deviceCache.delete(deviceId);
        },
        async selectConfiguration(configValue) {
          await callJson("usb_select_config", { deviceId, configValue: Number(configValue) });
          for (const cfg of dev.configurations || []) {
            for (const iface of cfg.interfaces || []) iface.claimed = false;
          }
          dev.configuration =
            dev.configurations.find((c) => c.configurationValue === Number(configValue)) ||
            dev.configuration;
        },
        async claimInterface(interfaceNumber) {
          const num = Number(interfaceNumber);
          await callJson("usb_claim_interface", { deviceId, interfaceNumber: num });
          const iface = dev.configuration?.interfaces?.find((i) => i.interfaceNumber === num);
          if (iface) iface.claimed = true;
        },
        async releaseInterface(interfaceNumber) {
          const num = Number(interfaceNumber);
          const iface = dev.configuration?.interfaces?.find((i) => i.interfaceNumber === num);
          if (iface) iface.claimed = false;
          await callJson("usb_release_interface", { deviceId, interfaceNumber: num });
        },
        async selectAlternateInterface(interfaceNumber, alternateSetting) {
          const num = Number(interfaceNumber);
          const alt = Number(alternateSetting);
          await callJson("usb_select_alt", {
            deviceId,
            interfaceNumber: num,
            altSetting: alt,
          });
          const iface = dev.configuration?.interfaces?.find((i) => i.interfaceNumber === num);
          if (iface) {
            iface.alternate =
              iface.alternates.find((a) => a.alternateSetting === alt) || iface.alternate;
          }
        },
        async clearHalt(direction, endpointNumber) {
          await callJson("usb_clear_halt", {
            deviceId,
            direction: String(direction),
            endpointNumber: Number(endpointNumber),
          });
        },
        async reset() {
          await callJson("usb_reset", { deviceId });
        },
        async controlTransferIn(setup, length) {
          const typeBits = REQUEST_TYPE_BITS[setup.requestType] ?? 0;
          const recBits = RECIPIENT_BITS[setup.recipient] ?? 0;
          const bmRequestType = 0x80 | (typeBits << 5) | recBits;
          const p1 =
            (bmRequestType & 0xff) |
            ((Number(setup.request) & 0xff) << 8) |
            ((Number(setup.value) & 0xffff) << 16);
          const p2 = (Number(setup.index) & 0xffff) | ((Number(length) & 0xffff) << 16);
          const res = await callBinary(OP_USB_CONTROL_IN, deviceId, p1, p2, 0);
          return { status: res.status, data: new DataView(res.buffer) };
        },
        async controlTransferOut(setup, data) {
          const typeBits = REQUEST_TYPE_BITS[setup.requestType] ?? 0;
          const recBits = RECIPIENT_BITS[setup.recipient] ?? 0;
          const bmRequestType = (typeBits << 5) | recBits;
          const p1 =
            (bmRequestType & 0xff) |
            ((Number(setup.request) & 0xff) << 8) |
            ((Number(setup.value) & 0xffff) << 16);
          const p2 = Number(setup.index) & 0xffff;
          const res = await callBinary(OP_USB_CONTROL_OUT, deviceId, p1, p2, 0, data);
          return { status: res.status, bytesWritten: res.count };
        },
        async transferIn(endpointNumber, length) {
          const res = await callBinary(
            OP_USB_TRANSFER_IN,
            deviceId,
            Number(endpointNumber) & 0x7f,
            Number(length) >>> 0,
            0
          );
          return { status: res.status, data: new DataView(res.buffer) };
        },
        async transferOut(endpointNumber, data) {
          const res = await callBinary(
            OP_USB_TRANSFER_OUT,
            deviceId,
            Number(endpointNumber) & 0x7f,
            0,
            0,
            data
          );
          return { status: res.status, bytesWritten: res.count };
        },
      };

      applyDeviceInfo(dev, info);
      deviceCache.set(deviceId, dev);
      return dev;
    }

    const usb = new EventTarget();
    usb.getDevices = async () => {
      const res = await callJson("usb_get_devices");
      return (res.devices || []).map(getOrCreateDevice);
    };
    usb.requestDevice = async (options = {}) => {
      const filters = Array.isArray(options?.filters) ? options.filters : [];
      const res = await callJson("usb_request_device", { filters });
      return getOrCreateDevice(res.device);
    };

    onUsbConnectEvent = (info) => {
      if (!info) return;
      const dev = getOrCreateDevice(info);
      const ev = new Event("connect");
      ev.device = dev;
      usb.dispatchEvent(ev);
    };

    onUsbDisconnectEvent = (deviceId) => {
      const dev = deviceCache.get(deviceId);
      if (dev) {
        dev.opened = false;
        for (const cfg of dev.configurations || []) {
          for (const iface of cfg.interfaces || []) iface.claimed = false;
        }
        deviceCache.delete(deviceId);
      }
      const ev = new Event("disconnect");
      ev.device = dev || { deviceId };
      usb.dispatchEvent(ev);
    };

    Object.defineProperty(Navigator.prototype, "usb", {
      get() {
        return usb;
      },
      configurable: true,
      enumerable: true,
    });
  }

  // --- 3. SAF-Backed showDirectoryPicker Shim ---
  // Android WebView (Chromium 132+) exposes a non-functional stub `window.showDirectoryPicker`
  // that always rejects with AbortError, so always override it with our SAF bridge.
  function installDirectoryPickerShim() {

    function makeSafBlob(fileId, start, end) {
      const length = Math.max(0, end - start);
      const blob = typeof Blob !== "undefined" ? Object.create(Blob.prototype) : {};
      Object.defineProperties(blob, {
        size: { value: length, enumerable: true },
        type: { value: "", enumerable: true },
        arrayBuffer: {
          value: async () => {
            if (length === 0) return new ArrayBuffer(0);
            const [lo, hi] = splitOffset64(start);
            const res = await callBinary(OP_SAF_READ, fileId, lo, hi, length >>> 0);
            return res.buffer;
          },
        },
        slice: {
          value: (s = 0, e = length) => {
            const cs = Math.max(0, Math.min(length, s < 0 ? length + s : s));
            const ce = Math.max(cs, Math.min(length, e < 0 ? length + e : e));
            return makeSafBlob(fileId, start + cs, start + ce);
          },
        },
      });
      return blob;
    }

    function makeSafFile(fileId, name, size) {
      const file = typeof File !== "undefined" ? Object.create(File.prototype) : {};
      Object.defineProperties(file, {
        name: { value: name, enumerable: true },
        size: { value: size, enumerable: true },
        type: { value: "", enumerable: true },
        lastModified: { value: 0, enumerable: true },
        arrayBuffer: {
          value: async () => {
            if (size === 0) return new ArrayBuffer(0);
            const res = await callBinary(OP_SAF_READ, fileId, 0, 0, size >>> 0);
            return res.buffer;
          },
        },
        slice: {
          value: (s = 0, e = size) => {
            const cs = Math.max(0, Math.min(size, s < 0 ? size + s : s));
            const ce = Math.max(cs, Math.min(size, e < 0 ? size + e : e));
            return makeSafBlob(fileId, cs, ce);
          },
        },
      });
      return file;
    }

    function makeSafWritable(streamId) {
      let cursor = 0;
      const w =
        typeof FileSystemWritableFileStream !== "undefined"
          ? Object.create(FileSystemWritableFileStream.prototype)
          : {};
      Object.defineProperties(w, {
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
                await callJson("saf_truncate", { streamId, size });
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
              rawData = textEncoder.encode(rawData);
            }
            const view = toUint8View(rawData);
            if (!view) return;
            const [lo, hi] = splitOffset64(position);
            await callBinary(OP_SAF_WRITE, streamId, lo, hi, 0, view);
            cursor = position + view.byteLength;
          },
        },
        truncate: {
          value: async (size) => {
            const newSize = Number(size) || 0;
            await callJson("saf_truncate", { streamId, size: newSize });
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
            await callJson("saf_close_writable", { streamId, abort: false });
          },
        },
        abort: {
          value: async () => {
            await callJson("saf_close_writable", { streamId, abort: true });
          },
        },
      });
      return w;
    }

    function makeSafFileHandle(fileId, name) {
      const fh =
        typeof FileSystemFileHandle !== "undefined"
          ? Object.create(FileSystemFileHandle.prototype)
          : {};
      Object.defineProperties(fh, {
        kind: { value: "file", enumerable: true },
        name: { value: name, enumerable: true },
        getFile: {
          value: async () => {
            const res = await callJson("saf_stat", { fileId });
            return makeSafFile(fileId, name, Number(res.size) || 0);
          },
        },
        createWritable: {
          value: async (options = {}) => {
            const res = await callJson("saf_open_writable", {
              fileId,
              keepExistingData: Boolean(options?.keepExistingData),
            });
            return makeSafWritable(res.streamId);
          },
        },
      });
      return fh;
    }

    function makeSafDirectoryHandle(dirId, dirName) {
      const dir =
        typeof FileSystemDirectoryHandle !== "undefined"
          ? Object.create(FileSystemDirectoryHandle.prototype)
          : {};
      Object.defineProperties(dir, {
        kind: { value: "directory", enumerable: true },
        name: { value: dirName, enumerable: true },
        getFileHandle: {
          value: async (name, options = {}) => {
            const res = await callJson("saf_get_file", {
              dirId,
              name: String(name),
              create: Boolean(options?.create),
            });
            return makeSafFileHandle(res.fileId, res.name || String(name));
          },
        },
        removeEntry: {
          value: async (name, options = {}) => {
            await callJson("saf_remove", {
              dirId,
              name: String(name),
              recursive: Boolean(options?.recursive),
            });
          },
        },
        // Non-enumerable container-prefixed hook used by app/download.js + workers/download.js
        // to relay SAF I/O across worker threads over a MessagePort.
        __samloaderOpenWorkerChannel: {
          enumerable: false,
          value: () => {
            const channel = new MessageChannel();
            const hostPort = channel.port1;
            const openStreams = new Set();
            let disposed = false;

            const reply = (msg, transfer = null) => {
              if (disposed) return;
              try {
                if (transfer) hostPort.postMessage(msg, transfer);
                else hostPort.postMessage(msg);
              } catch {
                // Ignore closed port
              }
            };

            hostPort.onmessage = async ({ data: msg }) => {
              if (disposed || !msg || typeof msg !== "object") return;
              const { id, op } = msg;
              try {
                switch (op) {
                  case "getFileHandle": {
                    const res = await callJson("saf_get_file", {
                      dirId,
                      name: String(msg.name),
                      create: Boolean(msg.create),
                    });
                    reply({ id, ok: true, fileId: res.fileId, name: res.name });
                    break;
                  }
                  case "removeEntry": {
                    await callJson("saf_remove", {
                      dirId,
                      name: String(msg.name),
                      recursive: Boolean(msg.recursive),
                    });
                    reply({ id, ok: true });
                    break;
                  }
                  case "stat": {
                    const res = await callJson("saf_stat", { fileId: msg.fileId });
                    reply({ id, ok: true, size: Number(res.size) || 0 });
                    break;
                  }
                  case "read": {
                    const [lo, hi] = splitOffset64(msg.offset);
                    const res = await callBinary(
                      OP_SAF_READ,
                      msg.fileId,
                      lo,
                      hi,
                      (Number(msg.length) || 0) >>> 0
                    );
                    reply({ id, ok: true, data: res.buffer }, [res.buffer]);
                    break;
                  }
                  case "openWritable": {
                    const res = await callJson("saf_open_writable", {
                      fileId: msg.fileId,
                      keepExistingData: Boolean(msg.keepExistingData),
                    });
                    if (disposed) {
                      postJson({ type: "saf_release_streams", streamIds: [res.streamId] });
                      return;
                    }
                    openStreams.add(res.streamId);
                    reply({ id, ok: true, streamId: res.streamId });
                    break;
                  }
                  case "write": {
                    const [lo, hi] = splitOffset64(msg.position);
                    await callBinary(OP_SAF_WRITE, msg.streamId, lo, hi, 0, msg.data);
                    reply({ id, ok: true });
                    break;
                  }
                  case "truncate": {
                    await callJson("saf_truncate", {
                      streamId: msg.streamId,
                      size: Number(msg.size) || 0,
                    });
                    reply({ id, ok: true });
                    break;
                  }
                  case "closeWritable": {
                    openStreams.delete(msg.streamId);
                    await callJson("saf_close_writable", {
                      streamId: msg.streamId,
                      abort: Boolean(msg.abort),
                    });
                    reply({ id, ok: true });
                    break;
                  }
                  default:
                    reply({ id, ok: false, error: `Unsupported SAF op: ${op}` });
                }
              } catch (err) {
                reply({
                  id,
                  ok: false,
                  error: err?.message || String(err),
                  errorName: err?.name || undefined,
                });
              }
            };
            hostPort.start();

            const dispose = () => {
              if (disposed) return;
              disposed = true;
              hostPort.onmessage = null;
              try {
                hostPort.close();
              } catch {
                // Ignore close errors
              }
              if (openStreams.size > 0) {
                postJson({ type: "saf_release_streams", streamIds: Array.from(openStreams) });
                openStreams.clear();
              }
            };

            return {
              port: channel.port2,
              meta: { name: dirName },
              dispose,
            };
          },
        },
      });
      return dir;
    }

    window.showDirectoryPicker = async () => {
      const res = await callJson("saf_pick_dir");
      return makeSafDirectoryHandle(res.dirId, res.name || "Selected Folder");
    };
  }

  // --- 4. <a download href="blob:..."> Native Save Shim ---
  function installBlobDownloadShim() {
    window.addEventListener(
      "click",
      (event) => {
        const target = event.target;
        const link =
          target instanceof HTMLAnchorElement
            ? target
            : target?.closest?.("a[download]");
        if (!link || !link.hasAttribute("download")) return;
        const href = link.getAttribute("href") || link.href || "";
        if (!href.startsWith("blob:")) return;

        event.preventDefault();
        event.stopImmediatePropagation();

        const filename = link.getAttribute("download") || "download.bin";
        (async () => {
          const resp = await fetch(href);
          const blob = await resp.blob();
          const ab = await blob.arrayBuffer();
          const metaBytes = textEncoder.encode(
            JSON.stringify({
              filename,
              mimeType: blob.type || "application/octet-stream",
            })
          );
          await callBinary(OP_SAVE_BLOB, metaBytes.byteLength, 0, 0, 0, ab, metaBytes);
        })().catch((err) => {
          console.error("[samloader-android] Failed to save blob download:", err);
        });
      },
      true
    );
  }

  // --- 5. Screen Wake Lock Shim (navigator.wakeLock) ---
  function installWakeLockShim() {
    let activeLocks = 0;
    const wakeLockApi = {
      async request(type = "screen") {
        if (type !== "screen") {
          throw makeNativeError(`Unsupported WakeLockType: ${type}`, "NotSupportedError");
        }
        const sentinel = new EventTarget();
        let released = false;
        activeLocks++;
        if (activeLocks === 1) {
          postJson({ type: "wake_lock", active: true });
        }
        Object.defineProperties(sentinel, {
          type: { value: "screen", enumerable: true },
          released: {
            get() {
              return released;
            },
            enumerable: true,
          },
          release: {
            value: async () => {
              if (released) return;
              released = true;
              activeLocks = Math.max(0, activeLocks - 1);
              if (activeLocks === 0) {
                postJson({ type: "wake_lock", active: false });
              }
              sentinel.dispatchEvent(new Event("release"));
            },
          },
        });
        return sentinel;
      },
    };
    Object.defineProperty(Navigator.prototype, "wakeLock", {
      get() {
        return wakeLockApi;
      },
      configurable: true,
      enumerable: true,
    });
  }

  // --- 6. Passive <meta name="theme-color"> Sync ---
  function installThemeColorObserver() {
    const sync = () => {
      const meta = document.querySelector('meta[name="theme-color"]');
      if (meta && meta.content) {
        postJson({ type: "theme_color", color: meta.content });
      }
    };
    const attach = () => {
      sync();
      const meta = document.querySelector('meta[name="theme-color"]');
      if (meta && typeof MutationObserver !== "undefined") {
        const obs = new MutationObserver(sync);
        obs.observe(meta, { attributes: true, attributeFilter: ["content"] });
      }
    };
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", attach, { once: true });
    } else {
      attach();
    }
  }

  installFusBridge();
  installWebUsbShim();
  installDirectoryPickerShim();
  installBlobDownloadShim();
  installWakeLockShim();
  installThemeColorObserver();
})();
