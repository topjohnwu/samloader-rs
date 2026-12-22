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

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { afterEach, before, describe, test } from "node:test";

import { fusDownload, fusInspectFirmware, fusResolveServer } from "../site/app/bridge.js";
import { setServerCdn } from "../site/app/server.js";
import { state } from "../site/app/state.js";
import { FusServer, initSync } from "../site/pkg/samloader_web.js";

const GATEWAY = "https://neofusgate.samsung.com.cn/api/ipaddr";
const CHINA = "https://cnfussvr.sslcs.cdngc.net";
const GLOBAL = "https://neofussvr.sslcs.cdngc.net";

before(() => {
  const wasm = new URL("../site/pkg/samloader_web_bg.wasm", import.meta.url);
  initSync({ module: readFileSync(wasm) });
});

function reply(status, xml = "", headers = []) {
  return {
    response: Promise.resolve({ status, headers, body: new TextEncoder().encode(xml) }),
    abort() {},
  };
}

describe("FUS server selection", () => {
  test("only Auto queries the gateway and retries China setup on Global", async () => {
    for (const [mode, expectedServer, expectedCalls] of [
      ["auto", FusServer.AutoChina, [GATEWAY, CHINA, GLOBAL]],
      ["cn", FusServer.China, [CHINA]],
      ["global", FusServer.Global, [GLOBAL]],
      [undefined, undefined, [GLOBAL]],
    ]) {
      const calls = [];
      const transport = (method, url) => {
        if (url === GATEWAY) {
          calls.push(url);
          return reply(200, "<FUS_SNCD_IP><COUNTRY_CODE>CN</COUNTRY_CODE></FUS_SNCD_IP>");
        }
        calls.push(new URL(url).origin);
        return reply(403);
      };
      const server = await fusResolveServer(mode, transport);
      assert.equal(server, expectedServer);
      await assert.rejects(fusInspectFirmware("SM-TEST", "XAA", "A/B/C/A", transport, server), /403/);
      assert.deepEqual(calls, expectedCalls);
    }
  });

  test("Auto reports a lookup failure only when Global is a fallback", async () => {
    const xml = "<FUS_SNCD_IP><COUNTRY_CODE>US</COUNTRY_CODE></FUS_SNCD_IP>";
    for (const status of [200, 503]) {
      let failures = 0;
      const server = await fusResolveServer("auto", () => reply(status, xml), () => failures++);
      assert.equal(server, FusServer.Global);
      assert.equal(failures, status === 200 ? 0 : 1);
    }
  });
});

describe("FUS download setup", () => {
  const params = {
    model: "SM-TEST",
    region: "XAA",
    version: "A/B/C/A",
    mode: "entries",
    server: FusServer.AutoChina,
  };
  const originalHandle = globalThis.FileSystemDirectoryHandle;

  function target() {
    globalThis.FileSystemDirectoryHandle = class {};
    return { kind: "directory", dirHandle: new FileSystemDirectoryHandle() };
  }

  afterEach(() => {
    if (originalHandle === undefined) delete globalThis.FileSystemDirectoryHandle;
    else globalThis.FileSystemDirectoryHandle = originalHandle;
  });

  test("cancellation aborts the request without opening a fallback session", async () => {
    const controller = new AbortController();
    const calls = [];
    const transport = (method, url) => {
      calls.push(new URL(url).origin);
      queueMicrotask(() => controller.abort());
      return { response: new Promise(() => {}), abort: () => calls.push("aborted") };
    };
    await assert.rejects(fusDownload(params, target(), transport, () => {}, controller.signal), /cancelled/);
    assert.deepEqual(calls, [CHINA, "aborted"]);
  });

  test("rejects a changed archive before requesting a ticket or touching the ZIP", async () => {
    const calls = [];
    const transport = (method, url) => {
      calls.push(url);
      if (url.endsWith("GenerateNonce.do")) {
        return reply(200, "", [["nonce", "INITNONCE1234567"]]);
      }
      return reply(200, `<FUSMsg><FUSBody><Results><Status>200</Status></Results><Put>
        <BINARY_NAME><Data>SM-TEST_test.zip.enc2</Data></BINARY_NAME>
        <BINARY_LOCAL_CODE><Data>XAA</Data></BINARY_LOCAL_CODE>
        <BINARY_SW_VERSION><Data>A/B/C/A</Data></BINARY_SW_VERSION>
        <BINARY_BYTE_SIZE><Data>32</Data></BINARY_BYTE_SIZE>
        <MODEL_PATH><Data>/t/</Data></MODEL_PATH>
        <DEVICE_MODEL_TYPE><Data>9</Data></DEVICE_MODEL_TYPE>
      </Put></FUSBody></FUSMsg>`);
    };
    const opts = { ...params, mode: "zip", expectedFingerprint: "0".repeat(32) };
    await assert.rejects(fusDownload(opts, target(), transport, () => {}), /differs from the inspected/);
    assert.deepEqual(calls, [
      `${CHINA}/NF_SmartDownloadGenerateNonce.do`,
      `${CHINA}/NF_SmartDownloadBinaryInform.do`,
    ]);
  });
});

test("switching servers clears stale results but is blocked during a transfer", (t) => {
  const previous = { ...state };
  t.after(() => Object.assign(state, previous));
  state.serverCdn = "auto";
  state.serverLookupFallback = true;
  state.serverHistory = { latest: "A/B/C/A" };
  state.serverInspect = { version: "A/B/C/A" };
  state.archiveRows = [{ checked: true }];
  state.isBusy = true;
  setServerCdn("cn");
  assert.equal(state.serverCdn, "auto");
  assert.ok(state.serverInspect);

  state.isBusy = false;
  setServerCdn("cn");
  assert.equal(state.serverCdn, "cn");
  assert.equal(state.serverLookupFallback, false);
  assert.equal(state.serverHistory, null);
  assert.equal(state.serverInspect, null);
  assert.deepEqual(state.archiveRows, []);
});
