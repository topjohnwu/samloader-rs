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

import assert from "node:assert/strict";
import { afterEach, describe, test } from "node:test";

import {
  clearOpfsStagingCache,
  ensureOpfsStorageQuota,
} from "../site/app/download.js";
import { state } from "../site/app/state.js";

const GiB = 1024 * 1024 * 1024;

afterEach(() => {
  state.opfsCache = null;
  state.lastDownloaded = null;
  state.isBusy = false;
  state.serverQuerying = false;
});

describe("ensureOpfsStorageQuota", () => {
  test("skips persist() when required bytes fit comfortably within available quota", async () => {
    let persistCalls = 0;
    const env = {
      navigator: {
        storage: {
          estimate: async () => ({ quota: 10 * GiB, usage: 0 }),
          persisted: async () => false,
          persist: async () => {
            persistCalls++;
            return true;
          },
        },
      },
    };
    await ensureOpfsStorageQuota(5 * GiB, { env });
    assert.equal(persistCalls, 0);
  });

  test("requests persistent storage and succeeds when quota expands", async () => {
    let isPersisted = false;
    let persistCalls = 0;
    const env = {
      navigator: {
        storage: {
          estimate: async () => ({
            quota: isPersisted ? 100 * GiB : 10 * GiB,
            usage: 0,
          }),
          persisted: async () => isPersisted,
          persist: async () => {
            persistCalls++;
            isPersisted = true;
            return true;
          },
        },
      },
    };
    await ensureOpfsStorageQuota(19 * GiB, { env });
    assert.equal(persistCalls, 1);
  });

  test("throws clear error when persist() is denied and quota is still insufficient", async () => {
    let persistCalls = 0;
    const env = {
      navigator: {
        storage: {
          estimate: async () => ({ quota: 10 * GiB, usage: 1 * GiB }),
          persisted: async () => false,
          persist: async () => {
            persistCalls++;
            return false;
          },
        },
      },
    };
    await assert.rejects(
      () => ensureOpfsStorageQuota(19 * GiB, { env }),
      /Allow persistent storage when prompted/
    );
    assert.equal(persistCalls, 1);
  });

  test("counts existing OPFS staging bytes as reusable when switching builds", async () => {
    state.opfsCache = { buildKey: "old:entries", totalBytes: 4 * GiB, files: [] };
    let persistCalls = 0;
    const env = {
      navigator: {
        storage: {
          estimate: async () => ({ quota: 10 * GiB, usage: 4 * GiB }),
          persisted: async () => false,
          persist: async () => {
            persistCalls++;
            return false;
          },
        },
      },
    };
    // 6 GiB free + 4 GiB cleared on build switch = 10 GiB >= 9 GiB + 64 MiB headroom
    await ensureOpfsStorageQuota(9 * GiB, {
      buildKey: "new:entries",
      entryNames: ["AP.tar.md5"],
      env,
    });
    assert.equal(persistCalls, 0);
  });

  test("only counts overlapping files as reusable for same-build entry selections", async () => {
    state.opfsCache = {
      buildKey: "same:entries",
      totalBytes: 8 * GiB,
      files: [{ name: "AP.tar.md5", component: "ap", size: 8 * GiB }],
    };
    let persistCalls = 0;
    const env = {
      navigator: {
        storage: {
          estimate: async () => ({ quota: 10 * GiB, usage: 8 * GiB }),
          persisted: async () => false,
          persist: async () => {
            persistCalls++;
            return false;
          },
        },
      },
    };
    // Requesting CP+CSC (4 GiB) while AP (8 GiB) stays in OPFS -> only 2 GiB free
    await assert.rejects(
      () =>
        ensureOpfsStorageQuota(4 * GiB, {
          buildKey: "same:entries",
          entryNames: ["CP.tar.md5", "CSC.tar.md5"],
          env,
        }),
      /Insufficient browser storage quota/
    );
    assert.equal(persistCalls, 1);

    // Requesting AP again reuses the cached 8 GiB -> 10 GiB available >= 8 GiB + 64 MiB
    await ensureOpfsStorageQuota(8 * GiB, {
      buildKey: "same:entries",
      entryNames: ["AP.tar.md5"],
      env,
    });
    assert.equal(persistCalls, 1);
  });

  test("clamps reusable OPFS bytes so available never exceeds total quota", async () => {
    state.opfsCache = { buildKey: "old:entries", totalBytes: 6 * GiB, files: [] };
    let persistCalls = 0;
    const env = {
      navigator: {
        storage: {
          // Browser under-reports usage (0) despite stale 6 GiB opfsCache totalBytes.
          estimate: async () => ({ quota: 10 * GiB, usage: 0 }),
          persisted: async () => true,
          persist: async () => {
            persistCalls++;
            return true;
          },
        },
      },
    };
    await assert.rejects(
      () => ensureOpfsStorageQuota(12 * GiB, { buildKey: "new:entries", env }),
      /Insufficient browser storage quota/
    );
    assert.equal(persistCalls, 0);
  });

  test("does not re-request persist() or prompt hint when storage is already persisted", async () => {
    let persistCalls = 0;
    const env = {
      navigator: {
        storage: {
          estimate: async () => ({ quota: 10 * GiB, usage: 2 * GiB }),
          persisted: async () => true,
          persist: async () => {
            persistCalls++;
            return true;
          },
        },
      },
    };
    await assert.rejects(
      () => ensureOpfsStorageQuota(15 * GiB, { env }),
      (err) =>
        /Insufficient browser storage quota/.test(err.message) &&
        !/when prompted/.test(err.message)
    );
    assert.equal(persistCalls, 0);
  });

  test("tolerates estimate() and persist() rejections gracefully", async () => {
    const estimateRejects = {
      navigator: {
        storage: {
          estimate: async () => {
            throw new Error("SecurityError");
          },
        },
      },
    };
    await ensureOpfsStorageQuota(19 * GiB, { env: estimateRejects });

    const persistRejects = {
      navigator: {
        storage: {
          estimate: async () => ({ quota: 10 * GiB, usage: 0 }),
          persisted: async () => false,
          persist: async () => {
            throw new Error("NotAllowedError");
          },
        },
      },
    };
    await assert.rejects(
      () => ensureOpfsStorageQuota(19 * GiB, { env: persistRejects }),
      /Insufficient browser storage quota/
    );
  });
});

describe("clearOpfsStagingCache", () => {
  test("clears state.lastDownloaded only when kind is opfs", async () => {
    state.lastDownloaded = { kind: "opfs", buildKey: "abc:entries", files: [] };
    await clearOpfsStagingCache();
    assert.equal(state.lastDownloaded, null);

    const dirLast = { kind: "directory", dirHandle: { name: "fw" }, files: [] };
    state.lastDownloaded = dirLast;
    await clearOpfsStagingCache();
    assert.equal(state.lastDownloaded, dirLast);
  });
});
