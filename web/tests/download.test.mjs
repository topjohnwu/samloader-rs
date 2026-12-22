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
import { createProgressThrottler } from "../site/app/format.js";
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

describe("createProgressThrottler", () => {
  function createFakeClock() {
    let nowMs = 0;
    let nextId = 1;
    const timers = new Map();
    return {
      now: () => nowMs,
      setTimer: (fn, delay) => {
        const id = nextId++;
        timers.set(id, { fn, runAt: nowMs + delay });
        return id;
      },
      clearTimer: (id) => {
        timers.delete(id);
      },
      advanceTo(targetMs) {
        nowMs = targetMs;
        while (true) {
          let dueId = null;
          let dueAt = Infinity;
          for (const [id, entry] of timers.entries()) {
            if (entry.runAt <= nowMs && entry.runAt < dueAt) {
              dueId = id;
              dueAt = entry.runAt;
            }
          }
          if (dueId === null) break;
          const entry = timers.get(dueId);
          timers.delete(dueId);
          entry.fn();
        }
      },
      pendingCount: () => timers.size,
    };
  }

  test("emits immediately on first update, throttles bursts to 1 s, and flushes latest trailing update", () => {
    const clock = createFakeClock();
    const emitted = [];
    const throttler = createProgressThrottler({
      intervalMs: 1000,
      now: clock.now,
      setTimer: clock.setTimer,
      clearTimer: clock.clearTimer,
      onUpdate: (val, t) => emitted.push({ val, t }),
    });

    throttler.push("p0");
    assert.deepEqual(emitted, [{ val: "p0", t: 0 }]);

    clock.advanceTo(250);
    throttler.push("p250");
    clock.advanceTo(500);
    throttler.push("p500");
    clock.advanceTo(750);
    throttler.push("p750");
    assert.equal(emitted.length, 1);
    assert.equal(clock.pendingCount(), 1);

    clock.advanceTo(1000);
    assert.deepEqual(emitted, [
      { val: "p0", t: 0 },
      { val: "p750", t: 1000 },
    ]);
    assert.equal(clock.pendingCount(), 0);

    // After >1 s idle, the next event emits immediately without waiting
    clock.advanceTo(2400);
    throttler.push("p2400");
    assert.deepEqual(emitted, [
      { val: "p0", t: 0 },
      { val: "p750", t: 1000 },
      { val: "p2400", t: 2400 },
    ]);
  });

  test("supports immediate file-transition emits and cancels pending flushes cleanly", () => {
    const clock = createFakeClock();
    const emitted = [];
    const throttler = createProgressThrottler({
      intervalMs: 1000,
      now: clock.now,
      setTimer: clock.setTimer,
      clearTimer: clock.clearTimer,
      onUpdate: (val, t) => emitted.push({ val, t }),
    });

    throttler.push("file1-start");
    clock.advanceTo(300);
    throttler.push("file1-mid");
    assert.equal(clock.pendingCount(), 1);

    // File 1 finishes -> cancel drops buffered file1-mid so it never fires late
    clock.advanceTo(450);
    throttler.cancel();
    assert.equal(clock.pendingCount(), 0);

    // File 2 starts immediately despite <1 s elapsed since file1-start
    clock.advanceTo(460);
    throttler.push("file2-start", { immediate: true });
    assert.deepEqual(emitted, [
      { val: "file1-start", t: 0 },
      { val: "file2-start", t: 460 },
    ]);

    // Subsequent file2 progress waits until 460 + 1000 = 1460
    clock.advanceTo(900);
    throttler.push("file2-mid");
    clock.advanceTo(1200);
    assert.equal(emitted.length, 2);
    clock.advanceTo(1460);
    assert.deepEqual(emitted, [
      { val: "file1-start", t: 0 },
      { val: "file2-start", t: 460 },
      { val: "file2-mid", t: 1460 },
    ]);
  });

  test("replaces an armed trailing timer on exact-interval push, resets cleanly, and handles clock jump", () => {
    let nowMs = 0;
    let nextId = 1;
    const timers = new Map();
    const emitted = [];
    const throttler = createProgressThrottler({
      intervalMs: 1000,
      now: () => nowMs,
      setTimer: (fn, delay) => {
        const id = nextId++;
        timers.set(id, { fn, runAt: nowMs + delay });
        return id;
      },
      clearTimer: (id) => timers.delete(id),
      onUpdate: (val, t) => emitted.push({ val, t }),
    });

    throttler.push("p0");
    nowMs = 400;
    throttler.push("p400");
    assert.equal(timers.size, 1);

    // Push arrives at t=1000 before the armed timer fires -> emits p1000 and cancels old timer
    nowMs = 1000;
    throttler.push("p1000");
    assert.equal(timers.size, 0);
    assert.deepEqual(emitted, [
      { val: "p0", t: 0 },
      { val: "p1000", t: 1000 },
    ]);

    // reset() clears lastEmitMs so a push 200 ms later emits immediately
    throttler.reset();
    nowMs = 1200;
    throttler.push("after-reset");
    assert.deepEqual(emitted[2], { val: "after-reset", t: 1200 });

    // Non-monotonic clock (nowMs < lastEmitMs) recovers and emits immediately
    nowMs = 500;
    throttler.push("clock-back");
    assert.deepEqual(emitted[3], { val: "clock-back", t: 500 });
  });

  test("steadyTick refreshes once per interval during stalls and stops on cancel", () => {
    const clock = createFakeClock();
    const emitted = [];
    const throttler = createProgressThrottler({
      intervalMs: 1000,
      steadyTick: true,
      now: clock.now,
      setTimer: clock.setTimer,
      clearTimer: clock.clearTimer,
      onUpdate: (val, t) => emitted.push({ val, t }),
    });

    throttler.push("p0");
    assert.deepEqual(emitted, [{ val: "p0", t: 0 }]);
    assert.equal(clock.pendingCount(), 1);

    // Advance 3 s with no new pushes -> fires steady ticks at 1000, 2000, 3000
    clock.advanceTo(1000);
    clock.advanceTo(2000);
    clock.advanceTo(3000);
    assert.deepEqual(emitted, [
      { val: "p0", t: 0 },
      { val: "p0", t: 1000 },
      { val: "p0", t: 2000 },
      { val: "p0", t: 3000 },
    ]);
    assert.equal(clock.pendingCount(), 1);

    // cancel() stops steady ticks completely
    throttler.cancel();
    assert.equal(clock.pendingCount(), 0);
    clock.advanceTo(6000);
    assert.equal(emitted.length, 4);
  });
});
