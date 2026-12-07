"use strict";

const fs = require("fs");
const os = require("os");
const path = require("path");
const { randomUUID, createHash } = require("crypto");
const { execFileSync } = require("child_process");

const DEFAULTS = Object.freeze({ baseUrl: "", apiKey: "", maxTokens: 32000, thinking: "auto",
  thinkingBudget: 8192, effortMode: "auto", effortBudgets: {}, modelMapping: {},
  interceptIntentClassifier: true, promptCaching: "auto" });

function relayUrl(value) {
  const text = String(value || "").trim().replace(/\/+$/, "");
  if (!text) return "";
  try {
    const u = new URL(text);
    if (!/^https?:\/\//i.test(text) || !u.hostname || u.username || u.password || /[?#]/.test(text)) throw new Error();
    return text;
  } catch { throw new Error("Enter an HTTP(S) relay URL without user info, query or fragment."); }
}

function hostDirectory() {
  let machine = "";
  if (process.platform === "linux") {
    try { machine = fs.readFileSync("/etc/machine-id", "utf8").trim(); } catch {}
  }
  const suffix = createHash("sha256").update([process.platform, os.hostname(), machine].join(":" )).digest("hex").slice(0, 20);
  return path.join(os.homedir(), ".kiro-gateway-relay-" + suffix);
}

function assertPrivate(stat, directory) {
  if (typeof process.getuid !== "function" || stat.uid !== process.getuid() || (stat.mode & 0o077) ||
      (directory ? !stat.isDirectory() : !stat.isFile() || stat.nlink !== 1)) {
    throw new Error("Relay storage is not an owner-only POSIX directory or file.");
  }
}

function assertNoMacAcl(file) {
  if (process.platform === "darwin" && execFileSync("/bin/ls", ["-lde", file], { encoding: "utf8" }).trimEnd().includes("\n")) {
    throw new Error("Relay storage must not have a macOS access control list.");
  }
}

function createStore(dir = hostDirectory()) {
  const file = path.join(dir, "relay.json");
  const lock = path.join(dir, "write.lock");
  function checkDir(create) {
    if (typeof process.getuid !== "function" || !fs.constants.O_NOFOLLOW) throw new Error("Private relay storage is unavailable on this host.");
    if (create) {
      try { fs.mkdirSync(dir, { mode: 0o700 }); } catch (e) { if (e.code !== "EEXIST") throw e; }
    }
    assertPrivate(fs.lstatSync(dir), true);
    assertNoMacAcl(dir);
  }
  function read() {
    try { checkDir(false); } catch (e) { if (e.code === "ENOENT") return null; throw e; }
    let fd;
    try {
      fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
    } catch (e) { if (e.code === "ENOENT") return null; throw e; }
    try {
      assertPrivate(fs.fstatSync(fd), false);
      assertNoMacAcl(file);
      let state;
      try { state = JSON.parse(fs.readFileSync(fd, "utf8")); } catch { throw new Error("Cannot read host relay settings."); }
      if (state?.version !== 1 || typeof state.revision !== "string" || !state.prefs || !Array.isArray(state.presets)) {
        throw new Error("Unrecognized host relay settings.");
      }
      return state;
    } finally { fs.closeSync(fd); }
  }
  function update(expected, initial, mutate) {
    checkDir(true);
    try { fs.mkdirSync(lock, { mode: 0o700 }); }
    catch (e) {
      if (e.code === "EEXIST") throw new Error("Host relay storage is locked by another write. Retry; after a crashed writer, remove only the empty write.lock directory once no save is running.");
      throw e;
    }
    const tmp = path.join(dir, "relay-" + randomUUID() + ".tmp");
    let created = false;
    try {
      const current = read();
      if ((current?.revision ?? null) !== expected) throw new Error("Host relay settings changed in another window. Revert your draft and retry.");
      const next = { ...mutate(current || initial), version: 1, revision: randomUUID() };
      const fd = fs.openSync(tmp, "wx", 0o600);
      created = true;
      try {
        assertPrivate(fs.fstatSync(fd), false);
        assertNoMacAcl(tmp);
        fs.writeFileSync(fd, JSON.stringify(next));
        fs.fsyncSync(fd);
      } finally { fs.closeSync(fd); }
      fs.renameSync(tmp, file);
      created = false;
      return next;
    } finally {
      try { if (created) fs.unlinkSync(tmp); } finally { fs.rmdirSync(lock); }
    }
  }
  return { read, update };
}

function patchPrefs(previous, patch) {
  const next = { ...previous };
  for (const field of Object.keys(DEFAULTS)) {
    if (!Object.hasOwn(patch, field)) continue;
    const v = patch[field];
    if (field === "baseUrl") next.baseUrl = relayUrl(v);
    else if (field === "apiKey") next.apiKey = String(v || "").trim();
    else if (field === "maxTokens" || field === "thinkingBudget") next[field] = Number(v) || 0;
    else if (field === "interceptIntentClassifier") next[field] = !!v;
    else if (typeof v === typeof DEFAULTS[field] && v !== null && !Array.isArray(v)) next[field] = v;
  }
  // A blank input preserves a saved key only for the same origin.
  if (!next.baseUrl || (!Object.hasOwn(patch, "apiKey") && next.baseUrl !== previous.baseUrl &&
      (!previous.baseUrl || new URL(next.baseUrl).origin !== new URL(previous.baseUrl).origin))) next.apiKey = "";
  return next;
}

module.exports = { DEFAULTS, createStore, patchPrefs, relayUrl };
