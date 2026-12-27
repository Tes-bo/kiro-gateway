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

// --- Presets ----------------------------------------------------------------
// Every URL+key pair that is saved or applied as the active relay is kept as a preset. A preset is identified by
// its normalized URL plus its exact (trimmed) key, so the same URL with another key is a separate preset.
const PRESET_NAME_MAX = 80;

function presetUrlKey(baseUrl) {
  const text = String(baseUrl || "").trim().replace(/\/+$/, "");
  if (!text) return "";
  try {
    const u = new URL(text);
    return (u.protocol + "//" + u.host + u.pathname).replace(/\/+$/, "");
  } catch { return text; }
}

// A non-secret hint for the UI: scheme, host and path only (never user info, query, fragment or the key).
function presetHint(baseUrl) {
  try {
    const u = new URL(String(baseUrl || "").trim());
    if (!/^https?:$/.test(u.protocol)) return "";
    return (u.protocol + "//" + u.host + u.pathname).replace(/\/+$/, "").slice(0, 200);
  } catch { return ""; }
}

function uniquePresetName(base, presets, exceptId) {
  const root = String(base || "").trim() || "Relay";
  const taken = new Set(presets.filter((p) => p.id !== exceptId).map((p) => p.name));
  for (let n = 1; ; n++) {
    const suffix = n === 1 ? "" : " (" + n + ")";
    const name = root.slice(0, PRESET_NAME_MAX - suffix.length).trimEnd() + suffix;
    if (!taken.has(name)) return name;
  }
}

function defaultPresetName(baseUrl, presets) {
  let host = "";
  try { host = new URL(String(baseUrl || "").trim()).host; } catch {}
  return uniquePresetName(host, presets);
}

function findPreset(presets, baseUrl, apiKey) {
  const url = presetUrlKey(baseUrl);
  const key = String(apiKey || "").trim();
  if (!url || !key) return null;
  return (presets || []).find((p) => presetUrlKey(p.baseUrl) === url && String(p.apiKey || "").trim() === key) || null;
}

// Returns state with the URL+key pair stored as a preset and marked selected. An existing match is reused (and
// renamed only when an explicit name is given). Without both a URL and a key, state is returned unchanged.
function upsertPreset(state, baseUrl, apiKey, name) {
  const url = String(baseUrl || "").trim();
  const key = String(apiKey || "").trim();
  if (!url || !key) return state;
  const presets = Array.isArray(state.presets) ? state.presets : [];
  const wanted = String(name || "").trim();
  const found = findPreset(presets, url, key);
  if (found) {
    const renamed = wanted && wanted !== found.name ?
      presets.map((p) => p.id === found.id ? { ...p, name: wanted.slice(0, PRESET_NAME_MAX) } : p) : presets;
    return { ...state, presets: renamed, selected: found.id };
  }
  // name is the key's label inside its relay site; empty shows as "Key N".
  const preset = { id: randomUUID(), name: wanted.slice(0, PRESET_NAME_MAX), baseUrl: url, apiKey: key };
  return { ...state, presets: [...presets, preset], selected: preset.id };
}

// One-time migration: keep the active host URL+key as a preset if no preset holds it. Older overwritten pairs
// were never stored and cannot be recovered. The flag makes it run once, so a later delete is not undone.
function backfillPresets(state) {
  let next = { ...state, presetsBackfilled: true };
  if (!state.legacy && state.prefs && state.prefs.baseUrl && state.prefs.apiKey &&
      !findPreset(state.presets, state.prefs.baseUrl, state.prefs.apiKey)) {
    next = upsertPreset(next, state.prefs.baseUrl, state.prefs.apiKey);
  }
  return next;
}

// What the webview may see: never baseUrl with secrets, never apiKey.

// --- Relay sites ------------------------------------------------------------
// Saved keys are grouped by their normalized URL into one "site" each, so one relay with several keys (for
// example one key per group) is managed together. A site's id is its normalized URL; its display name lives in
// state.siteNames. Each key keeps its own label (preset.name) and API format.
function siteHost(baseUrl) {
  try { return new URL(String(baseUrl || "").trim()).host; } catch { return ""; }
}
// Names generated by 2.0.13–2.0.15 ("host" or "host (2)") are not real labels; show them as "Key N".
function isGeneratedName(name, baseUrl) {
  const n = String(name || "").trim();
  if (!n) return true;
  const host = siteHost(baseUrl);
  return !!host && (n === host || new RegExp("^" + host.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + " \\(\\d+\\)$").test(n));
}
function siteBaseUrl(state, siteId) {
  const p = (state.presets || []).find((x) => presetUrlKey(x.baseUrl) === siteId);
  return p ? p.baseUrl : "";
}
function cleanName(value) {
  const n = String(value || "").trim();
  if (n.length > PRESET_NAME_MAX) throw new Error("名称最多 " + PRESET_NAME_MAX + " 个字符");
  return n;
}
function setSiteName(state, siteId, name) {
  const names = { ...(state.siteNames && typeof state.siteNames === "object" ? state.siteNames : {}) };
  const n = cleanName(name);
  if (n) names[siteId] = n; else delete names[siteId];
  return { ...state, siteNames: names };
}
// Only the last 4 characters of a key, so two keys of one relay can be told apart and matched to the relay's
// own console. Short keys show nothing.
function keyTail(apiKey) {
  const k = String(apiKey || "").trim();
  return k.length >= 16 ? k.slice(-4) : "";
}
function normalApi(value) {
  return value === "chat" || value === "messages" || value === "responses" ? value : "";
}
// What the webview may see: names, a URL hint, the key tail, flags. Never the key or a URL with secrets.
function publicSites(state) {
  if (!state || !Array.isArray(state.presets)) return [];
  const names = state.siteNames && typeof state.siteNames === "object" ? state.siteNames : {};
  const sites = new Map();
  for (const p of state.presets) {
    const id = presetUrlKey(p.baseUrl);
    if (!id) continue;
    let site = sites.get(id);
    if (!site) {
      site = { id, name: String(names[id] || "").trim() || siteHost(p.baseUrl) || id, custom: !!String(names[id] || "").trim(),
        hint: presetHint(p.baseUrl), active: false, keys: [] };
      sites.set(id, site);
    }
    const active = !state.legacy && p.id === state.selected;
    const label = isGeneratedName(p.name, p.baseUrl) ? "" : String(p.name).trim();
    const api = normalApi(p.api);
    site.keys.push({ id: String(p.id), label: label || "Key " + (site.keys.length + 1), customLabel: label,
      tail: keyTail(p.apiKey), active, api, learned: (p.learnedApi === "chat" || p.learnedApi === "responses" ? p.learnedApi : ""),
      format: api || (p.learnedApi === "chat" || p.learnedApi === "responses" ? p.learnedApi : "") || "messages" });
    if (active) site.active = true;
  }
  return [...sites.values()];
}
// Adds a key to an existing site (same URL). An identical key already saved there is reused and relabelled.
function addSiteKey(state, siteId, apiKey, label) {
  const url = siteBaseUrl(state, siteId);
  if (!url) throw new Error("该中转站已不存在");
  return addKeyAt(state, url, apiKey, label);
}
function addKeyAt(state, baseUrl, apiKey, label) {
  const key = String(apiKey || "").trim();
  if (!key) throw new Error("请填写密钥");
  const name = cleanName(label);
  const presets = Array.isArray(state.presets) ? state.presets : [];
  const found = findPreset(presets, baseUrl, key);
  if (found) {
    return { state: name ? { ...state, presets: presets.map((p) => p.id === found.id ? { ...p, name } : p) } : state, id: found.id };
  }
  const preset = { id: randomUUID(), name, baseUrl: String(baseUrl).trim(), apiKey: key };
  return { state: { ...state, presets: [...presets, preset] }, id: preset.id };
}
function removeSite(state, siteId) {
  const presets = (state.presets || []).filter((p) => presetUrlKey(p.baseUrl) !== siteId);
  if (presets.length === (state.presets || []).length) throw new Error("该中转站已不存在");
  const removed = !presets.some((p) => p.id === state.selected);
  const next = setSiteName({ ...state, presets }, siteId, "");
  return removed ? { ...next, selected: null } : next;
}
// Updates one key's label and API format. learnedApi is cleared when the user picks a format by hand.
function updateKey(state, id, patch) {
  if (!(state.presets || []).some((p) => p.id === id)) throw new Error("该 Key 已不存在");
  return { ...state, presets: state.presets.map((p) => {
    if (p.id !== id) return p;
    const next = { ...p };
    if (Object.hasOwn(patch, "name")) next.name = cleanName(patch.name);
    if (Object.hasOwn(patch, "api")) {
      const api = normalApi(patch.api);
      if (api) next.api = api; else delete next.api;
      if (api !== normalApi(p.api)) delete next.learnedApi;
    }
    if (Object.hasOwn(patch, "learnedApi")) {
      if (patch.learnedApi === "chat" || patch.learnedApi === "responses") next.learnedApi = patch.learnedApi; else delete next.learnedApi;
    }
    return next;
  }) };
}
// The saved entry behind the active URL+key, if any (the format choice lives there).
function activePreset(state) {
  if (!state || state.legacy || !state.prefs) return null;
  const sel = (state.presets || []).find((p) => p.id === state.selected);
  if (sel && presetUrlKey(sel.baseUrl) === presetUrlKey(state.prefs.baseUrl) && String(sel.apiKey || "").trim() === String(state.prefs.apiKey || "").trim()) return sel;
  return findPreset(state.presets, state.prefs.baseUrl, state.prefs.apiKey);
}
module.exports = { DEFAULTS, createStore, patchPrefs, relayUrl, PRESET_NAME_MAX, presetUrlKey, presetHint,
  defaultPresetName, findPreset, upsertPreset, backfillPresets,
  publicSites, addSiteKey, addKeyAt, removeSite, updateKey, setSiteName, activePreset, isGeneratedName };
