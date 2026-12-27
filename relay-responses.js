"use strict";
// OpenAI Responses API (/v1/responses) path for non-Claude models.
//
// Gateway builds every relay request in Anthropic Messages form. This module converts that body to /v1/responses form
// and converts the Responses SSE stream back into Anthropic stream events, so the existing AnthropicStreamConverter keeps
// producing the Kiro events. Responses keeps the conversation prefix byte-stable (instructions + input items) and carries
// the model's encrypted reasoning between turns, which is what relays need for high prompt-cache hit rates on GPT.
//
// Encrypted reasoning travels in the Kiro history as the thinking block's signature, prefixed with SIG_PREFIX so it can
// never be confused with (or sent as) an Anthropic signature. A bounded in-memory map keyed by tool call id is the
// fallback when the signature does not come back.
const SIG_PREFIX = "oair1:";
const REASONING_PLACEHOLDER = "…";
const _reasoningByCall = new Map(); // call_id -> [{ encrypted_content }]
function rememberReasoning(callId, items) {
  if (!callId || !items.length) return;
  _reasoningByCall.set(callId, items);
  while (_reasoningByCall.size > 500) _reasoningByCall.delete(_reasoningByCall.keys().next().value);
}
function encodeSignature(items) {
  return SIG_PREFIX + Buffer.from(JSON.stringify(items.map((r) => r.encrypted_content)), "utf8").toString("base64");
}
function decodeSignature(sig) {
  if (typeof sig !== "string" || !sig.startsWith(SIG_PREFIX)) return null;
  try {
    const arr = JSON.parse(Buffer.from(sig.slice(SIG_PREFIX.length), "base64").toString("utf8"));
    if (!Array.isArray(arr)) return null;
    const items = arr.filter((s) => typeof s === "string" && s).map((s) => ({ encrypted_content: s }));
    return items.length ? items : null;
  } catch { return null; }
}
function isResponsesSignature(sig) {
  return typeof sig === "string" && sig.startsWith(SIG_PREFIX);
}
// Thinking blocks that carry Responses reasoning must never reach /v1/messages (Anthropic would reject the signature).
function stripResponsesThinking(body) {
  for (const m of body.messages || []) {
    if (m.role !== "assistant" || !Array.isArray(m.content)) continue;
    const kept = m.content.filter((b) => !(b && b.type === "thinking" && isResponsesSignature(b.signature)));
    if (kept.length === m.content.length) continue;
    m.content = kept.length ? kept : [{ type: "text", text: "(no content)" }];
  }
  return body;
}
function blockText(content) {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return content == null ? "" : String(content);
  return content
    .map((b) => (typeof b === "string" ? b : b && b.type === "text" ? b.text || "" : ""))
    .filter(Boolean)
    .join("\n");
}
const EFFORTS = new Set(["minimal", "low", "medium", "high"]);
function anthropicToResponses(body, opts = {}) {
  const out = { model: body.model, stream: true, store: false };
  const sys = blockText(body.system);
  if (sys) out.instructions = sys;
  if (body.max_tokens) out.max_output_tokens = body.max_tokens;
  if (!opts.lite) {
    const effort = body.output_config && body.output_config.effort;
    out.reasoning = { summary: "auto" };
    if (effort) out.reasoning.effort = EFFORTS.has(effort) ? effort : "high";
    out.include = ["reasoning.encrypted_content"];
  }
  if (opts.cacheKey) out.prompt_cache_key = opts.cacheKey;
  const input = [];
  for (const m of body.messages || []) {
    if (typeof m.content === "string") {
      if (m.role === "assistant") input.push({ type: "message", role: "assistant", content: [{ type: "output_text", text: m.content }] });
      else input.push({ role: "user", content: m.content });
      continue;
    }
    const blocks = Array.isArray(m.content) ? m.content : [];
    if (m.role === "assistant") {
      let reasoning = null;
      const text = [];
      const calls = [];
      for (const b of blocks) {
        if (b.type === "thinking") { const r = decodeSignature(b.signature); if (r) reasoning = r; }
        else if (b.type === "text" && b.text) text.push(b.text);
        else if (b.type === "tool_use") {
          calls.push({ type: "function_call", call_id: b.id, name: b.name, arguments: JSON.stringify(b.input == null ? {} : b.input) });
        }
      }
      if (!reasoning && calls.length) reasoning = _reasoningByCall.get(calls[0].call_id) || null;
      if (reasoning && !opts.lite) for (const r of reasoning) input.push({ type: "reasoning", summary: [], encrypted_content: r.encrypted_content });
      const t = text.join("\n");
      if (t && t !== "(no content)") input.push({ type: "message", role: "assistant", content: [{ type: "output_text", text: t }] });
      input.push(...calls);
      continue;
    }
    const parts = [];
    for (const b of blocks) {
      if (b.type === "tool_result") {
        input.push({ type: "function_call_output", call_id: b.tool_use_id, output: blockText(b.content) || "(empty)" });
      } else if (b.type === "text" && b.text) {
        parts.push({ type: "input_text", text: b.text });
      } else if (b.type === "image" && b.source && b.source.data) {
        const mt = b.source.media_type || "image/png";
        parts.push({ type: "input_image", image_url: "data:" + mt + ";base64," + b.source.data });
      }
    }
    if (parts.length) {
      const onlyText = parts.every((p) => p.type === "input_text");
      input.push({ role: "user", content: onlyText ? parts.map((p) => p.text).join("\n") : parts });
    }
  }
  out.input = input;
  if (Array.isArray(body.tools) && body.tools.length) {
    out.tools = body.tools.map((t) => ({
      type: "function",
      name: t.name,
      description: t.description || "",
      parameters: t.input_schema || { type: "object", properties: {} },
      strict: false,
    }));
  }
  return out;
}
// Turns Responses SSE lines into the Anthropic stream events AnthropicStreamConverter.handleEvent expects.
class ResponsesToAnthropicStream {
  constructor(convId, modelId) {
    this.convId = convId;
    this.modelId = modelId;
    this.started = false;
    this.open = null; // "text" | "thinking"
    this.index = 0;
    this.calls = new Map(); // item id / output_index -> { id, name, args, done }
    this.reasoning = []; // encrypted reasoning items of this response
    this.thinkingText = false;
    this.partCount = 0;
    this.usage = null;
    this.stop = "";
    this.finished = false;
  }
  processLine(line) {
    if (!line.startsWith("data:")) return [];
    const payload = line.slice(line.indexOf(":") + 1).trim();
    if (!payload || payload === "[DONE]") return payload === "[DONE]" ? this.finish() : [];
    let obj;
    try { obj = JSON.parse(payload); } catch { return []; }
    return this.handle(obj);
  }
  begin(out) {
    if (this.started) return;
    this.started = true;
    out.push({ type: "message_start", message: {} });
  }
  openBlock(kind, out) {
    if (this.open === kind) return;
    this.closeBlock(out);
    out.push({ type: "content_block_start", index: this.index, content_block: { type: kind } });
    this.open = kind;
    if (kind === "thinking") { this.thinkingText = false; this.partCount = 0; }
  }
  closeBlock(out) {
    if (!this.open) return;
    out.push({ type: "content_block_stop", index: this.index });
    this.index++;
    this.open = null;
  }
  text(kind, s, out) {
    if (!s) return;
    this.openBlock(kind, out);
    if (kind === "thinking") {
      this.thinkingText = true;
      out.push({ type: "content_block_delta", index: this.index, delta: { type: "thinking_delta", thinking: s } });
    } else {
      out.push({ type: "content_block_delta", index: this.index, delta: { type: "text_delta", text: s } });
    }
  }
  callKey(obj) {
    if (obj.item_id && this.calls.has(obj.item_id)) return obj.item_id;
    if (obj.item && obj.item.id && this.calls.has(obj.item.id)) return obj.item.id;
    return "#" + obj.output_index;
  }
  emitCall(c, out) {
    if (c.done) return;
    c.done = true;
    this.closeBlock(out);
    out.push({ type: "content_block_start", index: this.index, content_block: { type: "tool_use", id: c.id, name: c.name } });
    if (c.args) out.push({ type: "content_block_delta", index: this.index, delta: { type: "input_json_delta", partial_json: c.args } });
    out.push({ type: "content_block_stop", index: this.index });
    this.index++;
  }
  errorText(msg, out) {
    this.closeBlock(out);
    this.text("text", "❌ 上游错误：" + msg, out);
  }
  handle(obj) {
    const out = [];
    if (this.finished) return out;
    this.begin(out);
    const t = obj.type || "";
    if (t === "response.output_text.delta" || t === "response.refusal.delta") {
      this.text("text", obj.delta, out);
    } else if (t === "response.reasoning_summary_text.delta" || t === "response.reasoning_text.delta") {
      this.text("thinking", obj.delta, out);
    } else if (t === "response.reasoning_summary_part.added") {
      if (this.open === "thinking" && this.thinkingText && this.partCount++ >= 0) this.text("thinking", "\n\n", out);
    } else if (t === "response.output_item.added") {
      const it = obj.item || {};
      if (it.type === "function_call") {
        const key = it.id || "#" + obj.output_index;
        this.calls.set(key, { id: it.call_id || "call_" + Date.now().toString(36) + "_" + this.calls.size, name: it.name || "", args: it.arguments || "", done: false });
        if (key !== "#" + obj.output_index) this.calls.set("#" + obj.output_index, this.calls.get(key));
      } else if (it.type === "reasoning") {
        this.openBlock("thinking", out);
      }
    } else if (t === "response.function_call_arguments.delta") {
      const c = this.calls.get(this.callKey(obj));
      if (c && typeof obj.delta === "string") c.args += obj.delta;
    } else if (t === "response.function_call_arguments.done") {
      const c = this.calls.get(this.callKey(obj));
      if (c && typeof obj.arguments === "string") c.args = obj.arguments;
    } else if (t === "response.output_item.done") {
      const it = obj.item || {};
      if (it.type === "function_call") {
        const c = this.calls.get(this.callKey(obj)) || { id: it.call_id, name: it.name, args: "", done: false };
        if (it.call_id) c.id = it.call_id;
        if (it.name) c.name = it.name;
        if (typeof it.arguments === "string" && it.arguments) c.args = it.arguments;
        this.emitCall(c, out);
        rememberReasoning(c.id, this.reasoning.slice());
      } else if (it.type === "reasoning") {
        if (!this.thinkingText && Array.isArray(it.summary)) {
          this.text("thinking", it.summary.map((s) => (s && s.text) || "").filter(Boolean).join("\n\n"), out);
        }
        if (it.encrypted_content) {
          this.reasoning.push({ encrypted_content: it.encrypted_content });
          // Kiro keeps a thinking block only when it has text and a signature, so an empty summary gets a placeholder.
          if (!this.thinkingText) this.text("thinking", REASONING_PLACEHOLDER, out);
          out.push({ type: "content_block_delta", index: this.index, delta: { type: "signature_delta", signature: encodeSignature(this.reasoning) } });
        }
        if (this.open === "thinking") this.closeBlock(out);
      }
    } else if (t === "response.completed" || t === "response.incomplete") {
      const r = obj.response || {};
      if (r.usage) this.usage = r.usage;
      if (t === "response.incomplete") {
        const why = r.incomplete_details && r.incomplete_details.reason;
        this.stop = why === "max_output_tokens" ? "max_tokens" : "end_turn";
      }
      out.push(...this.finish());
    } else if (t === "response.failed") {
      const r = obj.response || {};
      if (r.usage) this.usage = r.usage;
      const e = r.error || {};
      this.errorText(e.message || e.code || JSON.stringify(r.error || r.status || "failed"), out);
      out.push(...this.finish());
    } else if (t === "error" || obj.error) {
      const e = obj.error || obj;
      this.errorText(e.message || e.code || JSON.stringify(e), out);
    }
    return out;
  }
  // Called on response.completed, [DONE], or when the upstream body ends.
  finish() {
    const out = [];
    if (this.finished) return out;
    this.finished = true;
    this.begin(out);
    this.closeBlock(out);
    const seen = new Set();
    for (const c of this.calls.values()) {
      if (seen.has(c)) continue;
      seen.add(c);
      this.emitCall(c, out);
    }
    let stop = this.stop || "end_turn";
    if (seen.size && stop === "end_turn") stop = "tool_use";
    const delta = { type: "message_delta", delta: { stop_reason: stop } };
    if (this.usage) {
      const input = Number(this.usage.input_tokens || 0);
      const cached = Number((this.usage.input_tokens_details && this.usage.input_tokens_details.cached_tokens) || 0);
      delta.usage = {
        input_tokens: Math.max(0, input - cached),
        cache_read_input_tokens: cached,
        output_tokens: Number(this.usage.output_tokens || 0),
      };
    }
    out.push(delta);
    out.push({ type: "message_stop" });
    return out;
  }
}
module.exports = {
  anthropicToResponses,
  ResponsesToAnthropicStream,
  stripResponsesThinking,
  isResponsesSignature,
  _test: { encodeSignature, decodeSignature, _reasoningByCall },
};
