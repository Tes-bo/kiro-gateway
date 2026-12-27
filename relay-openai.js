"use strict";
// OpenAI Chat Completions fallback for relays whose key group refuses /v1/messages
// ("This group does not allow /v1/messages dispatch").
//
// Gateway builds every relay request in Anthropic Messages form. This module converts that
// body to /v1/chat/completions form, and converts the OpenAI SSE stream back into Anthropic
// stream events, so the existing AnthropicStreamConverter keeps producing the Kiro events.

// The relay refused the Messages endpoint for this key or group, not the request itself.
// The same check is used for /v1/chat/completions, so a remembered OpenAI-only key that later loses that endpoint
// goes back to probing /v1/messages.
function endpointDenied(status, text) {
  if (status < 400 || status >= 500) return false;
  const t = String(text || "");
  if (/does not allow\s+\S*\/?v1\/(messages|chat\/completions|responses)|\bdispatch\b/i.test(t)) return true;
  // Some relays answer an unsupported endpoint with a plain 404/405.
  if ((status === 404 || status === 405) && !/model/i.test(t)) return true;
  return false;
}
const messagesDispatchDenied = endpointDenied;

function blockText(content) {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return content == null ? "" : String(content);
  return content
    .map((b) => (typeof b === "string" ? b : b && b.type === "text" ? b.text || "" : ""))
    .filter(Boolean)
    .join("\n");
}

const OPENAI_EFFORTS = new Set(["minimal", "low", "medium", "high"]);

function anthropicToOpenAI(body, opts = {}) {
  const out = { model: body.model, stream: true, stream_options: { include_usage: true } };
  if (body.max_tokens) {
    if (opts.maxCompletionTokens) out.max_completion_tokens = body.max_tokens;
    else out.max_tokens = body.max_tokens;
  }
  const effort = body.output_config && body.output_config.effort;
  if (effort) out.reasoning_effort = OPENAI_EFFORTS.has(effort) ? effort : "high";

  const messages = [];
  const sys = blockText(body.system);
  if (sys) messages.push({ role: "system", content: sys });

  for (const m of body.messages || []) {
    if (typeof m.content === "string") {
      messages.push({ role: m.role, content: m.content });
      continue;
    }
    const blocks = Array.isArray(m.content) ? m.content : [];
    if (m.role === "assistant") {
      const text = [];
      const toolCalls = [];
      for (const b of blocks) {
        if (b.type === "text" && b.text) text.push(b.text);
        else if (b.type === "tool_use") {
          toolCalls.push({
            id: b.id,
            type: "function",
            function: { name: b.name, arguments: JSON.stringify(b.input == null ? {} : b.input) },
          });
        }
        // Thinking blocks carry Anthropic signatures; Chat Completions has no place for them.
      }
      const msg = { role: "assistant", content: text.length ? text.join("\n") : null };
      if (toolCalls.length) msg.tool_calls = toolCalls;
      if (msg.content === null && !toolCalls.length) msg.content = "(no content)";
      messages.push(msg);
      continue;
    }
    // User turn: tool results become role "tool" messages, which must directly follow the assistant tool_calls.
    const parts = [];
    for (const b of blocks) {
      if (b.type === "tool_result") {
        messages.push({ role: "tool", tool_call_id: b.tool_use_id, content: blockText(b.content) || "(empty)" });
      } else if (b.type === "text" && b.text) {
        parts.push({ type: "text", text: b.text });
      } else if (b.type === "image" && b.source && b.source.data) {
        const mt = b.source.media_type || "image/png";
        parts.push({ type: "image_url", image_url: { url: "data:" + mt + ";base64," + b.source.data } });
      }
    }
    if (parts.length) {
      const onlyText = parts.every((p) => p.type === "text");
      messages.push({ role: "user", content: onlyText ? parts.map((p) => p.text).join("\n") : parts });
    }
  }
  out.messages = messages;

  if (Array.isArray(body.tools) && body.tools.length) {
    out.tools = body.tools.map((t) => ({
      type: "function",
      function: { name: t.name, description: t.description || "", parameters: t.input_schema || { type: "object", properties: {} } },
    }));
  }
  return out;
}

const STOP_MAP = { stop: "end_turn", length: "max_tokens", tool_calls: "tool_use", function_call: "tool_use", content_filter: "end_turn" };

// Turns OpenAI SSE lines into the Anthropic stream events AnthropicStreamConverter.handleEvent expects.
class OpenAIToAnthropicStream {
  constructor(convId, modelId) {
    this.convId = convId;
    this.modelId = modelId;
    this.started = false;
    this.open = null; // "text" | "thinking"
    this.index = 0;
    this.tools = new Map(); // tool_calls index -> { id, name, args }
    this.finishReason = "";
    this.usage = null;
    this.finished = false;
  }

  processLine(line) {
    if (!line.startsWith("data:")) return [];
    const payload = line.slice(line.indexOf(":") + 1).trim();
    if (!payload) return [];
    if (payload === "[DONE]") return this.finish();
    let obj;
    try { obj = JSON.parse(payload); } catch { return []; }
    return this.handleChunk(obj);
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
  }

  closeBlock(out) {
    if (!this.open) return;
    out.push({ type: "content_block_stop", index: this.index });
    this.index++;
    this.open = null;
  }

  handleChunk(obj) {
    const out = [];
    if (this.finished) return out;
    this.begin(out);
    if (obj.error) {
      const msg = obj.error.message || JSON.stringify(obj.error);
      this.openBlock("text", out);
      out.push({ type: "content_block_delta", index: this.index, delta: { type: "text_delta", text: "❌ 上游错误：" + msg } });
      return out;
    }
    if (obj.usage) this.usage = obj.usage;
    for (const ch of obj.choices || []) {
      const d = ch.delta || ch.message || {};
      const reasoning = d.reasoning_content || d.reasoning;
      if (typeof reasoning === "string" && reasoning) {
        this.openBlock("thinking", out);
        out.push({ type: "content_block_delta", index: this.index, delta: { type: "thinking_delta", thinking: reasoning } });
      }
      if (typeof d.content === "string" && d.content) {
        this.openBlock("text", out);
        out.push({ type: "content_block_delta", index: this.index, delta: { type: "text_delta", text: d.content } });
      }
      for (const tc of d.tool_calls || []) {
        const key = Number.isInteger(tc.index) ? tc.index : this.tools.size;
        let t = this.tools.get(key);
        if (!t) { t = { id: "", name: "", args: "" }; this.tools.set(key, t); }
        if (tc.id) t.id = tc.id;
        if (tc.function && tc.function.name) t.name += tc.function.name;
        if (tc.function && typeof tc.function.arguments === "string") t.args += tc.function.arguments;
      }
      if (ch.finish_reason) this.finishReason = ch.finish_reason;
    }
    return out;
  }

  // Called on [DONE] or when the upstream body ends. Usage often arrives in a chunk after finish_reason, so stop is sent here.
  finish() {
    const out = [];
    if (this.finished) return out;
    this.finished = true;
    this.begin(out);
    this.closeBlock(out);
    let n = 0;
    for (const t of this.tools.values()) {
      const id = t.id || "call_" + Date.now().toString(36) + "_" + n++;
      out.push({ type: "content_block_start", index: this.index, content_block: { type: "tool_use", id, name: t.name } });
      if (t.args) out.push({ type: "content_block_delta", index: this.index, delta: { type: "input_json_delta", partial_json: t.args } });
      out.push({ type: "content_block_stop", index: this.index });
      this.index++;
    }
    let stop = STOP_MAP[this.finishReason] || (this.finishReason ? "end_turn" : "");
    if (this.tools.size && (!stop || stop === "end_turn")) stop = "tool_use";
    const delta = { type: "message_delta", delta: { stop_reason: stop || "end_turn" } };
    if (this.usage) {
      const prompt = Number(this.usage.prompt_tokens || this.usage.input_tokens || 0);
      const cached = Number((this.usage.prompt_tokens_details && this.usage.prompt_tokens_details.cached_tokens) || 0);
      delta.usage = {
        input_tokens: Math.max(0, prompt - cached),
        cache_read_input_tokens: cached,
        output_tokens: Number(this.usage.completion_tokens || this.usage.output_tokens || 0),
      };
    }
    out.push(delta);
    out.push({ type: "message_stop" });
    return out;
  }
}

module.exports = { endpointDenied, messagesDispatchDenied, anthropicToOpenAI, OpenAIToAnthropicStream };
