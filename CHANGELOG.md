# Changelog
## 2.0.17 — 2026-12-27
Each relay key can now be set by hand to OpenAI `/responses`. Gateway converts the request to the Responses format (system prompt as `instructions`, messages, images, tool calls and tool results as input items, tools, reasoning effort) and converts the streamed reply back, including reasoning summaries, tool calls and cached-token usage. When the relay returns encrypted reasoning, it is kept with the thinking block and sent back on the next turn; it is never sent to `/v1/messages`. Auto mode does not try Responses: tests on two GPT relays showed no cache gain over Chat, and on one of them Responses missed the cache on every turn of a growing conversation while Chat hit about 99%. In Auto mode, non-Claude models now go to `/v1/chat/completions` first and fall back to `/v1/messages`; Claude models still go to `/v1/messages` first.
Requests on `/v1/chat/completions` now carry `prompt_cache_key` (the conversation id), so one conversation stays on the same upstream cache. A relay that rejects the field gets the request again without it, and the field is left out for that key from then on. Each relay reply logs a `[缓存]` line with input, cached and output tokens and the hit rate.
## 2.0.16 — 2026-12-27
Relays whose group refuses `/v1/messages` (for example `This group does not allow /v1/messages dispatch`) now work. Gateway converts the request to OpenAI format and retries on `/v1/chat/completions`, converts the streamed reply back, and remembers the format on that saved key, so only the first request probes. If `/v1/chat/completions` is later refused too, it probes `/v1/messages` again. Each key can also be set by hand to Auto, Anthropic `/messages` or OpenAI `/chat/completions`. The relay form replaces the preset dropdown with a saved-relay manager: keys with the same URL are grouped under one relay, relays and keys can be renamed, keys can be added to a relay, switched, deleted or have their format changed, and a whole relay can be deleted. The panel sees names, a URL hint and the last 4 characters of each key, never the key.
A relay that refuses a key for account reasons (for example `HTTP 403 {"code":"INSUFFICIENT_BALANCE"}`, quota used up, key expired or disabled, group or model not allowed) is no longer reported as “认证方式 bearer 被拒”. The model list, Test Connection and the chat error now name the reason (账户余额不足 / 额度已用完 / Key 已过期 / Key 或账户已被停用 / 分组或模型不允许), show the relay's message, and stop trying the other auth style, which would get the same answer.
API Key page: keys can be named (pencil icon or right-click), and clicking a row no longer switches keys; use the new Use button. Copy, sync, use and rename are always in the row or the right-click menu. The list can be filtered by state (healthy, throttled, quota used up, suspended) and sorted by remaining quota, today's spend or date added. Quota shows a small bar that turns orange then red as it runs out. Batch mode adds Test selected and Sync selected next to export and delete. Settings are grouped into foldable sections (switching and routing, throttling and retries, health checks and cleanup, prompts and other), and the throttling section explains which retry runs first. The Wait and resend description now matches the code (3 / 6 / 12 seconds, at most 3 times). Turning on automatic cleanup asks for confirmation once; removed keys are listed under Auto-removed (up to 50) and can be restored. The unused relay preset rename code is removed.

## 2.0.15 — 2026-12-09
Relays addressed by IP (for example `https://143.203.53.143:3000`) no longer fail with `Hostname/IP does not match certificate's altnames: Cert does not contain a DNS name`. When Kiro's proxy support tunnels the request through the system proxy, it drops the hostname for IP targets, and Node checked the certificate against `localhost`. Gateway now always checks the certificate against the relay's own host; verification stays on. A certificate name mismatch is logged with the checked name and the certificate's CN and SAN, and is not retried.
## 2.0.14 — 2026-12-08
Relay presets save themselves. Every relay URL and key you save or apply is kept as a preset on this host (the same URL with another key is a separate preset), and the active pair is added once on upgrade. The relay form has a preset dropdown to switch, rename or delete presets; deleting a preset does not change the running relay. A 清空 button clears the active relay and keeps the presets, and an 导入旧版配置 button appears only while legacy settings can be imported. The 中转站预设 button and its quick pick are gone. The panel receives preset names and URL hints only, never keys.
## 2.0.13 — 2026-12-07
Relay presets and credentials can be stored privately on the host running Gateway. Remote endpoint overrides stay in that host's Machine settings and restore only values Gateway replaced, including settings that were originally absent.
## 2.0.12 — 2026-12-01
Every account row now always shows its plan and credits (`used/total`) from the last known snapshot, and keeps its own sync button next to the connectivity test. Both were hidden when auto-refresh was off, so rows showed only the region and the health dot until a manual sync.

## 2.0.11 — 2026-11-06

Relay mode now uses IPv4 (`family: 4`) and retries at most three times when TLS fails with `before secure TLS`. Same URL, same headers, same body. Timeouts and disconnects after the handshake are not resent. Official direct mode already did this; the chat line "无法连接中转站" was the relay path giving up on the first handshake drop. The panel footer still shows `2026-11-06`.

## 2.0.10 — 2026-11-06

The user-rate wait is 3s, then 6s, then 12s (at most three times). 2.0.9 waited 15s, which is longer than Kiro will hold a request with no bytes, so the toast became "Your connection was interrupted" after a successful resend. Still the same key, same endpoint, same body. The panel footer still shows `2026-11-06`.

## 2.0.9 — 2026-11-06

An HTTP 429 is treated as a user rate limit even when the body is only `ThrottlingException` / `Rate exceeded` and has no `USER_REQUEST_RATE_EXCEEDED` token. 2.0.8 missed those and handed the error to Kiro immediately if patience mode was off. The wait is still the same request, same key, same endpoint. The panel footer still shows `2026-11-06`.

## 2.0.8 — 2026-11-06

A user rate limit (`USER_REQUEST_RATE_EXCEEDED` / "sending requests faster") now waits for `retryAfter` (at least 15 seconds, at most three times) and resends the same request on the same key and endpoint. It does not switch endpoints, switch accounts, or rewrite the user message. The panel keeps one switch, on by default. Keyword match/reply rules and the 2-second retry interval are gone. After the waits are used up, the error goes back to Kiro. The panel footer shows `2026-11-06`.

## 2.0.7 — 2026-11-04

JSON BuilderId now uses Kiro's fixed profile `arn:aws:codewhisperer:us-east-1:638616132270:profile/AAAACCCCXXXX`. Github and Google use the other fixed profile unless the credential already has one. That replaces the IDE login's profile on proxied usage, models, chat, and MCP. A JSON key no longer keeps the official `/mcp` passthrough, and a window without this credential no longer restores official endpoints while the gateway is still on. The imported FREE / used / total chip is shown from the snapshot until live usage returns. The panel footer shows `2026-11-04`.

## 2.0.6 — 2026-11-03

The relay fallback-model field is gone. It was replacing the model selected in chat, so a Haiku turn still went out as whatever id was filled in there. The model id Kiro sends is now forwarded as-is, unless `kiroGateway.relayModelMapping` has an entry for it. A saved fallback value is cleared on startup. The panel footer still shows `2026-11-03`.

## 2.0.5 — 2026-11-03

Relay mode now tells Kiro when a reply has finished. Anthropic `stop_reason` is forwarded as `metadataEvent.stopReason` (`END_TURN`, `MAX_TOKENS`, `TOOL_USE`, and the other reasons Kiro already understands). A completed relay answer is no longer treated as truncated, so Kiro does not retry that turn or append a `Continue` user message. The panel footer still shows `2026-11-03`.

## 2.0.4 — 2026-11-03

The panel follows Kiro's language, with a Chinese / English switch at the top and a `kiroGateway.language` setting (`auto`, `zh`, `en`). The two buttons at the top only change the page. The route that is running stays until you confirm; confirming stops that route and reloads the window. Cancel leaves it running. Code comments in `extension.js` and `relay.js` are English.

## 2.0.3 — 2026-11-03

The Open VSX namespace is `tesbo`. The extension id is `tesbo.kiro-gateway`. Commands, settings, and saved state still use the `kiroGateway` prefix. The panel footer still shows the release date `2026-11-03`.

## 2.0.2 — 2026-11-03

The Open VSX namespace is `kiro-gateway`. The extension id is `kiro-gateway.kiro-gateway`. The `local` namespace already belonged to someone else, so 2.0.1 could not be published there.

Commands, settings, and saved state still use the `kiroGateway` prefix. The panel footer still shows the release date `2026-11-03`.

## 2.0.1 — 2026-11-03

Extension updates are left to Kiro. Install the extension from the Extensions view so Kiro can list a new version there and apply it with Restart Extensions. The extension no longer scans the local install every 10 seconds, and the panel no longer has an update banner or an auto-reload switch.

The panel footer still shows the release date `2026-11-03`.

## 2.0.0 — 2026-11-03

First public release of Kiro Gateway. The extension id is `local.kiro-gateway`. Commands, settings, and saved state use the `kiroGateway` prefix.

This repository starts at 2.0.0. It is the open-source line of the plugin that was previously installed as 1.1.46. Builds numbered 1.1.47 through 1.1.52 are not part of this repository and should not be installed over it.

The panel footer shows the version from `package.json` and the release date `2026-11-03`.
