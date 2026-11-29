# 协议笔记

本文记录实现中依赖的上游行为，供二次开发与版本升级后排查参考。

> 所有结论均来自对公开客户端与本地进程的观察，未经官方确认，可能随版本变化。

---

## 1. 上游模型网关

基址：`https://medbuddy.me`

| 端点 | 状态 | 说明 |
|---|---|---|
| `POST /v1/messages` | 可用 | Anthropic 协议，返回原生 message 结构 |
| `GET /v1/models` | 可用 | 返回当前密钥可见的模型列表 |
| `POST /v1/chat/completions` | 存在但受限 | 返回 422 `invalid_request`：「该模型档位尚未开放或不支持当前 Agent」 |

鉴权两种头都接受：

```
x-api-key: sk-...
Authorization: Bearer sk-...
```

密钥格式：`sk-` 前缀 + 64 字符，共 67 字符。

`anthropic-version` 头不做严格校验，带上即可。

### 错误体

```json
{"type":"error","error":{"type":"api_unavailable","code":"api_key_invalid","message":"API Key 无效、已停用或已删除","request_id":"..."}}
```

常见 code：

| code | 含义 | 处理 |
|---|---|---|
| `api_key_invalid` | 密钥失效 | 标记该账号不可用 |
| `invalid_request` | 档位未开放 / 模型不支持 | 换模型或提示用户 |
| `model_not_priced` | 模型名不在价格表 | 模型 ID 必须用裸名，不能加前缀 |
| `quota_or_rate_limit` | 限流或额度耗尽 | 退避重试 |

---

## 2. 本地 daemon 的账户面

客户端安装后会在本机跑一个 daemon，监听 `127.0.0.1:<随机端口>`，
端口与 bearer token 写在状态目录的 `run/tuttid.listener.json`。

| 端点 | 说明 |
|---|---|
| `GET /v1/health` | 存活检查 |
| `GET /v1/account/user_info` | 当前登录账号（未登录时 `user` 为 `null`） |
| `GET /v1/account/coding_plan_usage` | 套餐额度，按 7 天滚动窗口计 |
| `POST /v1/account/login/start` | 返回 `attempt_id` 与 `login_url` |
| `GET /v1/workspaces` | 工作区列表 |
| `GET /v1/workspaces/{id}/bestapi` | 平台连接状态：`connected` / `keyPrefix` / `modelCount` |

本地接口需要 `Authorization: Bearer <TUTTID_ACCESS_TOKEN>`，
token 由拉起 daemon 的一方通过环境变量指定。

### 登录流程

`login/start` 返回的 `login_url` 中，`state` 是一段 base64 JSON：

```json
{"v":1,"flow":"desktop_bridge",
 "attemptId":"...",
 "localServerOrigin":"http://127.0.0.1:<port>",
 "bridgeToken":"...",
 "appCallbackUrl":"tutti://login/callback",
 "deviceId":"...","hostname":"..."}
```

浏览器登录完成后回调到本地端口，daemon 用 `bridgeToken` 换取会话，
写入 `account/auth.json`。**登录成功后会自动建立平台连接，无需额外触发。**

---

## 3. 状态目录

状态根由环境变量 `TUTTI_STATE_DIR` 决定，默认在用户目录下的 `.tutti`。

要点：

- 一个状态目录只能对应一个账号
- 切换账号时客户端会注销旧连接，**旧密钥随即在服务端失效**
- 因此多账号共存必须为每个账号分配独立状态目录

启动 daemon 需要两个环境变量：

```bat
set TUTTI_STATE_DIR=D:\state\account-a
set TUTTID_ACCESS_TOKEN=<任意字符串，作为本地接口 bearer>
tuttid.exe
```

---

## 4. 密钥存在于哪

明文密钥只出现在两个地方：

1. **出站请求头** —— 访问模型网关时作为 `Bearer`
2. **子进程环境变量** —— daemon 拉起 agent 子进程时注入

以下都不含明文：

- daemon 的 HTTP 接口（仅返回 `keyPrefix`，即前若干字符）
- 本地数据库（密钥字段为 AEAD 密文）

### 提取方法

等平台连接建立后，密钥会被解密并短暂驻留进程堆内存。做法：

1. 枚举目标进程可读内存区（`VirtualQueryEx` + `ReadProcessMemory`）
2. 搜索 `sk-` 开头的字节序列
3. 对每个候选按 67/68/69/70 长度截断
4. **逐个用 `/v1/models` 验真**，返回 200 的才是有效密钥

第 3 步的必要性：正则若只按字符集匹配，会越过字符串边界把相邻字节一起吃掉，
产生长度偏大的假候选。**长度不可作为判据，接口返回才是。**

---

## 5. 协议转换要点

Anthropic SSE 事件序列：

```
event: message_start          → 首帧，含 usage
event: content_block_start    → 块开始（text / thinking / tool_use）
event: content_block_delta    → 增量（text_delta / thinking_delta / input_json_delta）
event: content_block_stop
event: message_delta          → 含 stop_reason 与累计 usage
event: message_stop
```

映射到 OpenAI `chat.completion.chunk`：

| Anthropic | OpenAI |
|---|---|
| `message_start` | 首帧 `delta: {role:"assistant"}` |
| `text_delta` | `delta.content` |
| `thinking_delta` | `delta.reasoning_content` |
| `input_json_delta` | `delta.tool_calls[].function.arguments` |
| `stop_reason: end_turn` | `finish_reason: stop` |
| `stop_reason: max_tokens` | `finish_reason: length` |
| `stop_reason: tool_use` | `finish_reason: tool_calls` |
| 流结束 | `data: [DONE]` |

usage 映射：`input_tokens → prompt_tokens`，`output_tokens → completion_tokens`。
