# MedBuddy2api

把 MedBuddy 桌面端的平台模型能力，转换成标准的 **Anthropic / OpenAI 兼容 API**，并支持**多账号池化 + 统一网关 + Web 控制台**。

> 纯 Python 标准库实现，零第三方依赖，单文件启动。

---

## 特性

| 能力 | 说明 |
|---|---|
| **多账号池** | 每个账号独立状态目录，互不干扰，可同时在线 |
| **一键加号** | 控制台点一下 → 浏览器登录 → 自动取密钥入池，全程无需手动操作 |
| **双协议** | `/v1/messages`（Anthropic 透传）与 `/v1/chat/completions`（OpenAI 双向转换） |
| **智能调度** | 轮询分发；429 自动冷却重试；密钥失效自动标记并换号 |
| **密钥管理** | 可创建多把客户端密钥，各自限定可用模型，随时禁用/删除 |
| **模型管控** | 每个模型可开关，可设对外别名 |
| **请求日志** | 记录密钥、账号、模型、token、耗时、状态码 |
| **密码保护** | 控制台需登录；管理接口仅限本机访问 |
| **流式支持** | SSE 原样透传 / 逐帧转换，行为与官方一致 |

---

## 架构

```
客户端 (Claude Code / DSH / OpenAI SDK)
        │  /v1/messages 或 /v1/chat/completions
        ▼
┌──────────────────────────────┐
│  统一网关  :8787              │  客户端密钥校验 · 模型映射
│  轮询 · 429 冷却 · 失效换号    │  请求日志
└──────────────┬───────────────┘
               │  取上游 key
┌──────────────▼───────────────┐
│  账号池  pool.db (SQLite)     │  账号 · 上游密钥 · 状态目录 · 额度
└──────────────┬───────────────┘
               │  按需拉起
┌──────────────▼───────────────┐
│  取号器                       │  起 daemon → 浏览器登录
│  → 自动连接 → 取密钥 → 入库    │  → 扫内存取 key → 接口验真
└──────────────────────────────┘
               │
               ▼   https://medbuddy.me/v1
```

---

## 前置条件

1. **Windows**（依赖 Win32 进程内存读取 API）
2. **Python 3.8+**
3. **MedBuddy 的 daemon 二进制**：从官方安装包中取出
   `resources/bin/tuttid.exe`，放到本仓库的 `runtime/tuttid.exe`
   （或用环境变量 `MEDBUDDY_DAEMON` 指定路径）

   > 出于版权考虑，本仓库**不包含**该二进制。它属于 MedBuddy 官方发行物。

4. 一个能正常登录的 MedBuddy 账号

---

## 快速开始

```bat
git clone https://github.com/<you>/MedBuddy2api.git
cd MedBuddy2api

REM 1. 放入 daemon
copy "D:\path\to\medbuddy\resources\bin\tuttid.exe" runtime\

REM 2. 加第一个账号（会打开浏览器，登录完回终端回车等待）
python medbuddy-pool.py add --name "main"

REM 3. 起网关（首次启动会打印管理密码和默认客户端密钥）
python medbuddy-gateway.py --port 8787
```

浏览器打开 `http://127.0.0.1:8787/`，用打印出来的密码登录。

---

## 命令行用法

```bat
python medbuddy-pool.py add --name "账号A"           REM 加账号
python medbuddy-pool.py add --name "x" --dry-run     REM 只取登录链接
python medbuddy-pool.py add --name "x" --state-dir D:\已有状态   REM 接管已登录目录
python medbuddy-pool.py list                         REM 看池子
python medbuddy-pool.py refresh                      REM 全部验活
python medbuddy-pool.py remove --name "x"            REM 出池
python medbuddy-pool.py export                       REM 导出 LiteLLM 配置
```

网关参数：

```bat
python medbuddy-gateway.py --port 8787
python medbuddy-gateway.py --admin-password 新密码    REM 重置管理密码
python medbuddy-gateway.py --host 127.0.0.1          REM 默认只监听本机
```

---

## 对外 API

| 端点 | 协议 | 说明 |
|---|---|---|
| `POST /v1/messages` | Anthropic | 原样透传，支持 `stream` |
| `POST /v1/chat/completions` | OpenAI | 请求/响应/SSE 双向转换 |
| `GET /v1/models` | 通用 | 返回已启用且被该密钥允许的模型 |
| `GET /health` | - | 池子健康状态 |

鉴权：`Authorization: Bearer <客户端密钥>` 或 `x-api-key: <客户端密钥>`。

管理接口（`/admin/*`）需要登录会话，且**仅接受本机请求**。

---

## 接入示例

**Claude Code**

```bash
set ANTHROPIC_BASE_URL=http://127.0.0.1:8787
set ANTHROPIC_AUTH_TOKEN=sk-mb-xxxxxxxx
set ANTHROPIC_MODEL=medbuddy-plus
claude
```

**任意 OpenAI SDK**

```python
from openai import OpenAI
c = OpenAI(base_url="http://127.0.0.1:8787/v1", api_key="sk-mb-xxxxxxxx")
print(c.chat.completions.create(
    model="medbuddy-plus",
    messages=[{"role": "user", "content": "你好"}],
).choices[0].message.content)
```

**LiteLLM**

```yaml
model_list:
  - model_name: medbuddy-plus
    litellm_params:
      model: anthropic/medbuddy-plus
      api_base: http://127.0.0.1:8787
      api_key: sk-mb-xxxxxxxx
```

---

## 数据与安全

| 文件 | 内容 | 是否入库 |
|---|---|---|
| `pool.db` | 账号、上游密钥、客户端密钥、密码哈希、日志 | **否**（`.gitignore` 已排除） |
| `states/` | 各账号的本地登录状态 | **否** |
| `runtime/` | daemon 二进制 | **否** |

- 管理密码用 PBKDF2-HMAC-SHA256（20 万次迭代 + 随机盐）存储
- 会话为 HttpOnly Cookie，12 小时过期，网关重启即失效
- 客户端密钥明文存库（因为需要在控制台展示复制），**请把 `pool.db` 当作敏感文件**
- 网关默认只监听 `127.0.0.1`，不要用 `--host 0.0.0.0` 暴露到公网

---

## 已知限制

1. 取密钥依赖读取 daemon 进程内存，**与 MedBuddy 版本绑定**，升级后可能需要调整
2. 加号时需人工在浏览器完成登录，无法全自动
3. 每个账号取号会临时启动一个 daemon 进程，结束即回收
4. 无按密钥限流、额度上限、多管理员
5. 日志只记录元信息，不存请求/响应正文
6. 仅 Windows

---

## 免责声明

本项目仅用于**个人学习与自用**的协议研究，不提供任何账号、密钥或服务。

使用者需自行确保其行为符合 MedBuddy 的服务条款与当地法律法规。因使用本项目产生的账号封禁、额度损失或其他后果，由使用者自行承担。

本项目与 MedBuddy 官方无任何关联，未获其授权或认可。

---

## License

MIT
