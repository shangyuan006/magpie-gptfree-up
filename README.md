# GPT号池（magpie-gptfree）

> **3 分钟拥有一个自己的 GPT 号池：批量导入、自动轮询、生图额度一目了然。**
>
> 不装环境、不跑浏览器、不用改配置。填个仓库地址，把账号文本粘进去，剩下的插件自己干。

[![Magpie](https://img.shields.io/badge/Magpie-Plugin-3177d9)](https://github.com/yetone/magpie)
[![license](https://img.shields.io/badge/license-MIT-16845c)](./package.json)
[![version](https://img.shields.io/badge/version-0.8.5-a36207)](./package.json)

---

## 这玩意儿能干什么

一个 Magpie 插件，把**一堆便宜的 GPT 普号**变成**一个会自动轮询、自动换号、自动重登的号池**：

- **批量导入 & 网页登录授权**：既可以把账号文本一行一个粘进文本框批量导入、直接改错，也支持像普通供应商一样点击「网页登录授权」跳转浏览器或复制链接到任意浏览器授权入池（自动续期并即时探测生图额度）。
- **多账号真轮询 & 优先号池**：每个账号单独出现在 Magpie 里，可在列表中直接打开「优先使用」开关把常用/高额度账号置顶组成优先号池；支持首选优先、均匀轮转、额度优先三种策略，某个号限流或挂了自动切下一个。
- **生图真能用**：不只聊天，文生图、改图都能跑，普号的图片额度一样用得上。图片模型覆盖 **GPT Image 2** 与 **GPT Image 2.6 全系列**（`gpt-image-2` / `gpt-image-2.6` / `gpt-image-2.6-flare` / `gpt-image-2.6-sunburst`），2.6 系列还支持生成 GIF 动图。
- **额度看得见**：「我的账号池」每个号旁边直接显示**真实剩余生图额度**；「额度统计」页给你 当前账号 / 可用 / 限流 / 剩余额度 / 成功 / 失败 六个数字。
- **数据不出本机**：凭证加密保存在你自己的电脑上，界面只显示打码邮箱。

> [!IMPORTANT]
> 额度数字全部实时读取自 ChatGPT 官方。**没检测就显示"待检测"，查不到就显示"查询失败"，绝不编造。**

---

## 三毛钱起号池：先备料

号池的原料是普号。**买 GPT 普号可以上 [priceai.cc](https://priceai.cc/)**：

> **三毛钱能买 10 个普号。**

普号同样带图片模型额度，做号池完全够用。买完直接复制提取文本，粘贴进插件就是号池，一分钱都不浪费。

---

## 三步装好，有手就行

### 第 1 步：在 Magpie 里安装插件

打开 Magpie，点顶部 **「插件」** → 切到 **「发现」** → 在最底部的输入框里填入仓库地址：

```
https://github.com/shangyuan006/magpie-gptfree-up
```

点右边的 **「安装」**，稍等几秒搞定。

![在 Magpie 插件页填入 GitHub 仓库地址一键安装](docs/images/install-plugin.jpg)

> [!TIP]
> 简写 `github:shangyuan006/magpie-gptfree-up` 同样可以被识别，填哪一个都行（本仓库基于 `yang0/magpie-gptfree` 与 `Linon419/magpie-gptfree` 二开加固，面向 Magpie Docker 与日常使用场景）。

### 第 2 步：导入账号

安装后，点顶部 **「GPT号池」** 进入自己的号池页面 → **「批量导入」** 标签页：

1. 点 **「选择文件 / ZIP」**（或直接拖入虚线框），支持单选/多选 `.txt` / `.json` / `.jsonl` 或直接上传 `.zip` 压缩包（单批最多 100 个，可分批追加）；
2. TXT / JSON 内容会自动填入下方文本框，若某行格式不对可直接就地修改并点「检查账号格式」；ZIP 压缩包则由本地服务安全解包并直接展示脱敏预览表；
3. 勾选「跳过格式错误行，仅导入有效账号」（可选），填好代理（需要的话），点 **「导入并授权入池」**。

![在 GPT号池页面选择 TXT 或直接粘贴账号后导入](docs/images/import-accounts.jpg)

全程后台自动登录，**不启动浏览器、不弹网页**。成功的账号会**自动分别同步到 Magpie 的供应商列表**，不用再手动添加。

### 第 3 步：看额度、开用

- 进 **「我的账号池」**：每个账号旁边直接显示 `生图额度：N`、限流状态、恢复时间。
- 进 **「额度统计」**：六个大数字一眼看全局，还能单账号点「检测额度」。
- 回 Magpie 正常选模型聊天 / 画图即可，轮询和故障转移插件全接管。

---

## 支持的账号导入格式

### 1. 批量 TXT 文本（进入 Web 对话 / 生图号池）

每行一条，分隔符 `----` 与 `---` 都认：

| 格式 | 示例 | 说明 |
| --- | --- | --- |
| 标准三字段 | `邮箱----密码----2FA密钥` | 最常用，直接导入 |
| 带邮箱链接 | `邮箱----密码----2FA密钥----https://mail.xxx.store/...` | 第四段当邮箱链接识别，只用前三段登录，不会访问链接 |
| 带 Token | `邮箱----密码----2FA密钥----eyJhbGci...` | Token 有效就复用；过期会自动重新登录 |
| 五字段带 RefreshToken | `邮箱----密码----2FA密钥----eyJhbGci...----rt_...` | 兼容卡密导出格式，多余字段不外传 |
| 无 2FA | `邮箱----密码` | 能用，但平台额外验证时可能失败 |

### 2. CPA / Sub2API / Codex JSON、JSONL 与 ZIP（直入 Codex 原生号池）

免密码、免 2FA、免浏览器回调，单批上限 100 个，支持直接粘贴、多选多个 `.json` 文件或直接上传 `.zip` 压缩包：

| 格式 | 说明 |
| --- | --- |
| **CPA JSON / JSONL / ZIP** | 支持 CLIProxyAPI 单对象、JSON 数组、JSONL 或多文件打包的 `.zip`（自动忽略 `README.txt` / `__MACOSX/`，也支持把本插件「导出到 CPA」生成的 ZIP 直接导回） |
| **Sub2API JSON** | 支持 `type: "sub2api-data"` 导出结构（自动展开 `accounts[]`，自动跳过非 OpenAI 平台与 `disabled` 账号） |
| **Codex CLI `auth.json`** | 兼容 `tokens: { access_token, refresh_token, id_token }` 结构，缺少顶层 `email` 时自动从 JWT 载荷提取 |

> 有效未过期的 Codex `access_token` 经官方接口验证后直接复用入池；已过期或仅提供 `refresh_token` 的账号会在导入阶段自动调用官方 OAuth 续期接口换取新令牌并持久化轮换后的 `refresh_token`（完整透传已配置的 HTTP/SOCKS5 代理）。

> [!WARNING]
> **不要提交真实凭证 TXT / JSON / ZIP 到 GitHub，也不要把账号密码 / 2FA / Token 粘贴到公开聊天记录。** 本仓库已忽略 `accounts*.txt`、`pool.enc.json` 等敏感文件。

---

## 「额度统计」页是什么

一张看板，把号池的健康度摊开给你看：

| 卡片 | 含义 |
| --- | --- |
| **当前账号** | 号池里已入池的账号总数 |
| **可用账号** | 有 Token 且还有剩余生图额度（绿色高亮） |
| **限流账号** | 剩余额度为 0 或已触发限流 |
| **剩余额度** | 所有可用账号的生图剩余额度之和 |
| **成功调用** | 本机累计生图成功次数 |
| **失败调用** | 本机累计生图失败次数 |

外加一张明细表：`账号 / 类型 / 状态 / 剩余生图额度 / 成功·失败 / 最近检测 / 检测额度`。

> [!TIP]
> 如果导入成功但额度一直显示"查询失败"，通常是登录和额度查询走的是两个不同域名，网络通路不一致。在页面顶部填好一个能正常访问 ChatGPT 的 HTTP(S) 代理，再点「刷新全部额度」即可。

---

## 常见问题

**Q：装完点「GPT号池」没反应？**
重启一次 Magpie 让它加载新插件，然后从顶部「插件」或左侧菜单进入。

**Q：需要自己装 Python 吗？**
不需要。插件首次运行会自动准备好运行环境；万一失败会明确报错，不会偷偷失败。

**Q：会动到我 Magpie 里原来的账号吗？**
不会。这是完全独立的临时号池，不碰你原有的配置。

**Q：为什么没有图片模型？**
号池里至少要有 1 个可用账号，图片模型才会出现在模型列表里。可用的图片模型有 `gpt-image-2`、`gpt-image-2.6`、`gpt-image-2.6-flare`、`gpt-image-2.6-sunburst`，其中 2.6 系列支持 GIF 动图输出。

**Q：账号会泄露吗？**
界面上只显示打码邮箱和槽位编号；密码、2FA、Token 只加密存在本机，不写进配置、不进网页、不进日志。

**Q：能不能只导入一个账号？**
可以。单人用也完全没问题，只是没有轮询和故障转移的额外好处。

---

## 关于供应商页面（Providers）

- 在 **GPT号池** 导入账号后，插件会**自动把每个账号分别写进 Magpie 的供应商列表**，日常**不需要去「+ 添加供应商」**重复添加。
- 供应商页里出现 **GPT号池** 是正常的（所有认证类插件都会显示在那里），不是重复项。
- 在供应商页直接点 **GPT号池** 或「重新登录」，会**直接弹出系统文件选择框**：格式全对就直接批量入池；有格式错误行，会自动把文本预加载到左侧菜单「GPT号池」的可编辑文本框，让你改完再导。

---

## 导出到 CPA（CLIProxyAPI）

「我的账号池」右上角有 **导出到 CPA**：把号池里 **Codex 可用**的账号打包成 CLIProxyAPI 的 Codex 认证文件（`codex-<邮箱>.json`），ZIP 保存在：

```
~/.magpie-gptfree/exports/gptfree-cpa-<时间>.zip
```

导入 CPA：管理页 **Auth Files** 上传，或 `POST /v0/management/auth-files?name=<文件名>`，或解压到 CPA 的 `auth-dir`。压缩包里附一份 `README.txt`。

> [!WARNING]
> 已实测（2026-11-17）：ChatGPT **Platform Web token** 只能读取 `/codex/models`，对 `/codex/responses` 实际生成请求返回 **401 Unauthorized**，所以这类账号**不会**被导出（按钮会提示跳过数量）。只有 Codex 侧可用的 token 才会生成文件；文件里没有 `refresh_token`，CPA 无法自动续期。ZIP 含明文凭证，只放本机或可信 CPA。

## 自动续期

插件加载后会在后台每 **60 分钟**扫一次号池（只读本地加密文件，不发网络请求；可在 `auto-refresh.json` 里用 `intervalMinutes` 调整）：

- token 已过期，或将在 **48 小时**内过期 → 用账号的密码 + TOTP 自动重登，换新 token 并同步回 Magpie Providers；
- 每轮批量按「待续期数量 ÷ 距离最早到期的剩余轮次」动态计算，上限 100：310 个号即使集中在 28 小时内到期，也能在到期前排完，不会按固定 6 个/轮拖到过期；
- 单轮上限（100）不够时，**5 分钟后自动补一轮**，而不是等下一个扫描周期——所以把 `intervalMinutes` 调到 1440 也不会拖到过期；
- 失败的账号 **30 分钟**后重试；
- 重登沿用「全部检测 / 刷新授权」上次填写的代理（保存在 `~/.magpie-gptfree/auto-refresh.json`）；
- 请求路径上的 401/过期仍会即时重登，后台任务只是把"没人用就一直是死号"的空档补上。

关于寿命：这批 Platform OAuth token 的 JWT `exp - iat` 实测全部是 **240 小时（10 天）**；官方 [SIWC 文档](https://developers.openai.com/siwc/token-sharing-open-source/token-reference) 写的是 access token 1 小时、refresh token 30 天，但那是 SIWC 流程，和这里的 Platform OAuth 不是同一套。按 48 小时提前量算，每个号大约每 8 天重登一次。

关闭方式：在 `plugins.json` 的插件项里加 `"options": { "autoRefresh": false }`，或把 `auto-refresh.json` 的 `enabled` 改成 `false`。

## 网页版文本模型的已知限制

号池里的 Platform Web 账号走 ChatGPT 网页端会话接口，和官方 API 有几处无法消除的差别：

- **不支持工具调用**：网页端不接受自定义工具，所以这些模型声明为不支持 tool call；历史里的工具调用和结果会转成普通文字发给模型。需要 agent 工具能力的场景（例如 DSH 执行命令、改文件）请换支持工具的模型。
- **首字延迟约 3～6 秒**：2026-11-17 用 gpt-6-luna 实测，插件客户端阶段（会话初始化、sentinel 校验、prepare）每次约 1.0～1.9 秒，另有约 0.1 秒 Python 启动；其余时间推算为网络加 ChatGPT 服务端生成首字（首字时间减客户端阶段，非上游报告值；上游 `server_ttfvt_ms` 只在一次录制中读到，为 3307 ms）。复用同一会话的对照测量（各 3 次）客户端阶段中位数约少 0.2 秒，小于首字时间本身的波动，常驻 worker 的收益有待更多样本验证。为了出错时能自动换号，插件在拿到第一个字之前不会发送响应头。
- **流式节奏**：上游大约每 250ms 推一段，插件会把每段拆成小片匀速发出，效果接近逐 token。
- **token 用量是估算值**：网页端不返回用量，插件按中日韩文字每字 1 token、其他字符每 4 个 1 token 估算。
- **GPT号池页面端口**：固定为 37986。被旧进程占用时插件照常加载，页面会在后台按 2 秒起、最长 60 秒的间隔重试，端口释放后自动恢复。
- **限流冷却**：被 429 的账号会暂时排到最后，冷却时间保存在 `~/.magpie-gptfree/text-cooldowns.json`，插件重启后仍然有效。

## Magpie Docker 部署指南

在无头 Linux Docker 容器中运行 Magpie（通过浏览器访问 Magpie Web）时，推荐按以下配置部署：

1. **持久化数据卷（统一目录）**
   - 插件全部落盘文件（`pool.enc.json`、`master.key`、`gui-sessions.json`、`pool-settings.json`、`pool-stats.json`、`auto-refresh.json`、`text-cooldowns.json`、`magpie-slots.json`、`pool-events.jsonl`、`exports/`、`python-venv/`）均位于 `MAGPIE_GPTFREE_HOME`（默认 `~/.magpie-gptfree`）。
   - 建议在 `docker-compose.yml` 中显式挂载目录并设置非 root 写权限：
     ```yaml
     services:
       magpie:
         init: true # 防止无 PID 1 回收导致 Python 子进程残留僵尸进程
         environment:
           MAGPIE_GPTFREE_HOME: /data/gptfree
           # 代理支持 http(s):// 与 socks5(h)://，也支持带账密代理与 NO_PROXY
           MAGPIE_GPTFREE_PROXY: http://host.docker.internal:7890
           NO_PROXY: localhost,127.0.0.1,::1
           # 可选：若镜像构建阶段已预装 curl_cffi，可直连该解释器跳过首次建 venv
           # MAGPIE_GPTFREE_PYTHON: /opt/gptfree-venv/bin/python
           # 可选：自定义并发常驻 Python Worker 数量（默认均为 1 控内存，最大 4）
           # MAGPIE_GPTFREE_IMAGE_WORKERS: "2"
           # MAGPIE_GPTFREE_TEXT_WORKERS: "2"
           # 可选：自定义 TLS CA 证书路径（默认严格开启 verify=True）
           # MAGPIE_GPTFREE_CA_BUNDLE: /etc/ssl/certs/ca-certificates.crt
         volumes:
           - ./gptfree-data:/data/gptfree
     ```
2. **Python 依赖**
   - 镜像内安装 `python3` 与 `python3-venv`（Debian/Ubuntu：`apt-get install -y python3 python3-venv`）；若提前在镜像中装好 `curl_cffi` 并指向 `MAGPIE_GPTFREE_PYTHON`，插件将直接复用该解释器，无需联网初始化 venv。
3. **远程浏览器下的 OAuth 授权**
   - 容器内的 `127.0.0.1:1455` 无法接收你本机浏览器的自动回调。在左侧菜单「GPT号池」点击 **生成授权链接 → 复制链接** 到本机浏览器完成登录，当浏览器跳转到 `http://localhost:1455/auth/callback?code=...&state=...`（显示无法访问属正常现象）时，复制地址栏完整 URL 粘贴回插件提交即可。
4. **CPA 导出与自动清理**
   - 点击「导出到 CPA」（6 秒内二次确认）后会原子写入 `exports/gptfree-cpa-*.zip` 并通过浏览器自动下载，同时自动清理 24 小时前且超出最近 5 份的旧导出包。

## 更新日志

### v0.8.5（v0.8.4 双模型审查全量收口 + 反代入口、探活退避、403 指数冷却与异步刷新）

- **修复 v0.8.4 审查发现的 7 项核心缺陷**：
  - **生图预算与 Worker 超时对齐（`lib/chatgpt-web-image.mjs`、`python/image_worker.py`）**：将单次尝试 `execution_budget_secs` 上限收敛至 225s（多备选槽位首试 ≤115s 留出 failover 预算）并显式透传匹配 `timeout`（≤240s），Python 侧同步约束 SSE 硬上限与 curl 超时，避免恢复轮询中途被 Node 强杀；
  - **终态死号全链路闭环与人工复活（`lib/pool-vault.mjs`、`lib/codex-pool.mjs`、`lib/pool-connection.mjs`、`lib/cpa-export.mjs`、`lib/quota-sweep.mjs`、`lib/importer.mjs`、`python/auth_worker.py`、`gui/app.js`）**：补读 `detail.code` 与 401/403 停用消息；GUI 刷新透传 `allowTerminal: true` 允许人工复核复活，验活/重导/探活成功自动清除死号标记；Magpie 槽位同步、CPA 导出与定时巡检统一过滤死号，前端展示明确的「已停用」徽章；
  - **混合池快速 429、旧统计兼容与运行态全 429 归类（`lib/codex-pool.mjs`、`lib/chatgpt-web-image.mjs`、`lib/pool-stats.mjs`）**：混合池仅针对 Web 生图能力号判定全池限流快速返回 HTTP 429 + `Retry-After`；运行态当轮全员 429 正确返 429（不再吞成 503）；兼容 `<=v0.8.1` 无 `limitedUntil` 旧条目防永久 429；
  - **双指纹链顺序与真实 GREASE 对齐（`python/utils/browser_profile.py`）**：旧 `curl_cffi` 0.11~0.16 优先回退 `chrome110`（而非 `chrome99`），按各版本逐字对齐 `libcurl-impersonate` 原生 GREASE `sec-ch-ua` 品牌串，消除同一 TLS 会话内品牌跳变；
  - **本地异常、并发锁与协议补齐（`lib/chatgpt-web-image.mjs`、`python/image_worker.py`、`python/web_text_worker.py`、`gui/dashboard.html`、`gui/app.js`）**：`internal_error` 立即中止外层循环杜绝连环 `pip` 重试风暴；`reauthSlot` 合并原记录且按加锁快照释放彻底消除槽位泄漏，GUI 轮转策略页新增「单账号生图并发上限（1~4）」配置；补齐 `web_text_worker` `client_prepare_state` 对齐、生图 `role=tool` `system_error` 快速失败识别、复合天时分/下午时钟正则修正及前端 `0（待确认）` 显示。
- **合并社区精选高价值补丁**：
  - **Magpie Web / Docker 反代侧栏兼容（`gui/entry.js`、`lib/gui-service.mjs`）**：基于 `location.href` 解析相对 `magpie.service` 地址，服务端同时接受 `/` 与 `/ui`；
  - **探活失败 5 分钟退避（`lib/pool-stats.mjs`、`lib/quota-sweep.mjs`）**：拆分 `quotaRefreshedAt`（成功时间）与 `quotaCheckedAt`（尝试时间），探活失败或待确认账号 5 分钟后自动重探而非跳过 2 小时；
  - **上游 HTTP 403 持久化指数退避（`lib/pool-stats.mjs`、`lib/codex-pool.mjs`、`gui/app.js`）**：1 分钟起翻倍至 30 分钟冷却，自动排至队尾切其他代理号，成功或 429 即清零；
  - **批量刷新抗断连与可选异步轮询（`lib/gui-service.mjs`）**：断开 HTTP 连接不再中止后台批量刷新，新增 `async: true`（202）与 `GET /api/accounts/refresh/status`；
  - **独立轮转游标、`text_call` 日志与市场元数据（`lib/codex-pool.mjs`、`LICENSE`、`icon.svg`、`package.json`）**：生图/Codex 拆分独立轮转游标，记录 `text_call` 事件，补齐 MIT `LICENSE` 与自定义 SVG 插件图标。

### v0.8.4（双指纹链、终态死号隔离、生图并发与中断恢复及零成本模型目录）

- **Cloudflare 双指纹链统一与登录降级（`python/utils/browser_profile.py`、`python/auth_worker.py`、`python/utils/sentinel.py`、`python/image_worker.py`）**：
  - 动态探测当前 venv 的 `curl_cffi` 能力，将 `impersonate`、`User-Agent`、`Sec-Ch-Ua`、`Sec-Ch-Ua-Platform` 对齐为同一浏览器版本，消除 UA 与 TLS 指纹冲突；
  - 拆分业务链（`chatgpt.com`：`chrome154 -> 152 -> 99 -> 110`）与登录链（`auth.openai.com`：`chrome110 -> 99 -> 151`），登录遇到 `authorize_failed_403` 自动降级切换。
- **TOTP 防跨窗与账号终态死号全链路隔离（`python/auth_worker.py`、`lib/dsh-http-auth.mjs`、`lib/web-oauth.mjs`、`lib/pool-vault.mjs`、`lib/codex-pool.mjs`、`lib/auto-refresh.mjs`、`lib/pool-stats.mjs`、`lib/gui-service.mjs`）**：
  - `get_totp_safe` 在距 30 秒换窗不足 2.5 秒时自动等过窗再生成验证码，减少代理延迟导致的 2FA 偶发失败；
  - 严格提取 OpenAI 机器错误码识别 `account_deactivated`/`user_banned`/`account_suspended` 等终态死号，自动停止后台续期与调度、标为 `unavailable` 并支持在「清理失效账号」中一键清除，重导有效令牌时自动恢复。
- **生图协议修正、中断恢复、并发上限与三态额度自愈（`python/image_worker.py`、`lib/chatgpt-web-image.mjs`、`lib/pool-settings.mjs`、`lib/pool-stats.mjs`、`lib/codex-pool.mjs`）**：
  - 修正 `/f/conversation/prepare`（`"sent"`）与 `/f/conversation`（`"success"`）的 `client_prepare_state` 状态；新增准备/提交阶段安全重试与 SSE 中断后基于 `conversation_id` + `execution_budget_secs` 的会话轮询恢复；
  - 扩展中英文复合限额文案与复合时分 / 具体时钟重置时间解析；新增每账号生图并发上限 `rotation.accountConcurrency`（默认 1，范围 1~4），本地 worker 异常归为 HTTP 500 `internal_error` 不扣健康账号分；
  - 落地 `known / uncertain / confirmed` 三态额度自愈，全池上游确认限流时快速返回 HTTP 429（`pool_quota_exhausted` + `Retry-After`）避免 150s 干等。
- **模型目录显式免费零成本标记（`lib/chatgpt-web-image.mjs`、`lib/chatgpt-web-text.mjs`、`lib/codex-pool.mjs`）**：全部图像、Web 文本与 Codex 目录统一补齐 `free: true` 与全零 `cost`。

### v0.8.3（多代理与 Mihomo 托管专项审查修复：防续期漏 IP、Mihomo 内核时序与镜像下载兜底）

- **修复续期/OAuth 返回裸记录漏宿主机 IP（`lib/pool-vault.mjs`、`lib/codex-pool.mjs`、`lib/web-oauth.mjs`）**：`upsertPool` 返回合并后的权威记录 `record`，`renewAccount` 与 `web-oauth` 统一透传含最新 `proxy`/`proxyNode` 的完整记录，阻断 5 条下游刷新/回退/生图路径退化直连。
- **Mihomo 真实内核启动竞态与 `cache.db` 串号修复（`lib/mihomo-manager.mjs`、`lib/gui-service.mjs`）**：生成配置显式关闭 `profile.store-selected: false` 并写入 `default-selected`；启动与探测阶段轮询 `/providers/proxies/sub` 等待 provider 加载完毕后再带重试锁定分组；`ensureMihomoRunning` 移入 `withRootLock` 锁内二次判活防并发误杀；启动未开订阅分支同步回收残留 `mihomo.pid`。
- **下载镜像兜底、IPv6 SSRF、长推理 SSE 与脱敏加固（`lib/mihomo-manager.mjs`、`lib/proxy-pool.mjs`、`lib/http-proxy.mjs`、`lib/pool-stats.mjs`、`python/image_worker.py`、`gui/app.js`）**：
  - `ghfast.top` 等镜像遇到 `api.github.com` 403 时自动回退直连 API 或通过镜像拉取 `version.txt` 拼装下载链接，`gunzipSync` 增加 100 MiB 解压上限；
  - 8×16-bit 完整 IPv6 SSRF 解析拦截全部映射/SIIT/NAT64/6to4 地址，直连 DNS 失败直接拒绝；
  - `proxyFetch` 代理分支收到响应头即清除首包超时，修复高推理模型思考 >45s 误断流；SOCKS5 正确编码 IPv4/IPv6 目标并剥离 IP 字面量 SNI 与 HTTP `#fragment`；
  - 统一扩展 `socks5(h)://` 凭据脱敏至统计/测活/Python 错误日志；顶层 `payload:` 自动规范为 `proxies:` 并兼容多行 Flow YAML；GUI 保存失败不再清空用户输入，追加手动代理自动顺延序号。

### v0.8.2（v0.8 全仓深度审查修复：Mihomo 真实转发、Docker 稳定运行态与全链路代理防漏）

- **Mihomo 订阅托管与代理传输 P0 修复（`lib/mihomo-manager.mjs`、`lib/http-proxy.mjs`、`lib/proxy-pool.mjs`）**：
  - 生成配置新增每端口独立 `select` 策略组（`empty-fallback: "REJECT"`）与每实例随机本地端口账密，就绪后通过控制器 `PUT /proxies/grp-i` 精确锁定目标节点，修复真实 Mihomo 下 `listeners[].proxy` 找不到 `proxy-providers` 节点导致转发失败的问题；
  - `isExecutableFile` 补齐 `stat().isFile()` 校验、`spawnMihomoProcess` 补齐 `child.once("error")` 防止异常二进制触发宿主无限崩溃循环；
  - `proxyFetch` 为代理分支补齐受控 3xx 重定向跟随（修复代理下 GitHub Release 302 下载 Mihomo 必败）与逐跳 SSRF 校验；`openSocks5Tunnel` 为握手阶段补齐超时防挂死；
  - 彻底脱敏订阅链接路径 Token（`${protocol}//${host}/***`）与代理 Query 凭据，加固 SSRF（覆盖私网、CGNAT/云元数据、IPv4-mapped IPv6 与 DNS 解析校验）、HTTPS 镜像校验、Release SHA256 校验与 `mihomoBin` 文件名限制；
  - 新增按目录互斥锁、`stopMihomo` 优雅等待退出、`mihomo.pid` + `/proc/<pid>/cmdline` 容器热重载孤儿进程回收、保留脱敏崩溃日志及 `ensureMihomoRunning` 单飞自愈；修复 Clash `proxy-groups` 前置劫持、行尾注释/`&anchor`/`payload:`/`ssr://` 等订阅解析边界。
- **核心号池、双通道与 Python 守护进程修复（`lib/codex-pool.mjs`、`lib/pool-vault.mjs`、`lib/chatgpt-web-text.mjs`、`lib/chatgpt-web-image.mjs`、`lib/importer.mjs`、`lib/pool-stats.mjs`、`python/*.py`）**：
  - 修复 `discoverPoolModels` 覆盖 `opts.proxy` 漏 IP、`renewAccount` / `mergeVaultRecord` 复活旧代理与互斥字段并存、以及纯 Codex OAuth 遇 Web 401 误轮换 `refresh_token`；
  - 补齐非 429 故障冷却与 failover 粘性槽位迁移、混合池 Codex 子集独立轮转、瞬时 OAuth 续期错误与永久 401 区分、重导既有账号遵守已绑代理、Python 502/503/504 驱逐坏死 Session、`NO_PROXY`/`socks5h://` 归一化及 Docker 默认双 worker 并发。
- **GUI 交互与数据一致性修复（`lib/gui-service.mjs`、`gui/dashboard.html`、`gui/app.js`、`gui/style.css`、`lib/pool-connection.mjs`、`lib/cpa-export.mjs`、`lib/credentials.mjs`）**：
  - 手动代理改为追加保存 + 逐条删除 + 独立清空，修复孤儿手动代理下拉框解绑、关闭订阅开关后误分配旧节点、刷新订阅同步保存全部表单字段与首屏/统计页下拉框消失问题；
  - 修复「清理死号」条件、`/api/sync` 强制重推 Providers、`remaining: 0` 无 `restoreAt` 永久限流、CPA 导出同名碰撞、5 列 `邮箱链接----JWT` 识别与窄屏按钮裁切。

### v0.8.1（多代理分流页面表单排版与深浅色输入框样式修复）

- **修复「多代理分流」手动代理池输入框样式**：为 `#manualProxiesInput` 补齐全宽、主题配色、圆角边框与等宽字体，并将误用的未定义 CSS 变量 `var(--panel)` 修正为 `var(--card)`。
- **修复订阅配置表单文字重叠**：改用独立两列自适应布局（`.proxy-form-grid` / `.proxy-field`，窄屏自动折叠为单列），长字段（订阅链接、自定义 Mihomo 路径）独占整行，标签正常换行并统一深浅色输入框样式；同步修正「轮转策略与日志」页 `.policy-grid` 数字输入框样式。

### v0.8.0（按账号多代理分流、手动 HTTP/SOCKS5 代理池与 Clash / V2Ray 订阅托管）

- **默认关闭、两级手动开关（零额外开销）**：
  - 新增「**多代理分流**」标签页，默认**总开关关闭**（不启进程、不占内存、不监听额外端口，完全沿用原有全局代理与 `MAGPIE_GPTFREE_PROXY`）；
  - 开启总开关后可直接使用 **手动 HTTP(S) / SOCKS5(H) 代理池**（无需任何外部二进制）；只有手动开启独立的「**启用订阅转换**」子开关后才会启动托管的 Mihomo 进程，关闭任一开关立即停服并释放本地端口，同时保留账号既有绑定关系。
- **手动代理池 + Clash / V2Ray 订阅统一融合（`lib/proxy-pool.mjs`、`lib/mihomo-manager.mjs`）**：
  - 手动代理池支持多行 `http(s)://` / `socks5(h)://`（含账密与 `备注 | URL` 格式）；
  - 订阅托管原生兼容 **Clash YAML 订阅**与 **Base64 V2Ray/URI 订阅**（VLESS / REALITY / VMess / Trojan / SS / Hysteria2 等），内置 SSRF 防护与包含/排除关键词过滤（默认排除香港/中国/套餐提示行），按需在 `127.0.0.1` 映射独立多端口并强制 `allow-lan: false` + `MATCH,REJECT` 防漏流；
  - 支持自动探测 `MAGPIE_GPTFREE_MIHOMO_BIN` / 数据卷 `bin/mihomo` / 系统 `PATH`，也可在 GUI 按需点击「一键下载 Mihomo 核心」（支持可选 GitHub 镜像前缀与下载代理，不打进插件仓库）。
- **单账号固定绑定、全链路透传与出口 IP 去重测活**：
  - 加密金库 `lib/pool-vault.mjs` 新增每账号独立 `proxy` / `proxyNode` 字段（刷新与重复导入自动保留），支持一键均衡固定分配（合并池 / 仅手动 / 仅订阅）以及在「我的账号池」对单账号自由改绑；
  - 全链路打通 Codex `/responses`、Web 对话、生图、`renewAccount`、`discoverPoolModels`、自动续期、额度巡检与单号测速；当账号绑定的订阅节点离线时强制 **Fail-Closed** 阻止直连防漏宿主机 IP；
  - 新增 `chatgpt.com/cdn-cgi/trace` 轻量测活（不消耗任何额度），展示各出口延迟、地区与脱敏 IP，并自动标注共享同一落地出口 IP 的重复节点。

### v0.7.3（全仓安全、防丢号与双通道运行态深度修复）

- **流式传输与网络层（P0 修复）**：
  - 修复 Codex `/responses` 45 秒首包超时在拿到响应头后未解除导致长输出/高推理流被中途腰斩的问题；
  - 修复 `lib/http-proxy.mjs` 代理流缺失 `res.once("close")` 导致断流时下游永久挂起，并补齐无代理直连分支的 `timeoutMs` 与 `maxBytes` 限制；统一 `verifyAccessToken` 与 `web-oauth` 使用 `AbortSignal.any` 保留单次请求超时。
- **OAuth `refresh_token` 防丢与防重放吊销（P0 修复）**：
  - `lib/importer.mjs` 仅在令牌过期或 401/403 时触发 `refresh_token` 轮换（瞬态 429/5xx/网络错误保留原 RT），且轮换成功后立即不可中断落盘再验活；
  - `lib/codex-pool.mjs` 的 `renewAccount` 改为仅按归一化邮箱互斥，并在刷新前重读最新加密号池，杜绝多路径陈旧快照重放旧 RT 触发上游吊销；
  - `lib/pool-vault.mjs` 改为字段级合并写入（保留非空密码/TOTP/较新 RT 与 `planType`）并加强 `listPool` 并发读与 Windows `rename` 竞态保护。
- **双通道识别、路由与自动续期（P0/P1 修复）**：
  - 修复 `isWebOnlyToken` 优先按 `client_id` 精确判定 Codex 与 Web 通道，`getAccountID` 兜底读取 `id_token`；`cpa-export` 保留 `planType` 并新增可选 `includeRefreshToken` 迁移模式；
  - 修复 `auto-refresh` 对短寿命（如 24h）JWT 按寿命比例缩放提前续期时间，跳过无续期凭据的纯 AT 记录，增加失败指数退避与永久授权失效熔断，并为 `readAutoRefreshSettings` 增加缓存；
  - 修复纯 Codex OAuth 账号网页额度 401 误标异常及批量导入阶段同步阻塞；修复手动切换健康 `preferredSlot` 被旧粘性槽位劫持、Web 通道缺失 `prioritySlots`/`quotaFirst`、Codex 400/404 跨套餐 failover、Codex 回退 Web 自动映射模型名，以及 Web 工具流式桥接丢失同帧前缀文本。
- **安全边界、Python 运行时与体验收口（P1/P2 修复）**：
  - 加固 `/ui` 拒绝跨站 `Sec-Fetch-Dest` 子资源探针且驱逐旧会话不中止运行中的导入；加固 1455 OAuth 回调 `/cancel` 与 `?error=` 的跨站与 `state` 校验；
  - 收紧 CPA JSON 导入为白名单类型、启用 JWT 邮箱身份优先与一致性校验、同邮箱去重保留更新的凭据、修复注释开头 JSONL 与嵌套 `accounts` 行号冲突；
  - 修复 `python-daemon-pool` 信号退出清理、首次建 `venv` 透传 GUI 代理、对齐 Node/Python 图片请求大小上限与 413 隔离、Python `get_totp` Base32 兼容、纯 Python PNG 遮罩内存上限与跨线程关闭 `curl_cffi` 风险，以及 CLI 位置参数解析与原生文件对话框支持 JSON/ZIP。

### v0.7.2（原生支持 CPA / Sub2API / Codex JSON、JSONL 与 ZIP 批量导入）

- **Codex 原生号池批量导入**：
  - 扩展 `lib/credentials.mjs` 的 `parseAccounts`，原生识别 **CPA**（单对象、JSON 数组、JSONL）、**Sub2API**（`sub2api-data` 批量导出结构）与 **Codex CLI `auth.json`**（`tokens` 结构），免密码与 2FA 直接归入 `Codex 原生号池`（`authType: "oauth"`）；
  - 支持从 `id_token` / `access_token` JWT 自动补全邮箱与 `plan_type`，自动过滤非 OpenAI 平台（`grok`/`claude`/`gemini`/`apikey`）与 `disabled` 账号且不在错误消息中回显任何密钥；单批上限保持 100 个，原有 1~5 列 TXT 导入 100% 兼容。
- **零依赖 ZIP 压缩包直传与自动续期**：
  - 在 `lib/zip.mjs` 新增零外部依赖的 ZIP 解包器（支持 Store 与 Deflate、CRC32 校验、路径穿越与 Zip Bomb 防护，自动忽略 `README.txt` 与 `__MACOSX/`），支持直接拖入多个 CPA `.json` 打包的 `.zip`（含本插件「导出到 CPA」产物）；
  - 扩展 `lib/importer.mjs`：有效未过期的 Codex `access_token` 验活后直接复用，过期或仅含 `refresh_token` 的账号自动通过官方 OAuth 端点续期（支持已配置代理）并持久化轮换后的 `refresh_token` 与 `id_token`，同时支持 CLI 传入 `.json`/`.zip`；
  - 新增受会话/Origin 保护的 `POST /api/preview-zip` 端点（服务端解包、响应仅返回脱敏预览表），前端上传框支持多选 `.txt`/`.json`/`.jsonl` 与 `.zip` 直接预览入池。

### v0.7.1（Magpie Docker 适配、安全加固与全链路稳定性优化）

- **安全加固**：
  - 收紧本地 GUI 服务的 `Origin: null` CORS 与 PNA 响应头，仅对 `/api/*` 放行，`/ui` 与 `/assets/*` 不再暴露跨域读取（兼容 Magpie Desktop 与 Magpie Web）；
  - 恢复 `python/auth_worker.py` 与 `python/utils/sentinel.py` 的默认 TLS 证书校验（`verify=True`），支持 `MAGPIE_GPTFREE_CA_BUNDLE` 自定义 CA；默认关闭 Python 对 `127.0.0.1` 常见代理端口的静默盲扫（可通过 `MAGPIE_GPTFREE_AUTO_LOCAL_PROXY=1` 显式开启）。
- **零依赖全链路代理统一**：
  - 新增 `lib/http-proxy.mjs`，零第三方依赖支持 `http(s)://`、`socks5(h)://` 及带账密代理、`MAGPIE_GPTFREE_PROXY` / `HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` / `NO_PROXY`，并完整修复 HTTPS 代理建连与 Abort 句柄销毁；
  - 打通 `verifyAccessToken`、`discoverPoolModels`、Codex `/responses` 转发、`reauthenticate`、定时巡检 `startSweeper`、`pip install` 与 Provider 入口的代理透传；修复刷新页面后空代理框静默清空已保存代理的问题。
- **核心防丢号与调度修复**：
  - 修复 OAuth `refresh_token` 续期顺序：换出新令牌后先持久化落盘再验活，防止轮换 RT 因瞬时校验或代理故障永久失效；
  - 修复 Plus/Team/Pro 等无生图上限账号（`has_image_limit=false`）被误判为 0 额度并永久限流的问题；
  - 修复 `discoverPoolModels` 的 `probe.status` 判定、Web-only 池全量重登风暴以及混合池丢失 Web 文本模型的问题；
  - 修复默认 `preferred` 策略 Codex 粘性失效、`quotaFirst` 未知额度排在 0 额度之后、混合池 Web 模型被 Codex 404 拦截、Codex 45s/120s 超时预算与 403 failover，以及 `/api/accounts/ping` 单号测速跨号假阳性。
- **Magpie Docker 与 7×24 长跑优化**：
  - 修复无头 Linux 容器点击「打开网页授权」或原生文件选择器时未捕获 `ENOENT` / 误提示问题；远程浏览器 OAuth 自动展示粘贴回调指引，且刷新页面自动恢复进行中的授权状态；
  - `python-venv` 残缺时自动清理重建并透出脱敏错误，支持直接复用已预装 `curl_cffi` 的 `MAGPIE_GPTFREE_PYTHON`；
  - 加固 Python 常驻 Daemon 超长行 stdin 帧同步、`SIGTERM`/`SIGINT` 退出清理与 `SIGKILL` 兜底，拆分独立额度查询 worker 池消除巡检阻塞生图，支持 `MAGPIE_GPTFREE_IMAGE_WORKERS`/`MAGPIE_GPTFREE_TEXT_WORKERS` 与周期回收释放 RSS；
  - CPA 导出改为原子写、24h 自动清理旧包并提供受保护的一次性浏览器下载端点，前端改用沙箱安全的二次点击确认；补充 Docker 部署指南与跨平台回归测试。

## 免责声明

本项目为个人自用工具，与 OpenAI 无任何关联。插件只保存**你本人有权使用**的账号凭证，请遵守账号服务条款；因使用不当、批量采购账号或违反上游条款导致的封号、限流等后果由使用者自行承担。

本项目尚未经过真实账号的完整端到端验收，请自行评估使用风险。

MIT License.
