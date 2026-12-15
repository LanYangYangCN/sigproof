# sigproof

> 审一份「Webhook 签名验证策略」：签名到底覆盖了哪些字段、时间戳是否被签名与校验、重放窗口与 nonce 缓存是否自洽？
> 结构证明 × 场景见证，两层独立证据；结论三值 `sound` / `bypassable` / `unproven`。零运行时依赖，全离线。

```console
$ node bin/sigproof.mjs audit examples/fixtures/minimal.json
策略：minimal
结论：✔ sound（结构证明 sound｜见证 0 条｜发现 0 条）

未发现任何会改变结论的发现。
结构证明的每条义务都成立，见证搜索也未能复现伪造、改写或超出窗口的重放被接受。
退出码：0
```

## 1. 它解决什么问题

**痛点**：Webhook 的「验签」从来不是一句 `HMAC(body) == signature`。一条真正守得住的接收端策略要同时回答五层问题：

- **方案层**：签名算法是策略写死的，还是听请求头 `X-Sig-Alg` 的？（听请求头的实现，攻击者发 `alg=none` + 空签名就能跳过验签）
- **载荷层**：签名输入里到底有哪些字段？只签 `id`、把 `amount` 和 `nonce` 留在签名外面，改金额换 nonce 原签名照样通过。
- **时间戳层**：`ts` 进不进签名输入（不进就能把过期请求改写成「现在」）？收请求时校不校验新鲜度？窗口是双向有界（`|now - ts| <= toleranceMs`）还是只设上界（未来 24 小时的时间戳当下就接受）？
- **重放层**：启用了 nonce 缓存，但缓存保留时长 `nonceTtlMs` 短于时间戳窗口 `toleranceMs` 时，nonce 过期后、时间戳仍有效的空档里同一请求能再放一遍；nonce 不在签名覆盖范围内时，把 nonce 改写成新值即可绕过缓存。
- **密钥层**：密钥只有 16 字节——这是提示，不改变「能不能伪造请求」的结论。

现实里出问题的往往不是某一处代码，而是**策略组合**：算法来源、签名覆盖范围、时间戳绑定与窗口、nonce 缓存 TTL 这些 dial 散落在验签中间件、网关配置、环境变量里——**任何一处退化，验签就形同虚设，而平时一切全绿**，只有被攻击者构造出那一条请求时才暴露。

已有的工具分三类：一类是**验签库 / 服务**（`standard-webhooks` 规范、`svix`、各家 SDK），回答「这一条请求现在能不能过」；一类是**参考实现 + 测试套件**（如 `webhook-trust-lab`），测试断言的是自己那份实现；还有一类是**对着 handler 仓库做清单式扫描的 CLI**（如 `webhook-replay-doctor`），检查源码里「有没有写验签、有没有查时间戳」。**没有人把策略当成一份可审的声明，回答「这份策略声明本身是否健全、缺哪条义务、改哪个 dial 见证就消失」。**

**sigproof 的做法**：把策略写成一份可读的 JSON（11 个 dial），然后：

1. **结构证明**（`proof.mjs`）只看 dial 之间的结构性关系，推导 10 条义务（`P-ALG-FIXED` … `P-SECRET-LENGTH`），不构造任何场景、不 import 求值器；
2. **见证搜索**（`witness.mjs`）用 10 个专用探针**真的跑**确定性验签求值器（`engine.mjs`），只在求值器观测到「伪造 / 改写 / 超出窗口的重放被接受」或提示级偏离时才出见证，并做受控归因（只把根因 dial 改回默认值，见证必须消失）；
3. **交叉核对**（`audit.mjs`）要求两层证据同向，否则发 `SP112` 弃权；任何 dial 写成 `opaque` 就发 `SP111` 弃权——**不把「不知道」当成「没问题」**。

**与同类的差异**：

| 同类 | 它做什么 | sigproof 的差异 |
|---|---|---|
| `standard-webhooks/standard-webhooks`（规范，1.8k★）、`svix/svix-webhooks`（3.5k★）、`spatie/laravel-webhook-client`（1.2k★） | 定义 webhook 签名格式，或在接收端**执行**验签 | 不实现验签运行时，审**策略声明本身**：不需要有真实流量，就能回答「这套配置健全吗、缺哪一条」 |
| `gratycodes/webhook-replay-guard`、`A0zezo/webhook-signature-verification`、`winplaybox-npm/webhook-signature-kit` 等验签库 | 对单条请求给出通过 / 拒绝 | sigproof 离线构造**完整攻击请求序列**并给出可复现的 `scenario` + 事件时间线；把 `scenario` 喂给任何验签模型即可复验 |
| `funnyhcat-dotcom/webhook-replay-doctor`（Node CLI，0★） | 扫描 handler 仓库源码，检查「有没有写验签、时间戳、去重表」等清单项 | sigproof 不读源码，读一份 11 dial 的声明式策略；结论由**结构证明 + 真跑求值器的场景见证**两层独立证据支撑，并给出受控归因（改哪个 dial 见证消失） |
| `Amyvdev1/webhook-trust-lab`（Python 参考实现 + 39 条确定性测试） | 一份「做对了」的接收端参考实现与自测 | sigproof 的求值器是独立的被审对象模型，门禁⑥用**独立重写的参考求值器**逐格对账，避免「测试和实现犯同一个误解」 |

## 2. 安装与运行

要求 Node.js ≥ 20.6（ESM），**零运行时依赖，无需 `npm install`**。

```bash
# 直接运行（仓库内）
node bin/sigproof.mjs audit <policy.json> [--format text|json|markdown] [--verbose] [--quiet]
node bin/sigproof.mjs explain <规则码>          # 解释某条规则码的含义与判据
node bin/sigproof.mjs rules [--format text|json|markdown]
node bin/sigproof.mjs --version | --help

# 或全局安装（提供 sigproof 命令）
npm install -g .
```

**退出码**（CI 门禁直接用）：

| 退出码 | 结论 | 含义 |
|---|---|---|
| 0 | `sound` | 未发现可复现的伪造、改写或超出新鲜度窗口的重放被接受 |
| 1 | `bypassable` | 至少一个具体场景里，攻击者能构造出被接受的请求 |
| 3 | `unproven` | 存在 opaque dial 或两层证据矛盾（**不冒充 sound**） |
| 2 | 用法错误 | 参数 / 策略结构不合法（绝不静默回落） |

**作为库使用**：

```js
import { auditPolicy, validatePolicy, render } from 'sigproof';
// 或按子路径导入：'sigproof/policy'、'sigproof/audit'、'sigproof/rules'
const result = auditPolicy(validatePolicy(rawPolicy));
console.log(render(result, 'text'));
```

## 3. 策略 schema

`schema` 必须是 `sigproof.policy.v1`；未写的字段回落默认值（默认值是一份严格策略）；未知字段 / 越界整数 / 非法枚举一律报错退出 2。

```json
{
  "schema": "sigproof.policy.v1",
  "name": "stripe-like",
  "scheme": {
    "algorithm": "hmac-sha256",
    "algorithmSource": "policy-fixed",
    "comparison": "constant-time"
  },
  "payload": { "scope": "full" },
  "timestamp": {
    "binding": "signed",
    "check": "enforced",
    "window": "absolute",
    "toleranceMs": 300000
  },
  "replay": { "mode": "nonce-cache", "nonceTtlMs": 600000 },
  "secret": { "lengthBytes": 32 }
}
```

| dial | 取值 | 默认 | 决定什么 |
|---|---|---|---|
| `scheme.algorithm` | `hmac-sha256` / `hmac-sha512` / `hmac-sha1` / `opaque` | `hmac-sha256` | 摘要算法；`hmac-sha1` 只触发提示 `SP102` |
| `scheme.algorithmSource` | `policy-fixed` / `header-trusted` / `opaque` | `policy-fixed` | 验签算法由策略固定，还是按请求头 `X-Sig-Alg` 选（`none` 即跳过验签） |
| `scheme.comparison` | `constant-time` / `early-exit` / `opaque` | `constant-time` | 签名比较：常量时间（`timingSafeEqual`）还是逐字符短路（提示 `SP103`） |
| `payload.scope` | `full` / `partial` / `opaque` | `full` | 签名覆盖 `id / amount / nonce` 全部字段，还是只覆盖 `id` |
| `timestamp.binding` | `signed` / `unsigned` / `opaque` | `signed` | `ts` 是否进入签名输入 |
| `timestamp.check` | `enforced` / `none` / `opaque` | `enforced` | 接收时是否校验时间戳新鲜度 |
| `timestamp.window` | `absolute` / `upper-bound-only` / `opaque` | `absolute` | 窗口双向有界 `\|now - ts\| <= toleranceMs`，还是只拒 `now - ts > toleranceMs` |
| `timestamp.toleranceMs` | 整数 `[1000, 86400000]` | `300000` | 时间戳窗口宽度（毫秒） |
| `replay.mode` | `none` / `nonce-cache` / `opaque` | `none` | 是否启用 nonce 缓存 |
| `replay.nonceTtlMs` | 整数 `[1000, 604800000]` | `600000` | nonce 缓存保留时长；启用缓存时必须 `>= toleranceMs` |
| `secret.lengthBytes` | 整数 `[16, 128]` | `32` | HMAC 密钥长度（字节）；不足 32 只触发提示 `SP110` |

任意枚举 dial 都可以写成 `"opaque"`：表示该处行为不在模型内，求值器对它取安全默认值（不凭 opaque 造见证），结构证明为它发 `OPAQUE-<section>.<dial>` 义务，审计出 `SP111`，结论 `unproven`。

## 4. 规则码

`sigproof rules` 输出总表；`sigproof explain <码>` 输出含义与判据：

```text
规则码总表（按层级）
── scheme ──
  SP101 [critical] algorithm-header-trusted
  SP102 [warning] weak-digest
  SP103 [warning] early-exit-compare
── payload ──
  SP104 [critical] partial-payload-coverage
── timestamp ──
  SP105 [critical] timestamp-not-signed
  SP106 [critical] freshness-unchecked
  SP107 [error] future-window-unbounded
── replay ──
  SP108 [error] nonce-ttl-shorter-than-window
  SP109 [error] nonce-not-signed
── secret ──
  SP110 [warning] short-secret
── meta ──
  SP111 [unproven] opaque-dial
  SP112 [unproven] proof-witness-contradiction
共 12 条规则码。
```

| 规则码 | 层级 | 严重度 | 标题 | 触发条件 |
|---|---|---|---|---|
| `SP101` | scheme | critical | `algorithm-header-trusted` | `algorithmSource=header-trusted`：攻击者发 `X-Sig-Alg: none` + 空签名，验签被跳过、请求被接受 |
| `SP102` | scheme | warning | `weak-digest` | `algorithm=hmac-sha1`：HMAC-SHA1 摘要只有 160 位（提示，不改变结论） |
| `SP103` | scheme | warning | `early-exit-compare` | `comparison=early-exit`：逐字符短路比较，比较耗时可观测（提示，不改变结论） |
| `SP104` | payload | critical | `partial-payload-coverage` | `scope=partial`：只覆盖 `id`，攻击者把 `amount` 从 100 改成 999999 并换新 nonce，原签名仍通过 |
| `SP105` | timestamp | critical | `timestamp-not-signed` | `binding=unsigned`：已过期请求的时间戳被改写成当前时间，原签名仍有效 |
| `SP106` | timestamp | critical | `freshness-unchecked` | `check=none`：捕获到的请求在任意久之后原样重放仍被接受 |
| `SP107` | timestamp | error | `future-window-unbounded` | `window=upper-bound-only`：时间戳在 24 小时之后的请求当下即被接受 |
| `SP108` | replay | error | `nonce-ttl-shorter-than-window` | `mode=nonce-cache` 且 `nonceTtlMs < toleranceMs`：nonce 过期后、时间戳仍在窗口内的空档里重放被接受 |
| `SP109` | replay | error | `nonce-not-signed` | `mode=nonce-cache` 且 `scope=partial`：攻击者改写 nonce 绕过缓存，已接受过的请求重放被接受 |
| `SP110` | secret | warning | `short-secret` | `lengthBytes < 32`：HMAC 密钥熵不足（提示，不改变结论） |
| `SP111` | meta | unproven | `opaque-dial` | 某个 dial 声明为 `opaque`：该处行为不在模型内，结论弃权 |
| `SP112` | meta | unproven | `proof-witness-contradiction` | 结构证明与见证搜索互相矛盾：结论弃权 |

`critical` / `error` / `unproven` 改变结论；`warning`（`SP102`、`SP103`、`SP110`）只作提示。结论优先级：`bypassable > unproven > sound`。

## 5. 示例输出

可绕过（`SP104`，退出码 1）：

```console
$ node bin/sigproof.mjs audit examples/fixtures/sp104-partial-scope.json
策略：sp104-partial-scope
结论：✘ bypassable（结构证明 unsound｜见证 1 条｜发现 1 条）

── 会改变结论的发现（1）──────────────────────────────
  [严重] SP104 partial-payload-coverage（载荷层）
      发送方签名的 amount=100，攻击者把 amount 改成 999999、nonce 换成 n_2（t=1700000000000），原签名仍通过、请求被接受：scope=partial，签名只覆盖 id
      请求序列：[attacker@t=1700000000000 id=evt_1 amount=999999 nonce=n_2 ts=1700000000000 alg=hmac-sha256 sig=97039836…]
      时间线：t=1700000000000 验签通过（hmac-sha256，比较 64/64 字符，密钥 32 字节） → t=1700000000000 时间戳在窗口内（age=0ms ≤ 300000ms） → t=1700000000000 未启用 nonce 缓存（nonce=n_2） → t=1700000000000 请求被接受
      归因：只把该 dial 改回默认值，该见证消失（受控）

退出码：1
```

存在 opaque dial（`SP111`，退出码 3）：

```console
$ node bin/sigproof.mjs audit examples/fixtures/opaque-check.json
策略：opaque-check
结论：？ unproven（结构证明 unproven｜见证 0 条｜发现 1 条）

── 模型外行为与弃权（1）────────────────────────────
  [未决] SP111 opaque-dial（元层）
      策略声明了模型外行为：timestamp.check

  声明为 opaque 的 dial：timestamp.check
  这些地方的行为无法从策略文本判读；结论为 unproven —— 本工具不把「不知道」当成「没问题」。

退出码：3
```

被遮蔽的归因（masked）：`sp108-masked-short-ttl.json` 同时把窗口加宽到 1000000ms、把 TTL 缩到 100000ms，单侧复位都消不掉；隔离其它偏离 dial 后独立复现并归因到 `replay.nonceTtlMs`。`--verbose` 展开见证类型与根因 dial（退出码 1）：

```console
$ node bin/sigproof.mjs audit examples/fixtures/sp108-masked-short-ttl.json --verbose
策略：sp108-masked-short-ttl
结论：✘ bypassable（结构证明 unsound｜见证 1 条｜发现 1 条）

── 会改变结论的发现（1）──────────────────────────────
  [错误] SP108 nonce-ttl-shorter-than-window（重放层）
      t=1700000000000 被接受的请求（nonce=n_1），在 t=1700000100001（nonce 缓存于 t=1700000100000 到期，时间戳 age=100001ms 仍在窗口 300000ms 内）原样重放被接受：nonceTtlMs=100000 < toleranceMs=300000
      请求序列：[sender@t=1700000000000 id=evt_1 amount=100 nonce=n_1 ts=1700000000000 alg=hmac-sha256 sig=274158ce…] → [attacker@t=1700000100001 id=evt_1 amount=100 nonce=n_1 ts=1700000000000 alg=hmac-sha256 sig=274158ce…]
      时间线：t=1700000000000 验签通过（hmac-sha256，比较 64/64 字符，密钥 32 字节） → t=1700000000000 时间戳在窗口内（age=0ms ≤ 300000ms） → t=1700000000000 nonce=n_1 记入缓存（到期 1700000100000） → t=1700000000000 请求被接受 → t=1700000100001 验签通过（hmac-sha256，比较 64/64 字符，密钥 32 字节） → t=1700000100001 时间戳在窗口内（age=100001ms ≤ 300000ms） → t=1700000100001 nonce=n_1 记入缓存（到期 1700000200001） → t=1700000100001 请求被接受
      归因：原策略上被其他 dial 遮蔽；隔离该 dial 后独立复现
      见证类型：nonce-gap-replay
      根因 dial：replay.nonceTtlMs

退出码：1
```

`--quiet` 只折叠发现列表，不折叠退出码行：

```console
$ node bin/sigproof.mjs audit examples/fixtures/sp106-no-freshness.json --quiet
结论：bypassable
退出码：1
```

`explain` 输出含义与判据：

```text
$ node bin/sigproof.mjs explain SP108
SP108 — nonce-ttl-shorter-than-window

层级：replay
严重度：error
是否说明「安全性质被破坏」：是

含义：
  nonce 缓存保留时长短于时间戳窗口（replay.nonceTtlMs < timestamp.toleranceMs）：nonce 过期后、时间戳仍在窗口内的空档里，同一请求重放被接受

判据：
  必须构造出 nonce-gap-replay 形态的见证（一个具体请求序列真跑验签求值器），且「只把根因 dial 改回默认值」后该见证消失（受控实验归因）。
```

策略结构不合法（`PolicyError`，退出码 2，错误写 stderr 且同样带退出码行）：

```console
$ node bin/sigproof.mjs audit examples/fixtures/invalid-schema.json
错误：schema 必须是 "sigproof.policy.v1"（收到 "sigproof.policy.v2"）
退出码：2
```

JSON 报告（`--format json`，schema `sigproof.report.v1`，每条发现带 `witness.scenario` / `trace` / `rootDial` / `necessity`）：

```text
$ node bin/sigproof.mjs audit examples/fixtures/sp104-partial-scope.json --format json
{
  "schema": "sigproof.report.v1",
  "policy": "sp104-partial-scope",
  "verdict": "bypassable",
  "exitCode": 1,
  "proof": { "status": "unsound", "obligations": [ … ] },
  "witnessCount": 1,
  "opaqueDials": [],
  "findings": [
    {
      "code": "SP104",
      "layer": "payload",
      "severity": "critical",
      "title": "partial-payload-coverage",
      "witness": { "kind": "tampered-field", "rootDial": "payload.scope", "necessity": "controlled", … }
    }
  ]
}
```

三十一份夹具的端到端演示（`npm run demo` 尾部，退出码 0）：

```text
$ node examples/demo.mjs | tail -35
── 场景小结 ──────────────────────────────────────────
  ✔ minimal.json                       sound      退出码 0  默认严格口径
  ✔ sound-strict.json                  sound      退出码 0  显式写全的严格口径
  ✔ sound-hmac-sha512.json             sound      退出码 0  HMAC-SHA512 + 密钥 64 字节
  ✔ sound-nonce-cache.json             sound      退出码 0  启用 nonce 缓存且 TTL ≥ 窗口
  ✔ sound-nonce-cache-equal.json       sound      退出码 0  TTL 恰好等于窗口（600000 = 600000）
  ✔ sound-window-min.json              sound      退出码 0  窗口取下界 1000ms
  ✔ sound-window-max.json              sound      退出码 0  窗口取上界 86400000ms
  ✔ sp101-alg-none.json                bypassable 退出码 1  算法由请求头声明：alg=none + 空签名被接受
  ✔ sp102-weak-digest.json             sound      退出码 0  HMAC-SHA1：提示 SP102，不改变结论
  ✔ sp103-early-exit.json              sound      退出码 0  逐字符短路比较：提示 SP103，不改变结论
  ✔ sp104-partial-scope.json           bypassable 退出码 1  签名只覆盖 id：篡改 amount / nonce 仍通过
  ✔ sp105-unsigned-ts.json             bypassable 退出码 1  时间戳不在签名覆盖范围内
  ✔ sp106-no-freshness.json            bypassable 退出码 1  不校验时间戳：陈旧请求原样重放被接受
  ✔ sp106-window-upper-unchecked.json  bypassable 退出码 1  不校验时间戳且窗口只设上界
  ✔ sp107-future-window.json           bypassable 退出码 1  窗口只设上界：未来 24 小时的时间戳当下即被接受
  ✔ sp108-nonce-gap.json               bypassable 退出码 1  TTL 100000ms 短于窗口 300000ms：归因 replay.nonceTtlMs
  ✔ sp108-window-too-wide.json         bypassable 退出码 1  窗口加宽到 1000000ms：归因 timestamp.toleranceMs
  ✔ sp108-both-deviant.json            bypassable 退出码 1  窗口 1000000ms 且 TTL 400000ms：归因 timestamp.toleranceMs
  ✔ sp108-masked-short-ttl.json        bypassable 退出码 1  窗口 1000000ms 且 TTL 100000ms：masked 归因 replay.nonceTtlMs
  ✔ sp108-closure-unchecked.json       bypassable 退出码 1  不校验时间戳时缺口不再成立，只命中 SP106
  ✔ sp109-nonce-rewrite.json           bypassable 退出码 1  partial scope + nonce 缓存：改写 nonce 绕过缓存重放
  ✔ sp110-short-secret.json            sound      退出码 0  密钥 16 字节：提示 SP110，不改变结论
  ✔ sound-hints-all.json               sound      退出码 0  三条提示叠加仍不改结论
  ✔ mixed-hints-and-breach.json        bypassable 退出码 1  提示 + 一处真缺陷：结论由 SP104 决定
  ✔ multi-unsafe.json                  bypassable 退出码 1  三处叠加：SP101 / SP105 / SP106
  ✔ opaque-algorithm.json              unproven   退出码 3  摘要算法声明为 opaque
  ✔ opaque-check.json                  unproven   退出码 3  是否校验时间戳声明为 opaque
  ✔ opaque-payload-scope.json          unproven   退出码 3  签名覆盖范围声明为 opaque
  ✔ opaque-replay-mode.json            unproven   退出码 3  重放模式声明为 opaque
  ✔ opaque-multi.json                  unproven   退出码 3  三处声明为 opaque
  ✔ unsafe-plus-opaque.json            bypassable 退出码 1  bypassable 与 opaque 并存：已证实的绕过优先
31 个场景全过
退出码 0
```

## 6. 依赖清单与部署

| 类别 | 内容 |
|---|---|
| 运行时依赖 | **无**。`src/` 只用到 Node 内置的 `node:crypto`（仅 `engine.mjs` 的 `createHmac` / `timingSafeEqual`）与 `node:fs`（仅 `cli.mjs` 读策略文件） |
| 开发依赖 | **无**。测试用内置 `node:test` / `node:assert`，脚本用 `node:child_process` / `node:fs` / `node:crypto` |
| Node 版本 | `>=20.6`（`package.json` 的 `engines`） |
| 平台 | macOS / Linux / Windows，全离线，无网络调用 |
| 部署方式 | 复制仓库即可用 `node bin/sigproof.mjs`；或 `npm install -g .` 后直接 `sigproof audit policy.json` |

CI 门禁用法：`sigproof audit policy.json --quiet`——退出码 0 放行、1 阻断、3 要求人工确认（策略里有 `opaque` 或两层证据矛盾）、2 配置写错。`--format json` 便于流水线解析，`--format markdown` 可直接贴进评审单。

## 7. 测试与门禁

**80 个用例**（9 个测试文件：audit 11 / cli 12 / engine 12 / policy 8 / proof 6 / report 10 / rules 5 / verdict 6 / witness 10），全绿。`npm run gates` 依次跑七道门禁：

| 门禁 | 命令 | 验证什么 |
|---|---|---|
| ① 测试 | `npm test` | 80 个用例；含 31 份合法夹具 × 13 份非法夹具、9288 份策略网格不变量、`bin/` 真实进程退出码 |
| ② 规则同步 | `npm run sync` | 12 条规则码在 rules / witness / audit / README 四处一致；12 个模块依赖分层与 ARCHITECTURE.md 一致；11 条需夹具触发的规则码全部被 31 份合法夹具命中 |
| ③ README 对账 | `npm run check:readme` | 每个 `console` 块真跑逐字节比对（末行「退出码 N」与真实退出码一致）；用例数三向对齐（文档 = 静态 `test(` 计数 = 实跑 `# tests`）；sha256 证明检查不改项目树 |
| ④ 变异测试 | `npm run mutate` | 272 条源码变异（被杀 272 / 存活 0 / 指错 0）+ 19 条对账实验（漏检 0） |
| ⑤ 确定性压测 | `npm run stress` | 138 条命令 × 3 轮逐字节相同（比对 276 次）· 库级重跑 38 项一致 · 受控实验 5 项通过（比对器会红，换 cwd/TMPDIR 不变） |
| ⑥ 交叉核对 | `npm run crosscheck` | 独立参考求值器：语义向量 30/30 · 签名向量 36/36 · 求值网格 9288 × 10 = 92880 格逐字段一致 · 31 份夹具 27 条见证复核（controlled 26 · masked 1）· 9288 份策略网格无 `SP112` · 受控实验 6 项 |
| ⑦ 演示 | `npm run demo` | 31 个场景的「结论 + 退出码」全部符合预期 |

## 8. 设计取舍与已知边界

- **两层证据必须独立**：`proof.mjs` 不 import `engine.mjs`，`witness.mjs` 不 import `proof.mjs`；两层矛盾（证明说有问题却造不出见证、发现缺少对应形态的见证、见证复现了违规但证明说 sound 或义务不成立）一律 `SP112` 弃权，不冒充 `sound`。
- **半开区间 `[acceptedAt, expiresAt)`**：nonce 缓存条目在 `expiresAt <= now` 时被清除；`now == expiresAt` 那一刻重放会被接受——所以 `nonceTtlMs >= toleranceMs` 是安全条件（相等也安全：nonce 在时间戳窗口结束前一直留在缓存里）。
- **时间戳窗口边界**：`absolute` 用 `|now - ts| > toleranceMs` 拒绝（`<=` 通过）；`upper-bound-only` 只拒 `age > toleranceMs`，负 age（未来时间戳）被接受。
- **`warning` 不改变结论**：`SP102`（弱摘要）、`SP103`（逐字符短路比较）、`SP110`（短密钥）只说明强度 / 侧信道缺口；签名覆盖、时间戳绑定、新鲜度与重放窗口都健全时，请求仍不可被伪造或重放，所以它们不把结论改成 `bypassable`。
- **`SP109` 与 `SP104` 同根因**：nonce 不在签名覆盖范围内（`scope=partial`）必然同时是「签名只覆盖部分载荷」，所以 `sp109-nonce-rewrite.json` 的发现集合是 `SP104 + SP109` 两条，两者根因 dial 都是 `payload.scope`。
- **场景前提不参与隔离**：`isolateDial` 保留 `replay.mode` / `timestamp.check`（`SCENARIO_DIALS`），否则「nonce 缓存存在但 TTL 太短」「时间戳校验被关掉」这些场景的前提会被隔离本身抹掉，`SP108` 这类被宽窗口遮蔽的场景永远得不到 masked 归因。
- **SP108 的候选 dial 是不等式两端**：`replay.nonceTtlMs` 与 `timestamp.toleranceMs` 都可能偏离默认值——只偏 TTL、只偏窗口、两端都偏（单侧复位都消不掉时由隔离路径归因到 TTL）。
- **密钥是模型内确定性测试串**：`secretFor` 把固定种子截到 `lengthBytes` 字节，只是让 HMAC 真的算起来、让密钥长度可观测，不是任何真实密钥；工具不读真实 HTTP 请求、不验真实签名头。
- **故意不做的事**：不读 handler 源码；不评密钥轮换流程 / TLS / 请求体大小限制 / 日志脱敏；不建模时钟漂移（`now` 由场景显式给出）；不替用户决定「哪种签名方案是对的」。

## 9. 目录结构

```text
sigproof/
├── bin/sigproof.mjs        CLI 入口（捕获 UsageError / PolicyError → 退出码 2）
├── src/
│   ├── errors.mjs          UsageError / PolicyError（L0）
│   ├── rules.mjs           12 条规则码 + finding() 构造（L0）
│   ├── verdict.mjs         三值结论 / 退出码 / 严重度 / 证明状态合成（L0）
│   ├── version.mjs         版本号（L0）
│   ├── policy.mjs          策略校验与归一、dial 登记表（L1）
│   ├── engine.mjs          确定性验签求值器：10 种场景（L1）
│   ├── proof.mjs           结构证明：10 条义务 + OPAQUE-*（L2）
│   ├── witness.mjs         见证搜索：10 个专用探针 + 受控归因（L2）
│   ├── audit.mjs           审计编排 + 交叉核对（L3）
│   ├── report.mjs          文本 / JSON / Markdown 渲染（L4）
│   ├── cli.mjs             参数解析、audit / rules / explain（L5）
│   └── index.mjs           公开导出（L6）
├── test/                   9 个测试文件，80 个用例
├── examples/
│   ├── demo.mjs            31 个场景的端到端演示
│   └── fixtures/           31 份合法夹具 + 13 份非法夹具
├── scripts/
│   ├── check-rules-sync.mjs    门禁②：规则 / 分层 / 夹具同步
│   ├── check-readme-commands.mjs 门禁③：README 对账
│   ├── mutate.mjs              门禁④：272 条变异 + 19 条对账实验
│   ├── stress.mjs              门禁⑤：确定性压测
│   └── crosscheck.mjs          门禁⑥：独立参考求值器对账
├── README.md
├── ARCHITECTURE.md         分层表 / 求值器语义 / 义务映射 / 归因
├── LICENSE                 MIT
└── package.json            零依赖，engines.node >= 20.6
```

## 许可

MIT
