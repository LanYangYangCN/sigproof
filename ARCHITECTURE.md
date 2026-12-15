# ARCHITECTURE — sigproof

> 一句话：把「一份被声明的 Webhook 签名验证策略」翻译成**具体请求序列的事件时间线**，
> 用**结构证明**与**场景见证**两层独立证据回答：攻击者能不能构造出一条被验签求值器接受的请求
> （伪造 / 改写载荷 / 改写时间戳 / 超出新鲜度窗口的重放）？

## 1. 被审对象：一份策略

`sigproof.policy.v1` 只描述「验签方案 / 载荷覆盖 / 时间戳 / 重放缓存 / 密钥」五层的行为，不描述业务逻辑：

| dial | 取值 | 决定什么 |
|---|---|---|
| `scheme.algorithm` | `hmac-sha256` / `hmac-sha512` / `hmac-sha1` / `opaque` | 摘要算法（`hmac-sha1` 只触发提示 `SP102`） |
| `scheme.algorithmSource` | `policy-fixed` / `header-trusted` / `opaque` | 验签算法由策略固定，还是按请求头 `X-Sig-Alg` 选（`none` 即跳过验签） |
| `scheme.comparison` | `constant-time` / `early-exit` / `opaque` | 签名比较：`timingSafeEqual` 常量时间 / 逐字符短路（提示 `SP103`） |
| `payload.scope` | `full` / `partial` / `opaque` | 签名输入覆盖 `id / amount / nonce` 全部字段，还是只覆盖 `id` |
| `timestamp.binding` | `signed` / `unsigned` / `opaque` | `ts` 是否进入签名输入 |
| `timestamp.check` | `enforced` / `none` / `opaque` | 接收时是否校验时间戳新鲜度 |
| `timestamp.window` | `absolute` / `upper-bound-only` / `opaque` | 窗口双向有界 `\|now - ts\| <= toleranceMs` / 只拒 `now - ts > toleranceMs` |
| `timestamp.toleranceMs` | 整数 `[1000, 86400000]`，默认 `300000` | 时间戳窗口宽度 |
| `replay.mode` | `none` / `nonce-cache` / `opaque` | 是否启用 nonce 缓存 |
| `replay.nonceTtlMs` | 整数 `[1000, 604800000]`，默认 `600000` | nonce 缓存保留时长（启用缓存时须 `>= toleranceMs`） |
| `secret.lengthBytes` | 整数 `[16, 128]`，默认 `32` | HMAC 密钥长度（不足 32 只触发提示 `SP110`） |

- 任意枚举 dial 写成 `opaque` 表示「该处行为不在模型内」：求值器对它取安全默认值（不凭 opaque 造见证），
  结构证明为它发 `OPAQUE-<section>.<dial>` 义务，审计出 `SP111`，结论 `unproven`（退出码 3）。
- 默认值是一份严格策略（`hmac-sha256` / `policy-fixed` / `constant-time` / `full` /
  `signed` / `enforced` / `absolute`；`300000 / 600000 / 32`）。
- 校验失败一律 `PolicyError`（CLI 退出 2），不静默回落默认值。

## 2. 依赖分层

| 层 | 模块 | 允许 import |
|---|---|---|
| L0 | version, errors, verdict, rules | （无内部依赖） |
| L1 | policy, engine | L0–L1 |
| L2 | proof, witness | L0–L1 |
| L3 | audit | L0–L2 |
| L4 | report | L0–L3 |
| L5 | cli | L0–L4 |
| L6 | index | L0–L5 |

规则（由 `npm run sync` 解析本表并核对 `src/` 的实际 import 方向，铁律 164）：

- 依赖只能向下，且必须落在「允许 import」列给出的层号集合内；
- `proof.mjs`（结构证明）与 `witness.mjs`（见证搜索）同层但**互不 import**：两条证据必须独立；
- `proof.mjs` 不 import `engine.mjs`：结构证明只看 dial 之间的结构性关系，不构造场景、不求值；
- `witness.mjs` 不 import `proof.mjs`：见证只由 `simulate` 的观测结果触发，判据不看策略字段本身；
- `report.mjs` 实际只 import `rules.mjs` 与 `verdict.mjs`（均 L0）；表里「允许 import」列到 L0–L3 是保守上界，但不得越过审计层；
- `engine.mjs` 只依赖 `policy.mjs`：求值器是确定性纯函数，不读文件、不渲染、不看时钟。

## 3. 数据流

```
policy.json ──validatePolicy──▶ 规范策略对象（11 个 dial，缺省回落默认值，非法一律 PolicyError）
                                     │
              ┌──────────────────────┴──────────────────────┐
              ▼                                             ▼
        provePolicy(policy)                       collectWitnesses(policy)
        （L2，只看 dial，不构造场景）              （L2，10 个专用探针真跑 simulate）
              │                                             │
              │  obligations[]                    witnesses[]（含 scenario / trace / 归因）
              └──────────────────────┬──────────────────────┘
                                     ▼
                          auditPolicy(policy)（L3）
                          ├─ 义务 unsound/warning → 规则码（基线）
                          ├─ 见证覆盖同码发现（带可复现场景）
                          ├─ crossCheck 矛盾 → SP112（unproven）
                          └─ opaqueDials → SP111（unproven）
                                     │
                                     ▼
                       verdictFromFindings → sound / bypassable / unproven
                                     │
                 ┌───────────────────┼───────────────────┐
                 ▼                   ▼                   ▼
           renderText          renderJson         renderMarkdown
```

## 4. 求值器（engine.mjs）

`simulate(policy, scenario)` 是全部判断的唯一真值来源。每个请求依次经过三道闸：

1. **effectivePolicy**：opaque 枚举回落成默认（安全）值，缺省字段回落 `DEFAULTS`；
2. **验签**：
   - 算法 `algorithmFor`：`algorithmSource=header-trusted` 时取请求头 `req.alg ?? policy.algorithm`，否则取策略的 `algorithm`；
   - `alg === 'none'`：跳过验签，`decision=accepted-alg-none`（`comparedChars=0`、`expectedChars=0`）；
   - 不认识的算法：`decision=rejected-unknown-algorithm`（拒绝理由 `unknown-algorithm`）；
   - 期望签名 = `HMAC(DIGEST[alg], secretFor(eff), signingInput(eff, req))` 的十六进制小写串。
     `signingInput` 由固定首行 `sigproof.v1` 起，按行拼接：
     `scope=full` 追加 `id=… / amount=… / nonce=…`，`scope=partial` 只追加 `id=…`；
     `binding=signed` 再追加 `ts=…`；
   - `comparison=early-exit`：`limit = min(expected.length, presented.length)`，逐字符比较至首个不等位置 `i`；
     `comparedChars = i < limit ? i + 1 : i`，`equal` 还要求两者长度相等；
   - `comparison=constant-time`：`comparedChars = expected.length`，`a.length === b.length && timingSafeEqual(a, b)`；
   - `decision = equal ? 'valid' : 'invalid'`；验签失败以 `bad-signature` 拒绝；
3. **时间戳**（`check=enforced` 时）：
   - `window=absolute`：`|ageMs| > toleranceMs` 拒绝（`rejected-out-of-window`，理由 `timestamp-out-of-window`），
     否则 `accepted-within-window`；
   - `window=upper-bound-only`：`ageMs > toleranceMs` 才拒绝；通过时 `ageMs < 0` 记 `accepted-future`，
     否则 `accepted-within-window`；
   - `check=none`：整步跳过（`decision=skipped-unchecked`）；
4. **重放**（`mode=nonce-cache` 时）：先删掉所有 `seen[k] <= now` 的条目（半开区间 `[acceptedAt, expiresAt)`），
   再查 `hasOwnProperty(seen, nonce)`：命中 → `rejected-replayed-nonce`（理由 `replayed-nonce`）；
   否则 `expiresAt = now + nonceTtlMs`、`seen[nonce] = expiresAt`、`decision=recorded-nonce`；
   `mode=none`：`skipped-no-cache`；
5. 通过全部闸门后追加 `decision: accepted`，返回 `{ accepted: true, reason: 'accepted', events }`。

`simulate` 对场景做结构校验（`场景必须是对象` / `未知场景类型` / `场景至少需要一步请求` /
`场景步骤必须是对象` / `场景步骤缺少 request 对象` / `场景步骤的 now 必须是整数毫秒时间戳`），
按顺序对同一份 `state` 求值（nonce 缓存跨步骤保留），返回 `{ kind, steps, events, accepted }`，
其中 `accepted` 是**最后一步**的接受结果。

场景（scenario）是自包含的：`{ kind, steps: [{ actor, now, request }] }`，基准时刻
`T0 = 1700000000000`，基准请求 `{ id: 'evt_1', amount: 100, nonce: 'n_1', ts: T0 }`，
签名由 `signRequest` 按策略规则真实算出。十种 `kind`：

| kind | 请求序列 | 用来观察 |
|---|---|---|
| `alg-none` | attacker 在 `T0` 发 `alg:'none'`、空签名 | 请求头声明算法是否让验签被跳过（`SP101`） |
| `weak-digest` | sender 在 `T0` 发诚实签名的请求 | 是否用 HMAC-SHA1 验签通过（`SP102`） |
| `timing-compare` | attacker 在 `T0` 发首字符即不同的签名 | 比较器是否只比较了 1 个字符就返回（`SP103`） |
| `tampered-field` | attacker 在 `T0` 发 `amount=999999`、`nonce=n_2`、沿用原签名 | 篡改字段后原签名是否仍通过（`SP104`） |
| `rewritten-timestamp` | sender 在 `oldTs = T0 - tol - 3600000` 签名；attacker 在 `T0` 把 `ts` 改写为 `T0`（`signedTs=oldTs`） | 过期请求改写时间戳后原签名是否仍有效（`SP105`） |
| `stale-replay` | sender 在 `T0`；attacker 在 `T0 + (nonce-cache ? nonceTtlMs : tol) + 60000` 原样重放 | 不校验新鲜度时陈旧请求是否仍被接受（`SP106`） |
| `future-dated` | sender 在 `T0` 发 `ts = T0 + 86400000` | 只设上界的窗口是否接受未来时间戳（`SP107`） |
| `nonce-gap-replay` | sender 在 `T0`；attacker 在 `T0 + nonceTtlMs + 1` 原样重放 | TTL 过期后、窗口内的空档里是否接受重放（`SP108`） |
| `nonce-rewrite-replay` | sender 在 `T0`；attacker 在 `T0 + 1` 把 `nonce` 改为 `n_2` 重放 | 改写 nonce 是否绕过缓存（`SP109`） |
| `short-secret` | sender 在 `T0` 发诚实签名的请求 | 密钥长度是否不足 32 字节（`SP110`） |

## 5. 两层证据与交叉核对

| 层 | 模块 | 输入 | 输出 | 独立性 |
|---|---|---|---|---|
| 结构证明 | `proof.mjs` | 只看 dial | 10 条核心义务（`P-ALG-FIXED` … `P-SECRET-LENGTH`）+ `OPAQUE-*` | 不 import engine / witness，不构造场景 |
| 见证搜索 | `witness.mjs` | dial + 10 个专用探针 | 每条见证含 `scenario`、`trace`（事件时间线）、`observation`、`rootDial`、`necessity` | 不 import proof，判据只看 `simulate` 的观测结果 |

义务与规则码一一对应：

| 义务 | 规则码 | 判 unsound / warning 的条件 |
|---|---|---|
| `P-ALG-FIXED` | `SP101` | `scheme.algorithmSource=header-trusted` |
| `P-DIGEST-STRENGTH` | `SP102`（提示） | `scheme.algorithm=hmac-sha1` |
| `P-CONSTANT-TIME` | `SP103`（提示） | `scheme.comparison=early-exit` |
| `P-PAYLOAD-FULL` | `SP104` | `payload.scope=partial` |
| `P-TIMESTAMP-SIGNED` | `SP105` | `timestamp.binding=unsigned` |
| `P-TIMESTAMP-CHECKED` | `SP106` | `timestamp.check=none` |
| `P-WINDOW-BOUNDED` | `SP107` | `timestamp.check=enforced` 且 `timestamp.window=upper-bound-only`（`check=none` 时判 sound，见 `P-TIMESTAMP-CHECKED`） |
| `P-NONCE-COVER` | `SP108` | `replay.mode=nonce-cache` 且 `timestamp.check=enforced` 且 `replay.nonceTtlMs < timestamp.toleranceMs` |
| `P-NONCE-SIGNED` | `SP109` | `replay.mode=nonce-cache` 且 `payload.scope=partial` |
| `P-SECRET-LENGTH` | `SP110`（提示） | `secret.lengthBytes < 32` |

相关 dial 为 `opaque` 时，对应义务记 `unproven`（`blocked()`），不发 unsound；`opaqueDials` 非空时
审计另发 `SP111`。

`audit.crossCheck` 的四条判据（任一命中即 `SP112`，结论 `unproven`）：

1. 结构证明判 unsound / warning 的义务，对应规则码一条见证都造不出来 → 证明过宽或探针缺失；
2. 被判为缺陷的规则码没有该 `witnessKind` 形态的见证 → 两层证据形态不一致；
3. 见证复现了 breach 级违规（`SP101`、`SP104`、`SP105`、`SP106`、`SP107`、`SP108`、`SP109`）但结构证明判 sound → 证明漏了；
4. 见证复现了某条规则，但对应义务判 sound / unproven → 证明与见证不同向。

## 6. 受控归因

`witness.necessityOf(policy, holds, candidates)`：

- **controlled**：只把根因 dial 改回默认（安全）值，谓词不再成立；
- **masked**：复位任一候选 dial 都仍成立，但把其它偏离 dial 全部隔离后该 dial 单独成立、再复位它即消失；
- 找不到归因的探针不出见证（不凭「碰巧有分歧」冒充缺陷）。

三个细节：

- `resetDial(policy, name)` 把单个 dial 改回 `DEFAULTS[name]`；三个数值默认值（`300000` / `600000` / `32`）
  都落在合法域内，且策略没有跨字段约束，因此不需要夹取默认值；
- `isolateDial(policy, name)` 复位除 `name` 以外的全部行为 dial，但**保留场景前提**
  `replay.mode` 与 `timestamp.check`（`SCENARIO_DIALS`）—— 否则「nonce 缓存存在但 TTL 太短」
  「时间戳校验被关掉」这些场景的前提会被隔离本身抹掉，`SP108` 这类被宽窗口遮蔽的场景永远得不到 masked 归因；
- `SP108` 的候选 dial 是不等式两端 `['replay.nonceTtlMs', 'timestamp.toleranceMs']`：只偏 TTL → 复位 TTL 即消；
  只偏窗口 → 复位窗口即消；两端都偏且单侧复位都消不掉时由隔离路径给出 masked 归因；
  `SP109` 的候选是 `['payload.scope', 'replay.mode']`。masked 见证的 `scenario` / `trace` 在**隔离后的策略**上求值。

## 7. 报告与退出码

| 结论 | 退出码 | 含义 |
|---|---|---|
| `sound` | 0 | 结构证明全部成立，见证搜索未复现伪造、改写或超出窗口的重放被接受 |
| `bypassable` | 1 | 至少一个具体场景里，攻击者能构造出被接受的请求 |
| `unproven` | 3 | 存在 opaque dial 或两层证据矛盾 |
| 用法错误 | 2 | 参数 / 策略结构不合法（`UsageError` / `PolicyError`） |

- 结论优先级 `bypassable > unproven > sound`；只有 `critical` / `error` / `unproven` 改变结论，
  `warning`（`SP102` / `SP103` / `SP110`）只作提示；
- 文本报告分三栏：**会改变结论的发现**、**提示（不改变结论）**、**模型外行为与弃权**；
- 退出码行永远在最后一行，`--quiet` 只折叠发现列表、不折叠退出码行（铁律 128/165）；
- JSON 报告 schema 为 `sigproof.report.v1`，每条发现带 `witness`（场景 / 时间线 / 归因）。

## 8. 边界（故意不做的事）

- 不建模真实 HTTP 请求 / 响应头解析：请求是 `{ id, amount, nonce, ts, alg?, signature, signedTs? }` 的普通对象，
  `scenario` 喂给任何验签模型即可复验；
- 不建模时钟漂移与网络延迟：`now` 由场景步骤显式给出，求值器不看真实时钟；
- 不评密钥轮换流程、密钥存储位置、TLS、请求体大小限制、日志脱敏 —— 与验签判定无关；
- 不单独收「时间戳窗口过宽」（`toleranceMs` 是策略选择；窗口内重放是文档化的已知边界）；
- 不读 handler 源码、不替用户决定「哪种签名方案是对的」：结论只回答「这份策略声明在模型内是否健全」。

## 9. 确定性与门禁

- 所有输出与遍历顺序都是数组顺序，不依赖哈希顺序；`npm run stress` 用 138 条命令 × 3 轮逐字节比对
  （含退出码，比对 276 次）+ 库级重跑 38 项 + 5 项受控实验证明确定性（比对器会红，换 cwd/TMPDIR 不变）；
- `npm run crosscheck` 用独立重写的参考求值器逐格对账：30 条语义向量 / 36 条签名向量 /
  9288 份策略 × 10 个场景 = 92880 格 / 31 份夹具 27 条见证复核（controlled 26 · masked 1）/
  9288 份策略网格不变量（无 `SP112`）/ 6 项受控实验；
- `npm run mutate` 对 272 条源码变异 + 19 条对账实验做受控验证（基线必须全绿，每条变异必须被 `expect`
  指定的用例杀死，每条对账实验必须被同步门禁抓到）；
- `npm run check:readme` 把 README 里每个 `console` 块真跑一遍逐字节比对，并用 sha256 证明检查脚本
  没有改变项目树；用例数三向对齐（文档 = 静态 `test(` 计数 = 实跑 `# tests`）。
