#!/usr/bin/env node
// 门禁④：变异测试 —— 故意把实现改坏，验证测试真的会红（而且红在该红的用例上）。
//
// 每条变异都写清楚：
//   file/find/replace  —— 变异点（铁律 159：find 必须在目标文件里**唯一**，否则会落到别的函数上）
//   why                —— 这条变异模拟的是什么缺陷
//   expect             —— 必须由哪一条用例失败来抓（铁律 129/139：断言必须因果上由该变异直接决定）
//
// 状态：
//   被杀   —— 测试失败且失败集合里含 expect 指定的用例
//   存活   —— 全部用例仍绿（说明断言没覆盖到这条缺陷）
//   指错   —— 测试红了，但 expect 指定的用例没红（变异点或 expect 选错了）
//   无效   —— 变异点在文件里找不到，或出现不止一次
//
// 另外对 scripts/check-rules-sync.mjs 做受控实验（铁律 136）：故意把规则表 / 见证形态 /
// README / 分层表 / 夹具命中改错，确认同步门禁真的会退出非 0，而不是永远打印「通过」。
//
// 用法：
//   node scripts/mutate.mjs            # 全部变异 + 全部对账实验
//   node scripts/mutate.mjs V,E        # 只跑 id 以 V 或 E 开头的
//   node scripts/mutate.mjs --lint     # 只核对每条 find 在目标文件里是否恰好出现 1 次

import { readFileSync, writeFileSync, mkdirSync, mkdtempSync, cpSync, rmSync, existsSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..');
const ARG = process.argv[2] ?? null;
const ONLY = ARG && ARG !== '--lint' ? ARG.split(',') : null;
const picked = (id) => !ONLY || ONLY.some((p) => id.startsWith(p));

const T = {
  A_SINGLE: 'auditPolicy：每个单缺陷夹具只命中对应规则码（SP109 夹具同时命中 SP104）',
  A_MULTI: 'auditPolicy：multi-unsafe 与 mixed-hints-and-breach 的发现集合、顺序与结论',
  A_OPAQUE: 'auditPolicy：opaque 夹具只出 SP111，结论 unproven，无见证',
  A_MIXED: 'auditPolicy：unsafe 与 opaque 并存时 bypassable 优先（SP104 + SP111）',
  A_HINT: 'auditPolicy：提示级发现不改变结论（SP102 / SP103 / SP110 / sound-hints-all）',
  A_SOUND: 'auditPolicy：严格健全夹具无发现、结论 sound、无见证',
  A_ORDER: 'auditPolicy：发现按 RULE_ORDER 排序，带见证的 subject 是根因 dial，无见证发现不带 witness 字段',
  A_CROSS: 'crossCheck：四条矛盾判据各自返回对应说明，同向时返回 null',
  A_NO112: 'auditPolicy：全部合法夹具不出现 SP112，verdict 与 findings / exitCode 一致',
  A_GRID: 'auditPolicy：枚举 dial 全组合（8748 份）与数值边界网格（540 份）均不出现 SP112',
  A_PURE: 'auditPolicy：不修改输入策略，重复调用结果一致',
  C_PARSE: 'parseArgs：默认值与子命令 / 位置参数',
  C_FMT: 'parseArgs：--format 的两种写法与非法值 / 缺值',
  C_FLAGS: 'parseArgs：--verbose / --quiet / -q / --help / -h / --version / 未知选项',
  C_LOAD: 'loadPolicy：缺路径 / 读不到 → UsageError；非 JSON / 结构非法 → PolicyError',
  C_VER: 'run：--version / --help / -h / 无子命令',
  C_AUDIT: 'run：audit 三种结论的退出码（sound→0 / bypassable→1 / unproven→3）与末行',
  C_QUIET: 'run：audit --quiet / -q 只输出两行且不折叠退出码；--format 各写法与 --verbose',
  C_FAIL: 'run：audit 失败路径抛 UsageError / PolicyError，不静默回落',
  C_RULES: 'run：rules 三种格式与 12 条规则码',
  C_EXPLAIN: 'run：explain 大小写不敏感，未知码 / 缺码 / 未知子命令抛 UsageError',
  C_RENDERRULES: 'renderRules / renderExplain：分组顺序、warning 附注与判据句',
  C_BIN: 'bin：真实进程退出码与输出（sound=0 / bypassable=1 / unproven=3 / 非法策略=2 且 stderr 含退出码行）',
  E_EFF: 'effectivePolicy：opaque dial 回落为安全默认值，缺省字段回落 DEFAULTS',
  E_INPUT: 'signingInput：scope=full/partial 与 binding=signed/unsigned 的四种签名输入',
  E_SIGN: 'signRequest / secretFor：按策略算法与密钥长度真算 HMAC，算法不同签名不同',
  E_EVAL: 'evaluate：严格策略下合法请求被接受，完整事件时间线（signature → timestamp → replay → decision）',
  E_FAIL: 'evaluate：验签失败与未知算法被拒，不再进入时间戳与重放阶段',
  E_ALGNONE: 'evaluate：algorithmSource=header-trusted 时 alg=none 跳过验签、未知算法拒绝',
  E_EARLY: 'evaluate：comparison=early-exit 的 comparedChars 等于首个不等位置 +1，constant-time 恒为全长',
  E_ABS: 'evaluate：时间戳窗口 absolute 双向设界（恰在边界内接受、超 1ms 拒绝）',
  E_UPPER: 'evaluate：window=upper-bound-only 接受未来时间戳（accepted-future），check=none 跳过校验',
  E_NONCE: 'evaluate：nonce 缓存半开区间 [acceptedAt, expiresAt) —— 恰在到期时刻可再次使用，提前 1ms 被拒',
  E_SCEN: 'simulate：场景校验（非对象 / 数组 / 未知 kind / 空 steps / 步骤缺 request / now 非整数）抛错',
  E_SIM: 'simulate：跨步骤共享 nonce 缓存，返回 steps 与扁平 events，accepted 取最后一步',
  P_DEFAULT: 'validatePolicy：默认值归一（严格基线 + 300000/600000/32）',
  P_EXPLICIT: 'validatePolicy：显式枚举值原样保留、name 缺省为 unnamed',
  P_BAD: 'validatePolicy：未知字段 / schema 错 / 非对象 / 非法枚举 / 非整数 / 越界 / name 非法一律 PolicyError',
  P_RANGE: 'validatePolicy：数值边界 min/max 恰好合法、越界 1 被拒',
  P_OPAQUE: 'opaqueDials：按固定顺序列出 opaque 的 dial',
  P_DIAL: 'getDial / setDial / clonePolicy：读取、改写与深拷贝',
  P_SPECS: 'DIAL_SPECS / DIAL_NAMES / ENUM_DIAL_NAMES：11 个 dial，8 枚举 + 3 数值',
  P_SECTION: 'validatePolicy：section 缺省与部分填写分别回落默认值，非对象 section 被拒',
  F_DEFAULT: 'provePolicy：严格默认 10 条义务全部 sound，status=sound',
  F_SINGLE: 'provePolicy：每个单点偏离夹具只让对应义务 unsound/warning，其余 sound',
  F_OPAQUE: 'provePolicy：opaque dial 生成 OPAQUE 义务并让相关义务 unproven',
  F_CLOSED: 'provePolicy：关闭路径（check=none 时 P-WINDOW-BOUNDED 与 P-NONCE-COVER sound；mode≠nonce-cache 时 P-NONCE-* sound）',
  F_HINT: 'provePolicy：提示级偏离不改变 proof.status（warning 仍为 sound）',
  F_BOUND: 'provePolicy：数值边界（nonceTtlMs==toleranceMs sound、少 1ms unsound；lengthBytes==32 sound、31 warning）',
  T_FIRST: 'renderText：结论行第一屏可见，末行是退出码，三分栏按严重度分组',
  T_VERBOSE: 'renderText：verbose 展开见证类型与根因 dial，非 verbose 不出现',
  T_OPAQUE: 'renderText：opaque 策略的说明两行，SP111 不带请求序列与归因',
  T_EXIT: 'renderText：末行退出码与 verdict 一致（sound→0 / bypassable→1 / unproven→3）',
  T_JSON: 'renderJson：schema、字段集合、witnessCount、无见证发现不含 witness 键',
  T_MD: 'renderMarkdown：标题、结论、义务表、发现表与可复现请求序列',
  T_RENDER: 'render：format 分派（json / markdown / md / text / 缺省与未知格式）',
  T_SCEN: 'scenarioLabel：完整请求序列、signedTs、alg 与空签名',
  T_EVENT: 'eventLabel：各阶段与各 decision 分支的逐字文案',
  T_LABEL: 'traceLine / severityTag / layerShort / VERDICT_MARK / EXIT_CODES',
  R_LIST: '规则表：12 条规则码按顺序登记，10 条带见证形态、3 条提示、2 条元层',
  R_LAYER: '规则表：层级标签、严重度枚举与见证形态表双向一致',
  R_BREACH: 'BREACH_CODES：只含会改变结论且 breach=true 的规则码（7 条，不含提示与元层）',
  R_FINDING: 'finding：返回规则元数据 + subject/message，未登记规则码抛错',
  R_MAP: 'RULES_BY_CODE / RULE_ORDER：每条规则都能按码查到且顺序连续',
  V_EFFECT: 'effectOfSeverity：critical/error → bypassable，unproven → unproven，warning → null',
  V_VERDICT: 'verdictFromFindings：优先级 bypassable > unproven > sound，warning 不改变结论',
  V_EXIT: 'exitCodeForVerdict：sound=0 / bypassable=1 / unproven=3 / 未知=2',
  V_COMBINE: 'combineProofStatuses：unsound > unproven > sound，warning 不影响证明状态',
  V_LABELS: 'VERDICT_LABELS：三种结论都有中文说明',
  V_EXITS: 'EXIT_CODES：四个退出码互不相同且与文档一致',
  W_KIND: 'KIND_OF_CODE / ALL_DIALS：10 种见证形态与规则表一致，ALL_DIALS 等于 DIAL_NAMES',
  W_DEVIANT: 'isDeviant / resetDial / isolateDial：只改目标 dial，其余保持或复位，未知 dial 抛错',
  W_NEC: 'necessityOf：谓词不成立返回 null；受控路径优先；两端都偏离时返回 masked',
  W_EIGHT: 'collectWitnesses：单缺陷夹具各出一条见证，形态与 KIND_OF_CODE 一致',
  W_SOUND: 'collectWitnesses：严格健全夹具不出见证',
  W_OPAQUE: 'collectWitnesses：opaque 相关探针跳过，不凭 opaque 造见证',
  W_SCEN: 'collectWitnesses：见证带场景、事件时间线、观测与受控归因',
  W_FP108: 'collectWitnesses：SP108 窗口加宽归因到 timestamp.toleranceMs；两端都偏离且短 TTL 被遮蔽时归因 replay.nonceTtlMs（masked）',
  W_FP109: 'collectWitnesses：SP109 夹具同时命中 SP104 与 SP109，根因均为 payload.scope',
  W_BUILD: 'buildScenario：10 种场景的类型与步骤数、数值符合策略 dial',
};

const MUTATIONS = [
  // ── src/verdict.mjs ──────────────────────────────────────────
  { id: 'V01', file: 'src/verdict.mjs', find: "if (severity === 'critical' || severity === 'error') return VERDICTS.BYPASSABLE;", replace: "if (severity === 'critical') return VERDICTS.BYPASSABLE;", why: 'effectOfSeverity 把 error 档漏掉（error 不再判 bypassable）', expect: T.V_EFFECT },
  { id: 'V02', file: 'src/verdict.mjs', find: "if (severity === 'unproven') return VERDICTS.UNPROVEN;", replace: "if (severity === 'unproven') return VERDICTS.BYPASSABLE;", why: 'unproven 被折叠成 bypassable（不知道被当成已证实的绕过）', expect: T.V_EFFECT },
  { id: 'V03', file: 'src/verdict.mjs', find: '  if (violated) return VERDICTS.BYPASSABLE;\n  if (unproven) return VERDICTS.UNPROVEN;', replace: '  if (unproven) return VERDICTS.UNPROVEN;\n  if (violated) return VERDICTS.BYPASSABLE;', why: '结论优先级反了：unproven 压过 bypassable', expect: T.V_VERDICT },
  { id: 'V04', file: 'src/verdict.mjs', find: '  for (const f of findings) {', replace: '  for (const f of findings.slice(0, 1)) {', why: '只读第一条发现（后面那条决定性发现被忽略）', expect: T.V_VERDICT },
  { id: 'V05', file: 'src/verdict.mjs', find: '  if (verdict === VERDICTS.UNPROVEN) return EXIT_CODES.UNPROVEN;', replace: '  if (verdict === VERDICTS.UNPROVEN) return EXIT_CODES.USAGE;', why: 'unproven 的退出码变成 2（与用法错误混在一起）', expect: T.V_EXIT },
  { id: 'V06', file: 'src/verdict.mjs', find: '  return EXIT_CODES.USAGE;', replace: '  return EXIT_CODES.SOUND;', why: '未知结论回落为 0（把不认识的东西当健全）', expect: T.V_EXIT },
  { id: 'V07', file: 'src/verdict.mjs', find: "  if (statuses.includes('unsound')) return 'unsound';", replace: "  if (statuses.includes('unsound')) return 'unproven';", why: '证明状态合成把 unsound 降级成 unproven', expect: T.V_COMBINE },
  { id: 'V08', file: 'src/verdict.mjs', find: "  if (statuses.includes('unproven')) return 'unproven';", replace: "  if (statuses.includes('unproven')) return 'sound';", why: '证明状态合成把 unproven 当成 sound', expect: T.V_COMBINE },
  { id: 'V09', file: 'src/verdict.mjs', find: '  UNPROVEN: 3,', replace: '  UNPROVEN: 4,', why: '退出码表把 unproven 改成 4', expect: T.V_EXITS },
  { id: 'V10', file: 'src/verdict.mjs', find: "  unproven: '存在声明为 opaque 的 dial，或结构证明与见证搜索互相矛盾；不冒充 sound',", replace: "  unproven: '',", why: 'VERDICT_LABELS 缺 unproven 的说明', expect: T.V_LABELS },

  // ── src/rules.mjs ────────────────────────────────────────────
  { id: 'R01', file: 'src/rules.mjs', find: "export const LAYERS = ['scheme', 'payload', 'timestamp', 'replay', 'secret', 'meta'];", replace: "export const LAYERS = ['scheme', 'payload', 'timestamp', 'replay', 'meta', 'secret'];", why: 'LAYERS 顺序变了（secret / meta 颠倒）', expect: T.R_LAYER },
  { id: 'R02', file: 'src/rules.mjs', find: "export const SEVERITIES = ['critical', 'error', 'warning', 'unproven'];", replace: "export const SEVERITIES = ['critical', 'error', 'warning'];", why: 'SEVERITIES 漏了 unproven', expect: T.R_LAYER },
  { id: 'R03', file: 'src/rules.mjs', find: "export const DECIDING_SEVERITIES = ['critical', 'error', 'unproven'];", replace: "export const DECIDING_SEVERITIES = ['critical', 'error'];", why: 'DECIDING_SEVERITIES 漏了 unproven（会改变结论的档位少了）', expect: T.R_LAYER },
  { id: 'R04', file: 'src/rules.mjs', find: "  meta: '元层 —— 超出模型或两层证据矛盾时弃权',", replace: "  meta: '',", why: 'LAYER_LABELS 的 meta 标签为空', expect: T.R_LAYER },
  { id: 'R05', file: 'src/rules.mjs', find: "  { code: 'SP102', layer: 'scheme', severity: 'warning',", replace: "  { code: 'SP102', layer: 'scheme', severity: 'critical',", why: '提示级规则 SP102 被登记成 critical（提示会改变结论）', expect: T.R_LIST },
  { id: 'R06', file: 'src/rules.mjs', find: "witness: 'fixture', breach: false, witnessKind: 'weak-digest' },", replace: "witness: 'mutation', breach: false, witnessKind: 'weak-digest' },", why: '带见证形态的 SP102 声明成 mutation（夹具矩阵覆盖不到）', expect: T.R_LAYER },
  { id: 'R07', file: 'src/rules.mjs', find: "  RULES.filter((r) => r.breach && (r.severity === 'critical' || r.severity === 'error')).map((r) => r.code),", replace: "  RULES.filter((r) => (r.breach && (r.severity === 'critical' || r.severity === 'error')) || r.severity === 'warning').map((r) => r.code),", why: 'BREACH_CODES 把 warning 级规则（SP102 / SP103 / SP110）也当成 breach 码', expect: T.R_BREACH },
  { id: 'R08', file: 'src/rules.mjs', find: "  'stale-replay', 'future-dated', 'nonce-gap-replay', 'nonce-rewrite-replay', 'short-secret',", replace: "  'stale-replay', 'future-dated', 'nonce-gap-replay', 'nonce-rewrite-replay', 'short-secret-x',", why: 'WITNESS_KINDS 里的 short-secret 拼错（与规则表 witnessKind 不再一致）', expect: T.R_LAYER },
  { id: 'R09', file: 'src/rules.mjs', find: '  if (!rule) throw new Error(`未登记的规则码：${code}`);', replace: '  if (!rule) throw new Error(`未知规则：${code}`);', why: 'finding 对未登记规则码的错误消息丢了规则码', expect: T.R_FINDING },
  { id: 'R10', file: 'src/rules.mjs', find: '    ...(witness ? { witness } : {}),', replace: '    ...(witness ? { witness: null } : {}),', why: 'finding 丢弃 witness 载荷', expect: T.R_FINDING },
  { id: 'R11', file: 'src/rules.mjs', find: "  { code: 'SP101', layer: 'scheme', severity: 'critical', title: 'algorithm-header-trusted',", replace: "  { code: 'SP101', layer: 'scheme', severity: 'error', title: 'algorithm-header-trusted',", why: 'SP101 的严重度从 critical 改成 error（夹具断言 critical 会红）', expect: T.A_SINGLE },
  { id: 'R12', file: 'src/rules.mjs', find: "  { code: 'SP111', layer: 'meta', severity: 'unproven', title: 'opaque-dial',", replace: "  { code: 'SP111', layer: 'replay', severity: 'unproven', title: 'opaque-dial',", why: 'SP111 被登记到 replay 层（元层少一条、重放层多一条）', expect: T.R_LIST },
  { id: 'R13', file: 'src/rules.mjs', find: 'export const RULE_ORDER = new Map(RULES.map((r, i) => [r.code, i]));', replace: 'export const RULE_ORDER = new Map(RULES.map((r, i) => [r.code, RULES.length - i]));', why: 'RULE_ORDER 变成倒序（发现排序会反过来）', expect: T.R_MAP },
  { id: 'R14', file: 'src/rules.mjs', find: "  { code: 'SP112', layer: 'meta', severity: 'unproven', title: 'proof-witness-contradiction',", replace: "  { code: 'SP113', layer: 'meta', severity: 'unproven', title: 'proof-witness-contradiction',", why: '元层矛盾规则码被改成 SP113（已登记的 SP112 消失）', expect: T.R_LIST },

  // ── src/policy.mjs ───────────────────────────────────────────
  { id: 'P01', file: 'src/policy.mjs', find: "export const SCHEMA = 'sigproof.policy.v1';", replace: "export const SCHEMA = 'sigproof.policy.v2';", why: 'schema 版本升到 v2（旧 v1 文档与 schema 校验用例都失效）', expect: T.P_DEFAULT },
  { id: 'P02', file: 'src/policy.mjs', find: "    algorithm: ['hmac-sha256', 'hmac-sha512', 'hmac-sha1', 'opaque'],", replace: "    algorithm: ['hmac-sha256', 'hmac-sha512', 'opaque'],", why: 'algorithm 枚举漏了 hmac-sha1', expect: T.P_EXPLICIT },
  { id: 'P03', file: 'src/policy.mjs', find: "    check: ['enforced', 'none', 'opaque'],", replace: "    check: ['enforced', 'none'],", why: 'timestamp.check 枚举漏了 opaque（opaque 策略被拒）', expect: T.P_OPAQUE },
  { id: 'P04', file: 'src/policy.mjs', find: '    toleranceMs: { min: 1000, max: 86400000, default: 300000 },', replace: '    toleranceMs: { min: 1000, max: 86400000, default: 3000 },', why: 'toleranceMs 默认值改成 3000', expect: T.P_DEFAULT },
  { id: 'P05', file: 'src/policy.mjs', find: '    toleranceMs: { min: 1000, max: 86400000, default: 300000 },', replace: '    toleranceMs: { min: 999, max: 86400000, default: 300000 },', why: 'toleranceMs 下界放宽到 999', expect: T.P_RANGE },
  { id: 'P06', file: 'src/policy.mjs', find: '    toleranceMs: { min: 1000, max: 86400000, default: 300000 },', replace: '    toleranceMs: { min: 1000, max: 86400001, default: 300000 },', why: 'toleranceMs 上界放宽到 86400001', expect: T.P_RANGE },
  { id: 'P07', file: 'src/policy.mjs', find: '    nonceTtlMs: { min: 1000, max: 604800000, default: 600000 },', replace: '    nonceTtlMs: { min: 1000, max: 604800000, default: 300000 },', why: 'nonceTtlMs 默认值改成 300000', expect: T.P_DEFAULT },
  { id: 'P08', file: 'src/policy.mjs', find: '    nonceTtlMs: { min: 1000, max: 604800000, default: 600000 },', replace: '    nonceTtlMs: { min: 999, max: 604800000, default: 600000 },', why: 'nonceTtlMs 下界放宽到 999', expect: T.P_BAD },
  { id: 'P09', file: 'src/policy.mjs', find: '    lengthBytes: { min: 16, max: 128, default: 32 },', replace: '    lengthBytes: { min: 15, max: 128, default: 32 },', why: 'lengthBytes 下界放宽到 15', expect: T.P_BAD },
  { id: 'P10', file: 'src/policy.mjs', find: "  'payload.scope': 'full',", replace: "  'payload.scope': 'partial',", why: '默认 payload.scope 变成 partial（签名只覆盖 id）', expect: T.P_DEFAULT },
  { id: 'P11', file: 'src/policy.mjs', find: "  'replay.mode': 'none',", replace: "  'replay.mode': 'nonce-cache',", why: '默认 replay.mode 变成 nonce-cache', expect: T.P_DEFAULT },
  { id: 'P12', file: 'src/policy.mjs', find: "  'timestamp.check': 'enforced',", replace: "  'timestamp.check': 'none',", why: '默认 timestamp.check 变成 none（默认策略不校验新鲜度）', expect: T.P_DEFAULT },
  { id: 'P13', file: 'src/policy.mjs', find: "  'secret.lengthBytes': 32,", replace: "  'secret.lengthBytes': 31,", why: '默认 secret.lengthBytes 变成 31', expect: T.P_DEFAULT },
  { id: 'P14', file: 'src/policy.mjs', find: '    if (!TOP_KEYS.includes(k)) throw new PolicyError(`策略里不认识的字段：${k}`);', replace: "    if (!TOP_KEYS.includes(k) && k !== 'extra') throw new PolicyError(`策略里不认识的字段：${k}`);", why: '顶层未知字段 extra 被静默接受（未知字段守卫失效）', expect: T.P_BAD },
  { id: 'P15', file: 'src/policy.mjs', find: '  if (raw.schema !== SCHEMA) {', replace: "  if (raw.schema === '__never__') {", why: 'schema 校验形同虚设（缺失 schema 也放行）', expect: T.P_BAD },
  { id: 'P16', file: 'src/policy.mjs', find: "  const name = raw.name === undefined ? 'unnamed' : raw.name;", replace: "  const name = raw.name === undefined ? 'unnamed-x' : raw.name;", why: '缺省 name 变成 unnamed-x', expect: T.P_DEFAULT },
  { id: 'P17', file: 'src/policy.mjs', find: "  if (typeof name !== 'string' || name.length === 0) throw new PolicyError('name 必须是非空字符串');", replace: "  if (typeof name !== 'string') throw new PolicyError('name 必须是非空字符串');", why: '空字符串 name 被放行', expect: T.P_BAD },
  { id: 'P18', file: 'src/policy.mjs', find: '      if (!allowed.includes(k)) throw new PolicyError(`${section} 里不认识的字段：${k}`);', replace: "      if (!allowed.includes(k) && k !== 'algo') throw new PolicyError(`${section} 里不认识的字段：${k}`);", why: 'section 内未知字段 algo 被静默接受', expect: T.P_BAD },
  { id: 'P19', file: 'src/policy.mjs', find: "  if (typeof value !== 'string' || !allowed.includes(value)) {", replace: "  if (typeof value !== 'string') {", why: 'pickEnum 不检查枚举白名单（md5 被放行）', expect: T.P_BAD },
  { id: 'P20', file: 'src/policy.mjs', find: "  if (typeof value !== 'number' || !Number.isInteger(value)) {", replace: "  if (typeof value !== 'number') {", why: 'pickInt 不检查整数（1.5 被放行到范围检查）', expect: T.P_BAD },
  { id: 'P21', file: 'src/policy.mjs', find: '  if (value < spec.min || value > spec.max) {', replace: '  if (value < spec.min - 1 || value > spec.max) {', why: 'pickInt 下界判定放宽 1（min-1 被放行）', expect: T.P_BAD },
  { id: 'P22', file: 'src/policy.mjs', find: '  if (value < spec.min || value > spec.max) {', replace: '  if (value < spec.min || value > spec.max + 1) {', why: 'pickInt 上界判定放宽 1（max+1 被放行）', expect: T.P_BAD },
  { id: 'P23', file: 'src/policy.mjs', find: "  for (const spec of DIAL_SPECS) {\n    if (spec.type !== 'enum') continue;\n    if (policy[spec.section]?.[spec.key] === 'opaque') out.push(spec.name);", replace: "  for (const spec of [...DIAL_SPECS].reverse()) {\n    if (spec.type !== 'enum') continue;\n    if (policy[spec.section]?.[spec.key] === 'opaque') out.push(spec.name);", why: 'opaqueDials 顺序变成倒序（固定顺序契约破坏）', expect: T.P_OPAQUE },
  { id: 'P24', file: 'src/policy.mjs', find: '  return policy?.[section]?.[key];', replace: '  return policy?.[section]?.[key] ?? null;', why: 'getDial 对不存在的 dial 返回 null 而不是 undefined', expect: T.P_DIAL },
  { id: 'P25', file: 'src/policy.mjs', find: '  if (!SECTIONS.includes(section) || !DIAL_NAMES.includes(name)) throw new Error(`未知 dial：${name}`);', replace: '  if (!SECTIONS.includes(section) || !DIAL_NAMES.includes(name)) return policy;', why: 'setDial 对未知 dial 静默返回原策略（不抛错）', expect: T.P_DIAL },
  { id: 'P26', file: 'src/policy.mjs', find: '    payload: { ...policy.payload },', replace: '    payload: policy.payload,', why: 'clonePolicy 没深拷贝 payload（改副本会污染原策略）', expect: T.P_DIAL },
  { id: 'P27', file: 'src/policy.mjs', find: "export const SECTIONS = ['scheme', 'payload', 'timestamp', 'replay', 'secret'];", replace: "export const SECTIONS = ['scheme', 'payload', 'timestamp', 'secret', 'replay'];", why: 'SECTIONS 顺序变了（归一化输出的键序与登记顺序不一致）', expect: T.P_DEFAULT },
  { id: 'P28', file: 'src/policy.mjs', find: "  if (!isPlainObject(raw)) throw new PolicyError('策略必须是 JSON 对象');", replace: "  if (!isPlainObject(raw)) throw new PolicyError('策略必须是一个 JSON 对象');", why: '非对象策略的错误消息变了（测试锚定原文）', expect: T.P_BAD },
  { id: 'P29', file: 'src/policy.mjs', find: "  return v !== null && typeof v === 'object' && !Array.isArray(v);", replace: "  return v !== null && typeof v === 'object';", why: 'isPlainObject 不再排除数组', expect: T.P_BAD },

  // ── src/engine.mjs ───────────────────────────────────────────
  { id: 'E01', file: 'src/engine.mjs', find: "      if (v === undefined || v === 'opaque') v = DEFAULTS[spec.name];", replace: "      if (v === undefined) v = DEFAULTS[spec.name];", why: 'effectivePolicy 不把 opaque 回落为安全默认值', expect: T.E_EFF },
  { id: 'E02', file: 'src/engine.mjs', find: '  return SECRET_SEED.repeat(8).slice(0, eff.secret.lengthBytes);', replace: '  return SECRET_SEED.repeat(8).slice(0, eff.secret.lengthBytes + 1);', why: 'secretFor 密钥长度多截 1 字节', expect: T.E_SIGN },
  { id: 'E03', file: 'src/engine.mjs', find: "  if (eff.payload.scope === 'full') {", replace: "  if (eff.payload.scope !== 'full') {", why: 'signingInput 的 full / partial 分支写反', expect: T.E_INPUT },
  { id: 'E04', file: 'src/engine.mjs', find: "  if (eff.timestamp.binding === 'signed') parts.push(`ts=${req.ts}`);", replace: "  if (eff.timestamp.binding === 'unsigned') parts.push(`ts=${req.ts}`);", why: 'signingInput 的 binding 判定写反（signed 不签 ts、unsigned 反而签）', expect: T.E_INPUT },
  { id: 'E05', file: 'src/engine.mjs', find: "  return parts.join('\\n');", replace: "  return parts.join(';');", why: '签名输入的字段分隔符从换行变成分号', expect: T.E_INPUT },
  { id: 'E06', file: 'src/engine.mjs', find: "  if (eff.scheme.algorithmSource === 'header-trusted') return req.alg ?? eff.scheme.algorithm;", replace: "  if (eff.scheme.algorithmSource === 'header-trusted') return eff.scheme.algorithm;", why: 'header-trusted 时仍用策略算法（请求头 alg 被忽略）', expect: T.E_ALGNONE },
  { id: 'E07', file: 'src/engine.mjs', find: "  const signature = createHmac(DIGEST[alg], secretFor(eff)).update(input).digest('hex');", replace: "  const signature = createHmac(DIGEST[alg], secretFor(eff)).update(input).digest('hex').toUpperCase();", why: 'signRequest 的签名输出大写十六进制（与验签侧的小写期望不一致）', expect: T.E_SIGN },
  { id: 'E08', file: 'src/engine.mjs', find: "  if (alg === 'none') {", replace: "  if (alg === 'none' && false) {", why: 'alg=none 不再跳过验签', expect: T.E_ALGNONE },
  { id: 'E09', file: 'src/engine.mjs', find: "        ok: false, comparedChars: 0, expectedChars: 0, decision: 'rejected-unknown-algorithm',", replace: "        ok: false, comparedChars: 0, expectedChars: 0, decision: 'invalid',", why: '未知算法的 decision 写成 invalid（与验签失败混在一起）', expect: T.E_FAIL },
  { id: 'E10', file: 'src/engine.mjs', find: '    while (i < limit && expected[i] === presented[i]) i += 1;', replace: '    while (i < limit && expected[i] === presented[i]) i += 2;', why: 'early-exit 循环步长变成 2（comparedChars 算错）', expect: T.E_EARLY },
  { id: 'E11', file: 'src/engine.mjs', find: '    comparedChars = i < limit ? i + 1 : i;', replace: '    comparedChars = i < limit ? i : i;', why: 'early-exit 遇到不等字符时少算 1 个比较字符', expect: T.E_EARLY },
  { id: 'E12', file: 'src/engine.mjs', find: '    comparedChars = i < limit ? i + 1 : i;', replace: '    comparedChars = i < limit ? i + 1 : i + 1;', why: 'early-exit 全匹配 / 空串时多算 1 个比较字符', expect: T.E_EARLY },
  { id: 'E13', file: 'src/engine.mjs', find: '    comparedChars = expected.length;', replace: '    comparedChars = expected.length - 1;', why: 'constant-time 比较字符数少 1', expect: T.E_EARLY },
  { id: 'E14', file: 'src/engine.mjs', find: '    equal = a.length === b.length && timingSafeEqual(a, b);', replace: '    equal = timingSafeEqual(a, b);', why: 'constant-time 路径不先比长度（长度不等时 timingSafeEqual 抛 RangeError）', expect: T.E_FAIL },
  { id: 'E15', file: 'src/engine.mjs', find: "      ok: equal, comparedChars, expectedChars: expected.length, decision: equal ? 'valid' : 'invalid',", replace: "      ok: equal, comparedChars, expectedChars: expected.length, decision: equal ? 'ok' : 'invalid',", why: '验签通过的 decision 写成 ok 而不是 valid', expect: T.E_EVAL },
  { id: 'E16', file: 'src/engine.mjs', find: "    const reason = sig.event.decision === 'rejected-unknown-algorithm' ? 'unknown-algorithm' : 'bad-signature';", replace: "    const reason = sig.event.decision === 'rejected-unknown-algorithm' ? 'bad-signature' : 'unknown-algorithm';", why: '验签失败的拒绝原因写反', expect: T.E_FAIL },
  { id: 'E17', file: 'src/engine.mjs', find: '      if (Math.abs(ageMs) > toleranceMs) {', replace: '      if (Math.abs(ageMs) >= toleranceMs) {', why: 'absolute 窗口边界 > 改成 >=（恰在边界上的请求被拒）', expect: T.E_ABS },
  { id: 'E18', file: 'src/engine.mjs', find: '      if (Math.abs(ageMs) > toleranceMs) {', replace: '      if (ageMs > toleranceMs) {', why: 'absolute 窗口只设上界（过去方向不设界）', expect: T.E_ABS },
  { id: 'E19', file: 'src/engine.mjs', find: '      if (ageMs > toleranceMs) {', replace: '      if (ageMs >= toleranceMs) {', why: 'upper-bound-only 边界 > 改成 >=', expect: T.E_UPPER },
  { id: 'E20', file: 'src/engine.mjs', find: "        decision: ageMs < 0 ? 'accepted-future' : 'accepted-within-window',", replace: "        decision: ageMs < 0 ? 'accepted-within-window' : 'accepted-future',", why: 'upper-bound-only 的未来时间戳 decision 写反', expect: T.E_UPPER },
  { id: 'E21', file: 'src/engine.mjs', find: "  if (eff.timestamp.check === 'enforced') {", replace: "  if (eff.timestamp.check === 'enforced' && false) {", why: '时间戳校验分支永不进入（enforced 也被跳过）', expect: T.E_EVAL },
  { id: 'E22', file: 'src/engine.mjs', find: "    events.push({ step: 'timestamp', at: now, mode: 'none', ageMs, toleranceMs, ok: true, decision: 'skipped-unchecked' });", replace: "    events.push({ step: 'timestamp', at: now, mode: 'none', ageMs, toleranceMs, ok: true, decision: 'skipped' });", why: 'check=none 的 decision 写成 skipped', expect: T.E_UPPER },
  { id: 'E23', file: 'src/engine.mjs', find: '      if (seen[k] <= now) delete seen[k];', replace: '      if (seen[k] < now) delete seen[k];', why: 'nonce 缓存清理条件 <= 改成 <（半开区间变成闭区间，到期时刻仍被拒）', expect: T.E_NONCE },
  { id: 'E24', file: 'src/engine.mjs', find: '    if (Object.prototype.hasOwnProperty.call(seen, request.nonce)) {', replace: '    if (false) {', why: 'nonce 缓存命中判定失效（重放不再被拒）', expect: T.E_NONCE },
  { id: 'E25', file: 'src/engine.mjs', find: '    const expiresAt = now + eff.replay.nonceTtlMs;', replace: '    const expiresAt = now + eff.replay.nonceTtlMs + 1;', why: 'nonce 记入缓存的到期时刻多 1ms', expect: T.E_NONCE },
  { id: 'E26', file: 'src/engine.mjs', find: "      decision: 'recorded-nonce', expiresAt,", replace: "      decision: 'recorded', expiresAt,", why: '记入缓存的 decision 写成 recorded', expect: T.E_NONCE },
  { id: 'E27', file: 'src/engine.mjs', find: "    events.push({ step: 'replay', at: now, mode: 'none', nonce: request.nonce, ok: true, decision: 'skipped-no-cache' });", replace: "    events.push({ step: 'replay', at: now, mode: 'none', nonce: request.nonce, ok: true, decision: 'skipped' });", why: 'mode=none 的 replay decision 写成 skipped', expect: T.E_EVAL },
  { id: 'E28', file: 'src/engine.mjs', find: "  if (scenario === null || typeof scenario !== 'object' || Array.isArray(scenario)) {", replace: "  if (scenario === null || typeof scenario !== 'object') {", why: '数组不再被当作非法场景', expect: T.E_SCEN },
  { id: 'E29', file: 'src/engine.mjs', find: '  if (!SCENARIO_KINDS.includes(scenario.kind)) throw new Error(`未知场景类型：${scenario.kind}`);', replace: '  if (!SCENARIO_KINDS.includes(scenario.kind)) throw new Error(`未知场景：${scenario.kind}`);', why: '未知场景类型的错误消息丢了「类型」', expect: T.E_SCEN },
  { id: 'E30', file: 'src/engine.mjs', find: "  if (!Array.isArray(scenario.steps) || scenario.steps.length === 0) throw new Error('场景至少需要一步请求');", replace: "  if (!Array.isArray(scenario.steps)) throw new Error('场景至少需要一步请求');", why: '空 steps 不再被拒', expect: T.E_SCEN },
  { id: 'E31', file: 'src/engine.mjs', find: "    if (s === null || typeof s !== 'object' || Array.isArray(s)) throw new Error('场景步骤必须是对象');", replace: "    if (s === null || typeof s !== 'object') throw new Error('场景步骤必须是对象');", why: '数组步骤不再被当作非法步骤', expect: T.E_SCEN },
  { id: 'E32', file: 'src/engine.mjs', find: "    if (s.request === null || typeof s.request !== 'object' || Array.isArray(s.request)) throw new Error('场景步骤缺少 request 对象');", replace: "    if (s.request === undefined) throw new Error('场景步骤缺少 request 对象');", why: 'request 为 null / 数组时不再被拒', expect: T.E_SCEN },
  { id: 'E33', file: 'src/engine.mjs', find: "    if (!Number.isInteger(s.now)) throw new Error('场景步骤的 now 必须是整数毫秒时间戳');", replace: "    if (s.now === undefined) throw new Error('场景步骤的 now 必须是整数毫秒时间戳');", why: '非整数 now（1.5）不再被拒', expect: T.E_SCEN },
  { id: 'E34', file: 'src/engine.mjs', find: "      actor: s.actor ?? 'client',", replace: "      actor: s.actor ?? 'sender',", why: '缺省 actor 从 client 变成 sender', expect: T.E_SIM },
  { id: 'E35', file: 'src/engine.mjs', find: '      request: { ...s.request },', replace: '      request: s.request,', why: 'simulate 直接引用调用方的 request 对象（不复制）', expect: T.E_SIM },
  { id: 'E36', file: 'src/engine.mjs', find: '    events.push(...r.events);', replace: '    events.push(r.events);', why: '扁平事件时间线把数组本身塞进去（不展开）', expect: T.E_SIM },
  { id: 'E37', file: 'src/engine.mjs', find: '  return { kind: scenario.kind, steps, events, accepted: steps[steps.length - 1].accepted };', replace: '  return { kind: scenario.kind, steps, events, accepted: false };', why: 'simulate 的 accepted 恒为 false', expect: T.E_SIM },

  // ── src/proof.mjs ────────────────────────────────────────────
  { id: 'F01', file: 'src/proof.mjs', find: "    add(`OPAQUE-${name}`, `${name} 的行为已声明`, 'unproven', `${name} 标为 opaque：该处行为未声明，无法证明`);", replace: '    void name;', why: 'opaque dial 不再生成 OPAQUE 义务', expect: T.F_OPAQUE },
  { id: 'F02', file: 'src/proof.mjs', find: "    add(id, claim, 'unproven', `${list.join('、')} 标为 opaque：该义务无法证明`);\n    return true;", replace: "    add(id, claim, 'unproven', `${list.join('、')} 标为 opaque：该义务无法证明`);\n    return false;", why: 'blocked 义务加了却返回 false（继续往下再 add 一条同 id 义务）', expect: T.F_OPAQUE },
  { id: 'F03', file: 'src/proof.mjs', find: "      add('P-ALG-FIXED', C101, 'unsound', 'scheme.algorithmSource=header-trusted：验签按请求头 X-Sig-Alg 选算法，攻击者声明 none 即跳过验签');", replace: "      add('P-ALG-FIXED', C101, 'sound', 'scheme.algorithmSource=header-trusted：验签按请求头 X-Sig-Alg 选算法，攻击者声明 none 即跳过验签');", why: 'P-ALG-FIXED 对 header-trusted 判 sound（证明漏报）', expect: T.F_SINGLE },
  { id: 'F04', file: 'src/proof.mjs', find: "      add('P-ALG-FIXED', C101, 'sound', 'scheme.algorithmSource=policy-fixed：验签只用策略声明的算法，请求头里的 alg 被忽略');", replace: "      add('P-ALG-FIXED', C101, 'unsound', 'scheme.algorithmSource=policy-fixed：验签只用策略声明的算法，请求头里的 alg 被忽略');", why: 'P-ALG-FIXED 对 policy-fixed 判 unsound', expect: T.F_DEFAULT },
  { id: 'F05', file: 'src/proof.mjs', find: "      add('P-DIGEST-STRENGTH', C102, 'warning', 'scheme.algorithm=hmac-sha1：HMAC-SHA1 摘要只有 160 位且 SHA-1 已不推荐（应使用 hmac-sha256 / hmac-sha512）');", replace: "      add('P-DIGEST-STRENGTH', C102, 'sound', 'scheme.algorithm=hmac-sha1：HMAC-SHA1 摘要只有 160 位且 SHA-1 已不推荐（应使用 hmac-sha256 / hmac-sha512）');", why: 'P-DIGEST-STRENGTH 的提示级偏离被降成 sound', expect: T.F_SINGLE },
  { id: 'F06', file: 'src/proof.mjs', find: "      add('P-DIGEST-STRENGTH', C102, 'sound', `scheme.algorithm=${S.algorithm}：摘要算法不弱于 HMAC-SHA256`);", replace: "      add('P-DIGEST-STRENGTH', C102, 'warning', `scheme.algorithm=${S.algorithm}：摘要算法不弱于 HMAC-SHA256`);", why: 'P-DIGEST-STRENGTH 对 sha256 也报 warning', expect: T.F_DEFAULT },
  { id: 'F07', file: 'src/proof.mjs', find: "      add('P-CONSTANT-TIME', C103, 'warning', 'scheme.comparison=early-exit：逐字符短路比较，首个不等字符即返回，比较耗时可观测（时序侧信道）');", replace: "      add('P-CONSTANT-TIME', C103, 'unsound', 'scheme.comparison=early-exit：逐字符短路比较，首个不等字符即返回，比较耗时可观测（时序侧信道）');", why: 'P-CONSTANT-TIME 的提示级偏离被升级成 unsound（提示会改变结论）', expect: T.F_SINGLE },
  { id: 'F08', file: 'src/proof.mjs', find: "      add('P-CONSTANT-TIME', C103, 'sound', 'scheme.comparison=constant-time：总是比较全部摘要字符（timingSafeEqual）');", replace: "      add('P-CONSTANT-TIME', C103, 'warning', 'scheme.comparison=constant-time：总是比较全部摘要字符（timingSafeEqual）');", why: 'P-CONSTANT-TIME 对 constant-time 也报 warning', expect: T.F_DEFAULT },
  { id: 'F09', file: 'src/proof.mjs', find: "      add('P-PAYLOAD-FULL', C104, 'unsound', 'payload.scope=partial：签名输入只含 id，amount 与 nonce 被改写后原签名仍通过');", replace: "      add('P-PAYLOAD-FULL', C104, 'sound', 'payload.scope=partial：签名输入只含 id，amount 与 nonce 被改写后原签名仍通过');", why: 'P-PAYLOAD-FULL 对 partial 判 sound', expect: T.F_SINGLE },
  { id: 'F10', file: 'src/proof.mjs', find: "      add('P-PAYLOAD-FULL', C104, 'sound', 'payload.scope=full：id / amount / nonce 都在签名输入内');", replace: "      add('P-PAYLOAD-FULL', C104, 'unsound', 'payload.scope=full：id / amount / nonce 都在签名输入内');", why: 'P-PAYLOAD-FULL 对 full 判 unsound', expect: T.F_DEFAULT },
  { id: 'F11', file: 'src/proof.mjs', find: "      add('P-TIMESTAMP-SIGNED', C105, 'unsound', 'timestamp.binding=unsigned：ts 不在签名输入内，已过期请求改写时间戳后原签名仍有效');", replace: "      add('P-TIMESTAMP-SIGNED', C105, 'sound', 'timestamp.binding=unsigned：ts 不在签名输入内，已过期请求改写时间戳后原签名仍有效');", why: 'P-TIMESTAMP-SIGNED 对 unsigned 判 sound', expect: T.F_SINGLE },
  { id: 'F12', file: 'src/proof.mjs', find: "      add('P-TIMESTAMP-SIGNED', C105, 'sound', 'timestamp.binding=signed：ts 进签名输入，改写时间戳会使签名失效');", replace: "      add('P-TIMESTAMP-SIGNED', C105, 'unsound', 'timestamp.binding=signed：ts 进签名输入，改写时间戳会使签名失效');", why: 'P-TIMESTAMP-SIGNED 对 signed 判 unsound', expect: T.F_DEFAULT },
  { id: 'F13', file: 'src/proof.mjs', find: "      add('P-TIMESTAMP-CHECKED', C106, 'unsound', 'timestamp.check=none：不校验时间戳，捕获到的请求任意久之后重放仍被接受');", replace: "      add('P-TIMESTAMP-CHECKED', C106, 'sound', 'timestamp.check=none：不校验时间戳，捕获到的请求任意久之后重放仍被接受');", why: 'P-TIMESTAMP-CHECKED 对 check=none 判 sound', expect: T.F_SINGLE },
  { id: 'F14', file: 'src/proof.mjs', find: "      add('P-TIMESTAMP-CHECKED', C106, 'sound', 'timestamp.check=enforced：每个请求都按窗口校验时间戳');", replace: "      add('P-TIMESTAMP-CHECKED', C106, 'unsound', 'timestamp.check=enforced：每个请求都按窗口校验时间戳');", why: 'P-TIMESTAMP-CHECKED 对 enforced 判 unsound', expect: T.F_DEFAULT },
  { id: 'F15', file: 'src/proof.mjs', find: "      add('P-WINDOW-BOUNDED', C107, 'sound', 'timestamp.check=none（见 P-TIMESTAMP-CHECKED）：时间戳根本不校验，窗口边界无从谈起');", replace: "      add('P-WINDOW-BOUNDED', C107, 'unsound', 'timestamp.check=none（见 P-TIMESTAMP-CHECKED）：时间戳根本不校验，窗口边界无从谈起');", why: 'check=none 的关闭路径被打破（P-WINDOW-BOUNDED 也报 unsound）', expect: T.F_CLOSED },
  { id: 'F16', file: 'src/proof.mjs', find: "      add('P-WINDOW-BOUNDED', C107, 'sound', `timestamp.window=absolute：|now - ts| > toleranceMs=${T.toleranceMs} 即拒绝（过去与未来都设界）`);", replace: "      add('P-WINDOW-BOUNDED', C107, 'unsound', `timestamp.window=absolute：|now - ts| > toleranceMs=${T.toleranceMs} 即拒绝（过去与未来都设界）`);", why: 'P-WINDOW-BOUNDED 对 absolute 判 unsound', expect: T.F_DEFAULT },
  { id: 'F17', file: 'src/proof.mjs', find: "      add('P-WINDOW-BOUNDED', C107, 'unsound', `timestamp.window=upper-bound-only：只拒绝 now - ts > ${T.toleranceMs}，远未来时间戳（age 为负）被接受，捕获后可在窗口之外继续重放`);", replace: "      add('P-WINDOW-BOUNDED', C107, 'sound', `timestamp.window=upper-bound-only：只拒绝 now - ts > ${T.toleranceMs}，远未来时间戳（age 为负）被接受，捕获后可在窗口之外继续重放`);", why: 'P-WINDOW-BOUNDED 对 upper-bound-only 判 sound', expect: T.F_SINGLE },
  { id: 'F18', file: 'src/proof.mjs', find: "      add('P-NONCE-COVER', C108, 'sound', 'replay.mode=none：未启用 nonce 缓存，重复请求只受时间戳窗口约束');", replace: "      add('P-NONCE-COVER', C108, 'unsound', 'replay.mode=none：未启用 nonce 缓存，重复请求只受时间戳窗口约束');", why: 'replay.mode=none 的关闭路径被打破（P-NONCE-COVER 也报 unsound）', expect: T.F_CLOSED },
  { id: 'F19', file: 'src/proof.mjs', find: '    } else if (R.nonceTtlMs >= T.toleranceMs) {', replace: '    } else if (R.nonceTtlMs > T.toleranceMs) {', why: 'P-NONCE-COVER 边界 >= 改成 >（nonceTtlMs==toleranceMs 时证明说 unsound）', expect: T.F_BOUND },
  { id: 'F20', file: 'src/proof.mjs', find: "      add('P-NONCE-COVER', C108, 'unsound', `replay.nonceTtlMs=${R.nonceTtlMs} < timestamp.toleranceMs=${T.toleranceMs}：nonce 在 t+${R.nonceTtlMs} 过期，时间戳到 t+${T.toleranceMs} 才失效，中间 ${T.toleranceMs - R.nonceTtlMs}ms 的空档里同一请求重放被接受`);", replace: "      add('P-NONCE-COVER', C108, 'unsound', `replay.nonceTtlMs=${R.nonceTtlMs} < timestamp.toleranceMs=${T.toleranceMs}：nonce 在 t+${R.nonceTtlMs} 过期，时间戳到 t+${T.toleranceMs} 才失效，中间 ${T.toleranceMs - R.nonceTtlMs + 1}ms 的空档里同一请求重放被接受`);", why: 'P-NONCE-COVER 的空档宽度算错 1ms', expect: T.F_BOUND },
  { id: 'F21', file: 'src/proof.mjs', find: "      add('P-NONCE-SIGNED', C109, 'unsound', 'payload.scope=partial 且 replay.mode=nonce-cache：nonce 不在签名输入内，攻击者改写成新值即缓存未命中，已接受过的请求重放被接受');", replace: "      add('P-NONCE-SIGNED', C109, 'sound', 'payload.scope=partial 且 replay.mode=nonce-cache：nonce 不在签名输入内，攻击者改写成新值即缓存未命中，已接受过的请求重放被接受');", why: 'P-NONCE-SIGNED 对 partial+nonce-cache 判 sound', expect: T.F_SINGLE },
  { id: 'F22', file: 'src/proof.mjs', find: "      add('P-NONCE-SIGNED', C109, 'sound', 'payload.scope=full：nonce 在签名输入内，改写 nonce 会使签名失效');", replace: "      add('P-NONCE-SIGNED', C109, 'unsound', 'payload.scope=full：nonce 在签名输入内，改写 nonce 会使签名失效');", why: 'P-NONCE-SIGNED 对 full 判 unsound', expect: T.F_CLOSED },
  { id: 'F23', file: 'src/proof.mjs', find: '  if (K.lengthBytes >= 32) {', replace: '  if (K.lengthBytes > 32) {', why: 'P-SECRET-LENGTH 边界 >= 改成 >（32 字节被报 warning）', expect: T.F_BOUND },
  { id: 'F24', file: 'src/proof.mjs', find: "    add('P-SECRET-LENGTH', C110, 'warning', `secret.lengthBytes=${K.lengthBytes} < 32：HMAC 密钥熵不足（建议至少 32 字节随机密钥）`);", replace: "    add('P-SECRET-LENGTH', C110, 'sound', `secret.lengthBytes=${K.lengthBytes} < 32：HMAC 密钥熵不足（建议至少 32 字节随机密钥）`);", why: 'P-SECRET-LENGTH 的提示级偏离被降成 sound', expect: T.F_SINGLE },
  { id: 'F25', file: 'src/proof.mjs', find: '    status: combineProofStatuses(obligations.map((o) => o.status)),', replace: "    status: 'sound',", why: '结构证明总状态恒为 sound（不合成各义务状态）', expect: T.F_SINGLE },
  { id: 'F26', file: 'src/proof.mjs', find: '  const opaque = opaqueDials(policy);', replace: '  const opaque = [];', why: '结构证明不报告 opaque dial', expect: T.F_OPAQUE },
  { id: 'F27', file: 'src/proof.mjs', find: '    const list = pairs.filter(([s, d]) => op(policy[s]?.[d])).map(([s, d]) => `${s}.${d}`);', replace: '    const list = pairs.filter(([s, d]) => !op(policy[s]?.[d])).map(([s, d]) => `${s}.${d}`);', why: 'blocked 的 opaque 判定写反（非 opaque 也被判 unproven）', expect: T.F_DEFAULT },

  // ── src/witness.mjs ──────────────────────────────────────────
  { id: 'W01', file: 'src/witness.mjs', find: "  SP101: 'alg-none',", replace: "  SP101: 'alg-none-x',", why: 'KIND_OF_CODE 的 SP101 形态与规则表不一致', expect: T.W_KIND },
  { id: 'W02', file: 'src/witness.mjs', find: "  return v !== undefined && v !== 'opaque' && v !== DEFAULTS[name];", replace: "  return v !== undefined && v !== DEFAULTS[name];", why: 'isDeviant 把 opaque 也当成偏离（会拿 opaque 做归因）', expect: T.W_DEVIANT },
  { id: 'W03', file: 'src/witness.mjs', find: "export function resetDial(policy, name) {\n  if (!DIAL_NAMES.includes(name)) throw new Error(`未知 dial：${name}`);", replace: 'export function resetDial(policy, name) {\n  if (!DIAL_NAMES.includes(name)) return policy;', why: 'resetDial 对未知 dial 静默返回原策略', expect: T.W_DEVIANT },
  { id: 'W04', file: 'src/witness.mjs', find: "export function isolateDial(policy, name) {\n  if (!DIAL_NAMES.includes(name)) throw new Error(`未知 dial：${name}`);", replace: 'export function isolateDial(policy, name) {\n  if (!DIAL_NAMES.includes(name)) return policy;', why: 'isolateDial 对未知 dial 静默返回原策略', expect: T.W_DEVIANT },
  { id: 'W05', file: 'src/witness.mjs', find: '    if (d === name || SCENARIO_DIALS.has(d)) continue;', replace: '    if (d === name) continue;', why: 'isolateDial 把场景前提 dial（replay.mode / timestamp.check）也复位了', expect: T.W_DEVIANT },
  { id: 'W06', file: 'src/witness.mjs', find: '  if (!holds(policy)) return null;', replace: "  if (!holds(policy)) return { root: candidates[0], necessity: 'controlled' };", why: '谓词不成立时也硬造一条归因', expect: T.W_NEC },
  { id: 'W07', file: 'src/witness.mjs', find: "    if (!holds(resetDial(policy, name))) return { root: name, necessity: 'controlled' };", replace: "    if (!holds(resetDial(policy, name))) return { root: name, necessity: 'masked' };", why: '受控路径被标成 masked', expect: T.W_NEC },
  { id: 'W08', file: 'src/witness.mjs', find: "      return { root: name, necessity: 'masked' };", replace: "      return { root: name, necessity: 'controlled' };", why: '受遮蔽路径被标成 controlled', expect: T.W_NEC },
  { id: 'W09', file: 'src/witness.mjs', find: '    if (isDeviant(iso, name) && holds(iso) && !holds(resetDial(iso, name))) {', replace: '    if (isDeviant(iso, name) && holds(iso) && holds(resetDial(iso, name))) {', why: 'masked 的受控条件写反（复位后仍成立才算 masked）', expect: T.W_NEC },
  { id: 'W10', file: 'src/witness.mjs', find: "    if (!isDeviant(policy, name)) continue;\n    if (!holds(resetDial(policy, name))) return { root: name, necessity: 'controlled' };", replace: "    if (isDeviant(policy, name)) continue;\n    if (!holds(resetDial(policy, name))) return { root: name, necessity: 'controlled' };", why: '受控路径循环跳过偏离 dial（只看没偏离的 dial，永远找不到根因）', expect: T.W_NEC },
  { id: 'W11', file: 'src/witness.mjs', find: "      steps: [{ actor: 'attacker', now: T0, request: { id: 'evt_1', amount: 100, nonce: 'n_1', ts: T0, alg: 'none', signature: '' } }],", replace: "      steps: [{ actor: 'attacker', now: T0, request: { id: 'evt_1', amount: 100, nonce: 'n_1', ts: T0, alg: 'hmac-sha256', signature: '' } }],", why: 'alg-none 场景的请求头算法写成 hmac-sha256', expect: T.W_BUILD },
  { id: 'W12', file: 'src/witness.mjs', find: "    const first = signed.signature[0] === '0' ? '1' : '0';", replace: '    const first = signed.signature[0];', why: 'timing-compare 场景原样保留签名首字符（签名没被改坏）', expect: T.W_BUILD },
  { id: 'W13', file: 'src/witness.mjs', find: "    return { kind, steps: [{ actor: 'attacker', now: T0, request: { ...signed, amount: 999999, nonce: 'n_2' } }] };", replace: "    return { kind, steps: [{ actor: 'attacker', now: T0, request: { ...signed, amount: 999998, nonce: 'n_2' } }] };", why: 'tampered-field 场景篡改后的 amount 少 1', expect: T.W_BUILD },
  { id: 'W14', file: 'src/witness.mjs', find: '    const oldTs = T0 - tol - 3600000;', replace: '    const oldTs = T0 - tol - 3600001;', why: 'rewritten-timestamp 场景的原始时间戳多过期 1ms', expect: T.W_BUILD },
  { id: 'W15', file: 'src/witness.mjs', find: "    const delay = (eff.replay.mode === 'nonce-cache' ? eff.replay.nonceTtlMs : tol) + 60000;", replace: "    const delay = (eff.replay.mode === 'nonce-cache' ? eff.replay.nonceTtlMs : tol) + 60001;", why: 'stale-replay 场景的重放延迟多 1ms', expect: T.W_BUILD },
  { id: 'W16', file: 'src/witness.mjs', find: '    const fut = signRequest(policy, { ...base, ts: T0 + 86400000 });', replace: '    const fut = signRequest(policy, { ...base, ts: T0 + 86400001 });', why: 'future-dated 场景的未来时间戳多 1ms', expect: T.W_BUILD },
  { id: 'W17', file: 'src/witness.mjs', find: "        { actor: 'attacker', now: T0 + eff.replay.nonceTtlMs + 1, request: signed },", replace: "        { actor: 'attacker', now: T0 + eff.replay.nonceTtlMs, request: signed },", why: 'nonce-gap-replay 场景的重放时刻提前 1ms（落在缓存未过期的点上）', expect: T.W_FP108 },
  { id: 'W18', file: 'src/witness.mjs', find: "        { actor: 'attacker', now: T0 + 1, request: { ...signed, nonce: 'n_2' } },", replace: "        { actor: 'attacker', now: T0 + 2, request: { ...signed, nonce: 'n_2' } },", why: 'nonce-rewrite-replay 场景的重放时刻推后 1ms', expect: T.W_FP109 },
  { id: 'W19', file: 'src/witness.mjs', find: "        return s.accepted === true && ev(s, 'signature').decision === 'accepted-alg-none';", replace: "        return s.accepted === true && ev(s, 'signature').decision === 'valid';", why: 'SP101 探针认错了验签 decision', expect: T.W_EIGHT },
  { id: 'W20', file: 'src/witness.mjs', find: "        return s.accepted === true && ev(s, 'signature').digest === 'sha1';", replace: "        return s.accepted === true && ev(s, 'signature').digest === 'sha256';", why: 'SP102 探针要求摘要为 sha256（与弱摘要的事实相反）', expect: T.W_EIGHT },
  { id: 'W21', file: 'src/witness.mjs', find: "        return e.ok === false && e.comparedChars === 1 && e.expectedChars > 1;", replace: "        return e.ok === false && e.comparedChars === 2 && e.expectedChars > 1;", why: 'SP103 探针要求 comparedChars=2（首字符不等时实际只比较 1 个）', expect: T.W_EIGHT },
  { id: 'W22', file: 'src/witness.mjs', find: "        return s.accepted === true && s.request.amount !== 100 && ev(s, 'signature').ok === true;", replace: "        return s.accepted === true && s.request.amount === 100 && ev(s, 'signature').ok === true;", why: 'SP104 探针条件写反（要求 amount 没被改）', expect: T.W_EIGHT },
  { id: 'W23', file: 'src/witness.mjs', find: "        return s.accepted === true && ev(s, 'signature').ok === true\n          && typeof s.request.signedTs === 'number' && s.request.ts !== s.request.signedTs;", replace: "        return s.accepted === true && ev(s, 'signature').ok === true\n          && typeof s.request.signedTs === 'number' && s.request.ts === s.request.signedTs;", why: 'SP105 探针要求 ts 等于 signedTs（时间戳没被改写）', expect: T.W_EIGHT },
  { id: 'W24', file: 'src/witness.mjs', find: "          && ev(s, 'timestamp').decision === 'skipped-unchecked';", replace: "          && ev(s, 'timestamp').decision === 'accepted-within-window';", why: 'SP106 探针要求时间戳被校验过（与 check=none 的事实相反）', expect: T.W_EIGHT },
  { id: 'W25', file: 'src/witness.mjs', find: "        return s.accepted === true && ev(s, 'timestamp').decision === 'accepted-future';", replace: "        return s.accepted === true && ev(s, 'timestamp').decision === 'accepted-within-window';", why: 'SP107 探针认错了未来时间戳的 decision', expect: T.W_EIGHT },
  { id: 'W26', file: 'src/witness.mjs', find: "          && ev(s, 'replay').decision === 'recorded-nonce' && ev(s, 'timestamp').decision === 'accepted-within-window';", replace: "          && ev(s, 'replay').decision === 'recorded-nonce' && ev(s, 'timestamp').decision === 'accepted-future';", why: 'SP108 探针要求时间戳是 accepted-future（非空档场景）', expect: T.W_EIGHT },
  { id: 'W27', file: 'src/witness.mjs', find: "      ['replay.nonceTtlMs', 'timestamp.toleranceMs'],", replace: "      ['timestamp.toleranceMs'],", why: 'SP108 候选根因漏了 replay.nonceTtlMs（只偏 TTL 的夹具归因不到）', expect: T.W_FP108 },
  { id: 'W28', file: 'src/witness.mjs', find: "          && ev(s, 'replay').decision === 'recorded-nonce' && s.request.nonce !== first(res).request.nonce;", replace: "          && ev(s, 'replay').decision === 'recorded-nonce' && s.request.nonce === first(res).request.nonce;", why: 'SP109 探针要求重放时 nonce 没被改写', expect: T.W_FP109 },
  { id: 'W29', file: 'src/witness.mjs', find: "        return s.accepted === true && ev(s, 'signature').secretBytes < 32;", replace: "        return s.accepted === true && ev(s, 'signature').secretBytes > 32;", why: 'SP110 探针的密钥长度方向写反', expect: T.W_EIGHT },
  { id: 'W30', file: 'src/witness.mjs', find: "    if (probe.relevant.some(([s, d]) => policy[s][d] === 'opaque')) continue;", replace: "    if (!probe.relevant.some(([s, d]) => policy[s][d] === 'opaque')) continue;", why: 'opaque 跳过条件写反（不相关的探针全被跳过）', expect: T.W_OPAQUE },
  { id: 'W31', file: 'src/witness.mjs', find: '    if (!holds(policy)) continue;', replace: '    if (holds(policy)) continue;', why: 'holds 判定写反（成立的探针被跳过、不成立的被留下）', expect: T.W_EIGHT },
  { id: 'W32', file: 'src/witness.mjs', find: "    const evalPolicy = nec.necessity === 'masked' ? isolateDial(policy, nec.root) : policy;", replace: '    const evalPolicy = policy;', why: 'masked 见证不用隔离后的策略求值（场景与归因对不上）', expect: T.W_FP108 },
  { id: 'W33', file: 'src/witness.mjs', find: '        kind: KIND_OF_CODE[probe.code],', replace: '        kind: probe.code,', why: '见证形态写成规则码而不是 KIND_OF_CODE 的形态名', expect: T.W_EIGHT },
  { id: 'W34', file: 'src/witness.mjs', find: '        rootDial: nec.root,', replace: '        rootDial: probe.code,', why: '根因 dial 写成规则码', expect: T.W_SCEN },
  { id: 'W35', file: 'src/witness.mjs', find: '        necessity: nec.necessity,', replace: "        necessity: 'controlled',", why: '归因必要性一律写成 controlled（masked 丢失）', expect: T.W_FP108 },
  { id: 'W36', file: 'src/witness.mjs', find: '    const { events, ...observation } = res;', replace: '    const observation = res;', why: 'observation 里多带了 events（与 simulate 的返回不再区分）', expect: T.W_SCEN },
  { id: 'W37', file: 'src/witness.mjs', find: '      message: probe.message(res, scenario),', replace: '      message: probe.message(res, scenario).slice(0, 1),', why: '见证说明被截断成 1 个字符', expect: T.W_EIGHT },
  { id: 'W38', file: 'src/witness.mjs', find: '        trace: events,', replace: '        trace: [],', why: '见证的 trace 为空（事件时间线丢失）', expect: T.W_SCEN },
  { id: 'W39', file: 'src/witness.mjs', find: '  const signed = signRequest(policy, base);', replace: '  const signed = signRequest(policy, { ...base, amount: 101 });', why: 'buildScenario 的诚实请求 amount 不是 100', expect: T.W_BUILD },

  // ── src/audit.mjs ────────────────────────────────────────────
  { id: 'A01', file: 'src/audit.mjs', find: "  'P-PAYLOAD-FULL': ['SP104'],", replace: "  'P-PAYLOAD-FULL': ['SP105'],", why: 'P-PAYLOAD-FULL 义务映射到 SP105（载荷篡改被报成时间戳未签名）', expect: T.A_SINGLE },
  { id: 'A02', file: 'src/audit.mjs', find: '    byCode.set(w.code, finding(w.code, w.witness.rootDial ?? w.witness.kind, w.message, w.witness));', replace: '    byCode.set(w.code, finding(w.code, w.witness.rootDial ?? w.witness.kind, w.message));', why: '见证合成发现时丢掉 witness 载荷', expect: T.A_SINGLE },
  { id: 'A03', file: 'src/audit.mjs', find: '  const contradiction = crossCheck(proof, witnesses, [...byCode.values()]);', replace: '  const contradiction = crossCheck(proof, [], [...byCode.values()]);', why: '交叉核对拿空见证表去对（正常策略也会报 SP112）', expect: T.A_SINGLE },
  { id: 'A04', file: 'src/audit.mjs', find: '  if (opaque.length > 0) {', replace: '  if (opaque.length > 1) {', why: '只有一个 opaque dial 时不发 SP111（弃权被漏掉）', expect: T.A_OPAQUE },
  { id: 'A05', file: 'src/audit.mjs', find: '  findings.sort((a, b) => (RULE_ORDER.get(a.code) ?? 999) - (RULE_ORDER.get(b.code) ?? 999));', replace: '  findings.sort((a, b) => (RULE_ORDER.get(b.code) ?? 999) - (RULE_ORDER.get(a.code) ?? 999));', why: '发现排序变成倒序', expect: T.A_ORDER },
  { id: 'A06', file: 'src/audit.mjs', find: '    verdict: verdictFromFindings(findings),', replace: "    verdict: 'sound',", why: '结论不按发现合成（恒为 sound）', expect: T.A_SINGLE },
  { id: 'A07', file: 'src/audit.mjs', find: '    proof: { status: proof.status, obligations: proof.obligations },', replace: "    proof: { status: 'sound', obligations: proof.obligations },", why: '审计结果里的证明总状态被改成 sound', expect: T.A_SINGLE },
  { id: 'A08', file: 'src/audit.mjs', find: "    if ((o.status === 'unsound' || o.status === 'warning') && !allowed.some((c) => witnessCodes.has(c))) {", replace: "    if ((o.status === 'unsound') && !allowed.some((c) => witnessCodes.has(c))) {", why: 'crossCheck ① 不再检查提示级义务（warning 无见证被放过）', expect: T.A_CROSS },
  { id: 'A09', file: 'src/audit.mjs', find: "    if (ws.length === 0) {\n      return `${code} 被判为缺陷（${rule.title}），但见证搜索未构造出任何复现`;\n    }", replace: '    if (ws.length === 0) {\n      continue;\n    }', why: 'crossCheck ② 对「有形态要求但零见证」不再报矛盾', expect: T.A_CROSS },
  { id: 'A10', file: 'src/audit.mjs', find: '    if (!ws.some((w) => w.witness?.kind === rule.witnessKind)) {', replace: '    if (false) {', why: 'crossCheck ② 不再核对见证形态', expect: T.A_CROSS },
  { id: 'A11', file: 'src/audit.mjs', find: "  if (breachCodes.size > 0 && proof.status === 'sound') {", replace: "  if (breachCodes.size > 0 && proof.status === 'unsound') {", why: 'crossCheck ③ 的条件写反（证明 sound 却有 breach 见证时漏报）', expect: T.A_CROSS },
  { id: 'A12', file: 'src/audit.mjs', find: "    if (o.status === 'sound' || o.status === 'unproven') {", replace: "    if (o.status === 'sound') {", why: 'crossCheck ④ 不再把 unproven 义务与见证的矛盾当回事', expect: T.A_CROSS },
  { id: 'A13', file: 'src/audit.mjs', find: "      return `结构证明判定 ${obligation} ${o.status === 'warning' ? '存在提示级偏离' : '不成立'}（应发 ${allowed.join(' / ')} 之一），但见证搜索未能复现任何场景：两层证据矛盾`;", replace: "      return `结构证明判定 ${obligation} ${o.status === 'warning' ? '不成立' : '不成立'}（应发 ${allowed.join(' / ')} 之一），但见证搜索未能复现任何场景：两层证据矛盾`;", why: 'crossCheck ① 对 warning 的说明文字丢了「存在提示级偏离」', expect: T.A_CROSS },
  { id: 'A14', file: 'src/audit.mjs', find: "    byCode.set('SP111', finding('SP111', 'policy', `策略声明了模型外行为：${opaque.join('、')}`));", replace: "    byCode.set('SP111', finding('SP111', 'policy', `策略声明了模型外行为：${opaque.join(',')}`));", why: 'SP111 的 opaque dial 列表分隔符从顿号变成逗号', expect: T.A_OPAQUE },
  { id: 'A15', file: 'src/audit.mjs', find: '    const obligationId = CODE_TO_OBLIGATION[code];', replace: '    const obligationId = undefined;', why: 'crossCheck ④ 找不到规则码对应的义务（矛盾被放过）', expect: T.A_CROSS },
  { id: 'A16', file: 'src/audit.mjs', find: '  const witnesses = collectWitnesses(policy);', replace: '  const witnesses = [];', why: '审计不收集见证（只留结构证明的基线发现）', expect: T.A_SINGLE },
  { id: 'A17', file: 'src/audit.mjs', find: "  const opaque = opaqueDials(policy);\n  if (opaque.length > 0) {", replace: "  const opaque = [];\n  if (opaque.length > 0) {", why: '审计结果里的 opaqueDials 恒为空（SP111 消失）', expect: T.A_OPAQUE },
  { id: 'A18', file: 'src/audit.mjs', find: '    policy: policy.name,', replace: "    policy: 'unnamed',", why: '审计结果里的策略名被固定成 unnamed', expect: T.A_SINGLE },

  // ── src/report.mjs ───────────────────────────────────────────
  { id: 'T01', file: 'src/report.mjs', find: "const VERDICT_MARK = { sound: '✔', bypassable: '✘', unproven: '？' };", replace: "const VERDICT_MARK = { sound: '✓', bypassable: '✘', unproven: '？' };", why: 'sound 的结论标记变了（结论行第一屏可见的契约）', expect: T.T_LABEL },
  { id: 'T02', file: 'src/report.mjs', find: "  return { critical: '严重', error: '错误', warning: '提示', unproven: '未决' }[sev] ?? sev;", replace: "  return { critical: '错误', error: '错误', warning: '提示', unproven: '未决' }[sev] ?? sev;", why: 'critical 的严重度标签写成「错误」', expect: T.T_LABEL },
  { id: 'T03', file: 'src/report.mjs', find: "  return LAYER_LABELS[layer]?.split(' ')[0] ?? `${layer}`;", replace: "  return LAYER_LABELS[layer]?.split(' ')[1] ?? `${layer}`;", why: 'layerShort 取了标签的第二段（层级名变成破折号）', expect: T.T_LABEL },
  { id: 'T04', file: 'src/report.mjs', find: '    const parts = [`${st.actor}@t=${st.now}`, `id=${r.id}`, `amount=${r.amount}`, `nonce=${r.nonce}`, `ts=${r.ts}`];', replace: '    const parts = [`${st.actor}@t=${st.now}`, `id=${r.id}`, `amt=${r.amount}`, `nonce=${r.nonce}`, `ts=${r.ts}`];', why: '场景描述里 amount 的字段名写成 amt', expect: T.T_SCEN },
  { id: 'T05', file: 'src/report.mjs', find: '    if (typeof r.signedTs === \'number\') parts.push(`signedTs=${r.signedTs}`);', replace: '    if (typeof r.signedTs === \'string\') parts.push(`signedTs=${r.signedTs}`);', why: 'signedTs 片段永不输出（类型判定写错）', expect: T.T_SCEN },
  { id: 'T06', file: 'src/report.mjs', find: '    if (r.alg !== undefined) parts.push(`alg=${r.alg}`);', replace: '    if (r.alg === undefined) parts.push(`alg=${r.alg}`);', why: 'alg 片段的输出条件写反', expect: T.T_SCEN },
  { id: 'T07', file: 'src/report.mjs', find: "    const sig = typeof r.signature === 'string' && r.signature.length > 0 ? `${r.signature.slice(0, 8)}…` : '（空）';", replace: "    const sig = typeof r.signature === 'string' && r.signature.length > 0 ? `${r.signature.slice(0, 9)}…` : '（空）';", why: '签名摘要截取前 9 位而不是 8 位', expect: T.T_SCEN },
  { id: 'T08', file: 'src/report.mjs', find: "  }).join(' → ');", replace: "  }).join(' -> ');", why: '请求序列的箭头分隔符从 → 变成 ->', expect: T.T_SCEN },
  { id: 'T09', file: 'src/report.mjs', find: "    if (e.decision === 'accepted-alg-none') return `t=${e.at} 验签被跳过：请求头声明算法 none，空签名被接受`;", replace: "    if (e.decision === 'accepted-alg-none') return `t=${e.at} 验签被跳过：请求头声明算法 none，空签名被拒绝`;", why: 'alg=none 事件文案把「被接受」写成「被拒绝」', expect: T.T_EVENT },
  { id: 'T10', file: 'src/report.mjs', find: "    if (e.decision === 'rejected-unknown-algorithm') return `t=${e.at} 验签被拒：请求头声明的算法 ${e.algorithm} 不在支持列表（unknown-algorithm）`;", replace: "    if (e.decision === 'rejected-unknown-algorithm') return `t=${e.at} 验签被拒：请求头声明的算法 ${e.algorithm} 不在支持列表（unknown）`;", why: '未知算法事件文案的 decision 括号变了', expect: T.T_EVENT },
  { id: 'T11', file: 'src/report.mjs', find: '    if (e.ok) return `t=${e.at} 验签通过（${e.algorithm}，比较 ${e.comparedChars}/${e.expectedChars} 字符，密钥 ${e.secretBytes} 字节）`;', replace: '    if (e.ok) return `t=${e.at} 验签通过（${e.algorithm}，比较 ${e.comparedChars}/${e.expectedChars} 字符，密钥 ${e.secretBytes}B）`;', why: '验签通过事件文案的「字节」被缩成 B', expect: T.T_EVENT },
  { id: 'T12', file: 'src/report.mjs', find: '    return `t=${e.at} 验签失败（${e.algorithm}，比较 ${e.comparedChars}/${e.expectedChars} 字符后判定不等）`;', replace: '    return `t=${e.at} 验签失败（${e.algorithm}，比较 ${e.comparedChars}/${e.expectedChars} 字符后判定失败）`;', why: '验签失败事件文案「判定不等」变成「判定失败」', expect: T.T_EVENT },
  { id: 'T13', file: 'src/report.mjs', find: "    if (e.decision === 'skipped-unchecked') return `t=${e.at} 时间戳未校验（age=${e.ageMs}ms）`;", replace: "    if (e.decision === 'skipped-unchecked') return `t=${e.at} 时间戳跳过校验（age=${e.ageMs}ms）`;", why: '时间戳未校验事件文案变了', expect: T.T_EVENT },
  { id: 'T14', file: 'src/report.mjs', find: '        ? `t=${e.at} 时间戳超窗被拒（|age|=${Math.abs(e.ageMs)}ms > ${e.toleranceMs}ms）`', replace: '        ? `t=${e.at} 时间戳超窗被拒（|age|=${e.ageMs}ms > ${e.toleranceMs}ms）`', why: 'absolute 超窗事件文案对负 age 不取绝对值', expect: T.T_EVENT },
  { id: 'T15', file: 'src/report.mjs', find: '        : `t=${e.at} 时间戳超窗被拒（age=${e.ageMs}ms > ${e.toleranceMs}ms）`;', replace: '        : `t=${e.at} 时间戳超窗被拒（age=${e.ageMs}ms >= ${e.toleranceMs}ms）`;', why: 'upper-bound-only 超窗事件文案的比较符变成 >=', expect: T.T_EVENT },
  { id: 'T16', file: 'src/report.mjs', find: "    if (e.decision === 'accepted-future') return `t=${e.at} 未来时间戳被接受（age=${e.ageMs}ms，仅设上界 ${e.toleranceMs}ms）`;", replace: "    if (e.decision === 'accepted-future') return `t=${e.at} 未来时间戳被接受（age=${e.ageMs}ms，只设上界 ${e.toleranceMs}ms）`;", why: '未来时间戳事件文案「仅设上界」变成「只设上界」', expect: T.T_EVENT },
  { id: 'T17', file: 'src/report.mjs', find: '    return `t=${e.at} 时间戳在窗口内（age=${e.ageMs}ms ≤ ${e.toleranceMs}ms）`;', replace: '    return `t=${e.at} 时间戳在窗口内（age=${e.ageMs}ms <= ${e.toleranceMs}ms）`;', why: '窗口内事件文案的 ≤ 变成 <=', expect: T.T_EVENT },
  { id: 'T18', file: 'src/report.mjs', find: "    if (e.decision === 'skipped-no-cache') return `t=${e.at} 未启用 nonce 缓存（nonce=${e.nonce}）`;", replace: "    if (e.decision === 'skipped-no-cache') return `t=${e.at} 没启用 nonce 缓存（nonce=${e.nonce}）`;", why: '未启用缓存事件文案「未启用」变成「没启用」', expect: T.T_EVENT },
  { id: 'T19', file: 'src/report.mjs', find: "    if (e.decision === 'recorded-nonce') return `t=${e.at} nonce=${e.nonce} 记入缓存（到期 ${e.expiresAt}）`;", replace: "    if (e.decision === 'recorded-nonce') return `t=${e.at} nonce=${e.nonce} 写入缓存（到期 ${e.expiresAt}）`;", why: '记入缓存事件文案「记入缓存」变成「写入缓存」', expect: T.T_EVENT },
  { id: 'T20', file: 'src/report.mjs', find: '    return `t=${e.at} nonce=${e.nonce} 已在缓存中（到期 ${e.expiresAt}），重放被拒`;', replace: '    return `t=${e.at} nonce=${e.nonce} 已在缓存中（到期 ${e.expiresAt}），重放拒绝`;', why: '重放被拒事件文案「重放被拒」变成「重放拒绝」', expect: T.T_EVENT },
  { id: 'T21', file: 'src/report.mjs', find: '    return e.accepted ? `t=${e.at} 请求被接受` : `t=${e.at} 请求被拒绝（${e.reason}）`;', replace: '    return e.accepted ? `t=${e.at} 请求被拒绝` : `t=${e.at} 请求被接受（${e.reason}）`;', why: '决定事件文案的接受/拒绝写反', expect: T.T_EVENT },
  { id: 'T22', file: 'src/report.mjs', find: '  return JSON.stringify(e);', replace: '  return String(e);', why: '未知事件回落文案从 JSON 变成 [object Object]', expect: T.T_EVENT },
  { id: 'T23', file: 'src/report.mjs', find: "  return trace.map(eventLabel).join(' → ');", replace: "  return trace.map(eventLabel).join(' -> ');", why: '时间线分隔符从 → 变成 ->', expect: T.T_LABEL },
  { id: 'T24', file: 'src/report.mjs', find: '  out.push(`  [${severityTag(f.severity)}] ${f.code} ${f.title}（${layerShort(f.layer)}）`);', replace: '  out.push(`  [${severityTag(f.severity)}] ${f.code} ${f.title}(${layerShort(f.layer)})`);', why: '发现标题行的全角括号变成半角', expect: T.T_FIRST },
  { id: 'T25', file: 'src/report.mjs', find: '    out.push(`      请求序列：${scenarioLabel(w.scenario)}`);', replace: '    out.push(`      请求序列: ${scenarioLabel(w.scenario)}`);', why: '请求序列行的全角冒号变成半角', expect: T.T_VERBOSE },
  { id: 'T26', file: 'src/report.mjs', find: '    out.push(`      时间线：${traceLine(w.trace)}`);', replace: '    out.push(`      时间线: ${traceLine(w.trace)}`);', why: '时间线行的全角冒号变成半角', expect: T.T_VERBOSE },
  { id: 'T27', file: 'src/report.mjs', find: "      ? '原策略上被其他 dial 遮蔽；隔离该 dial 后独立复现'", replace: "      ? '原策略上被其他 dial 遮蔽'", why: '遮蔽归因文案丢了「隔离该 dial 后独立复现」', expect: T.T_VERBOSE },
  { id: 'T28', file: 'src/report.mjs', find: "      : '只把该 dial 改回默认值，该见证消失（受控）'}`);", replace: "      : '只把该 dial 改回默认值，该见证消失（受控实验）'}`);", why: '受控归因文案变了', expect: T.T_VERBOSE },
  { id: 'T29', file: 'src/report.mjs', find: '      out.push(`      见证类型：${w.kind}`);', replace: '      out.push(`      类型：${w.kind}`);', why: 'verbose 的「见证类型」标签变了', expect: T.T_VERBOSE },
  { id: 'T30', file: 'src/report.mjs', find: "      out.push(`      根因 dial：${w.rootDial ?? '（补充证据）'}`);", replace: "      out.push(`      根因：${w.rootDial ?? '（补充证据）'}`);", why: 'verbose 的「根因 dial」标签变了', expect: T.T_VERBOSE },
  { id: 'T31', file: 'src/report.mjs', find: '  L.push(`结论：${mark} ${result.verdict}（结构证明 ${result.proof.status}｜见证 ${result.witnesses.length} 条｜发现 ${result.findings.length} 条）`);', replace: '  L.push(`结论：${mark} ${result.verdict}（结构证明 ${result.proof.status}｜见证 ${result.witnesses.length} 条｜发现 ${result.findings.length} 项）`);', why: '结论行的「发现 N 条」单位被改成「项」', expect: T.T_FIRST },
  { id: 'T32', file: 'src/report.mjs', find: "    L.push('未发现任何会改变结论的发现。');", replace: "    L.push('未发现任何发现。');", why: '无发现时的说明文案变了', expect: T.T_FIRST },
  { id: 'T33', file: 'src/report.mjs', find: "    const deciding = result.findings.filter((f) => f.severity === 'critical' || f.severity === 'error');", replace: "    const deciding = result.findings.filter((f) => f.severity === 'critical' || f.severity === 'error' || f.severity === 'warning');", why: '提示级发现被归进「会改变结论的发现」分栏', expect: T.T_FIRST },
  { id: 'T34', file: 'src/report.mjs', find: "    const hints = result.findings.filter((f) => f.severity === 'warning');", replace: "    const hints = result.findings.filter((f) => f.severity === 'warning' || f.severity === 'unproven');", why: '未决发现被归进提示分栏（弃权分栏消失）', expect: T.T_FIRST },
  { id: 'T35', file: 'src/report.mjs', find: "    const unproven = result.findings.filter((f) => f.severity === 'unproven');", replace: "    const unproven = result.findings.filter((f) => f.severity === 'critical');", why: '未决分栏的筛选条件写错', expect: T.T_FIRST },
  { id: 'T36', file: 'src/report.mjs', find: "      L.push(`── 会改变结论的发现（${deciding.length}）${'─'.repeat(30)}`);", replace: "      L.push(`── 会改变结论的发现（${deciding.length + 1}）${'─'.repeat(30)}`);", why: '分栏标题里的数量多算 1', expect: T.T_FIRST },
  { id: 'T37', file: 'src/report.mjs', find: "      L.push(`── 提示（${hints.length}）· 不改变结论，仅供排查 ${'─'.repeat(16)}`);", replace: "      L.push(`── 提示（${hints.length}）· 仅供排查 ${'─'.repeat(16)}`);", why: '提示分栏不再声明「不改变结论」', expect: T.T_FIRST },
  { id: 'T38', file: 'src/report.mjs', find: "      L.push(`── 模型外行为与弃权（${unproven.length}）${'─'.repeat(28)}`);", replace: "      L.push(`── 未决发现（${unproven.length}）${'─'.repeat(28)}`);", why: '未决分栏标题变了（不再说「模型外行为与弃权」）', expect: T.T_FIRST },
  { id: 'T39', file: 'src/report.mjs', find: "    L.push(`  声明为 opaque 的 dial：${result.opaqueDials.join('、')}`);", replace: "    L.push(`  opaque dial：${result.opaqueDials.join('、')}`);", why: 'opaque dial 行的标签变了', expect: T.T_OPAQUE },
  { id: 'T40', file: 'src/report.mjs', find: "    L.push('  这些地方的行为无法从策略文本判读；结论为 unproven —— 本工具不把「不知道」当成「没问题」。');", replace: "    L.push('  这些地方的行为无法从策略文本判读；结论为 unproven —— 本工具不把「未知」当成「没问题」。');", why: '弃权说明文案变了（「不知道」被改成「未知」）', expect: T.T_OPAQUE },
  { id: 'T41', file: 'src/report.mjs', find: '  L.push(`退出码：${exit}`);', replace: '  L.push(`退出码 ${exit}`);', why: '退出码行的冒号丢了（屏幕渲染契约）', expect: T.T_FIRST },
  { id: 'T42', file: 'src/report.mjs', find: '  const exit = exitCodeForVerdict(result.verdict);', replace: "  const exit = exitCodeForVerdict('sound');", why: '文本报告的退出码行恒按 sound 计算', expect: T.T_EXIT },
  { id: 'T43', file: 'src/report.mjs', find: "    schema: 'sigproof.report.v1',", replace: "    schema: 'sigproof.report.v2',", why: 'JSON 报告的 schema 版本变成 v2', expect: T.T_JSON },
  { id: 'T44', file: 'src/report.mjs', find: '    exitCode: exitCodeForVerdict(result.verdict),', replace: '    exitCode: 0,', why: 'JSON 报告的 exitCode 恒为 0', expect: T.T_JSON },
  { id: 'T45', file: 'src/report.mjs', find: '    witnessCount: result.witnesses.length,', replace: '    witnessCount: result.findings.length,', why: 'JSON 报告的 witnessCount 错用了 findings.length', expect: T.T_JSON },
  { id: 'T46', file: 'src/report.mjs', find: '    policy: result.policy,\n    verdict: result.verdict,', replace: '    verdict: result.verdict,\n    policy: result.policy,', why: 'JSON 报告顶层键序变了（policy / verdict 对调）', expect: T.T_JSON },
  { id: 'T47', file: 'src/report.mjs', find: '      code: f.code, layer: f.layer, severity: f.severity, title: f.title,', replace: '      code: f.code, severity: f.severity, title: f.title,', why: 'JSON 发现的字段缺了 layer', expect: T.T_JSON },
  { id: 'T48', file: 'src/report.mjs', find: '      ...(f.witness ? { witness: f.witness } : {}),', replace: '      witness: f.witness ?? null,', why: '没有见证的发现也输出 witness: null', expect: T.T_JSON },
  { id: 'T49', file: 'src/report.mjs', find: '  L.push(`# Webhook 签名验证策略审计 — ${result.policy}`);', replace: '  L.push(`# Webhook 签名验证策略审计 - ${result.policy}`);', why: 'Markdown 标题的长破折号变成短横', expect: T.T_MD },
  { id: 'T50', file: 'src/report.mjs', find: '  L.push(`**结论：${result.verdict}**（结构证明 ${result.proof.status}，见证 ${result.witnesses.length} 条，发现 ${result.findings.length} 条）`);', replace: '  L.push(`**结论：${result.verdict}**（结构证明 ${result.proof.status}｜见证 ${result.witnesses.length} 条｜发现 ${result.findings.length} 条）`);', why: 'Markdown 结论行的分隔符变成竖线', expect: T.T_MD },
  { id: 'T51', file: 'src/report.mjs', find: "  L.push('| 义务 | 主张 | 状态 | 说明 |');", replace: "  L.push('| 义务 | 状态 | 主张 | 说明 |');", why: 'Markdown 义务表表头列序变了', expect: T.T_MD },
  { id: 'T52', file: 'src/report.mjs', find: '      L.push(`| \\`${f.code}\\` | ${f.severity} | ${f.layer} | ${f.title} | ${f.message} |`);', replace: '      L.push(`| \\`${f.code}\\` | ${f.layer} | ${f.severity} | ${f.title} | ${f.message} |`);', why: 'Markdown 发现表的严重度与层级列对调', expect: T.T_MD },
  { id: 'T53', file: 'src/report.mjs', find: "    L.push('无。');", replace: "    L.push('无');", why: 'Markdown 无发现时的「无。」少了句号', expect: T.T_MD },
  { id: 'T54', file: 'src/report.mjs', find: '      L.push(`- \\`${w.code}\\` — ${scenarioLabel(w.witness.scenario)}；${w.message}`);', replace: '      L.push(`- \\`${w.code}\\` — ${scenarioLabel(w.witness.scenario)}，${w.message}`);', why: 'Markdown 可复现请求序列行的分号变成逗号', expect: T.T_MD },
  { id: 'T55', file: 'src/report.mjs', find: '      L.push(`  - 根因 dial：\\`${w.witness.rootDial}\\`（${w.witness.necessity}）`);', replace: '      L.push(`  - 根因 dial：${w.witness.rootDial}（${w.witness.necessity}）`);', why: 'Markdown 根因 dial 丢了反引号', expect: T.T_MD },
  { id: 'T56', file: 'src/report.mjs', find: "  if (format === 'markdown' || format === 'md') return renderMarkdown(result);", replace: "  if (format === 'markdown') return renderMarkdown(result);", why: 'render 不再认 md 别名（落到 text）', expect: T.T_RENDER },
  { id: 'T57', file: 'src/report.mjs', find: "  if (format === 'json') return renderJson(result);", replace: "  if (format === 'json') return renderText(result, options);", why: 'render 对 json 也返回文本', expect: T.T_RENDER },
  { id: 'T58', file: 'src/report.mjs', find: '    if (verbose) {', replace: '    if (false) {', why: 'verbose 展开被关掉', expect: T.T_VERBOSE },

  // ── src/cli.mjs ──────────────────────────────────────────────
  { id: 'C01', file: 'src/cli.mjs', find: "    if (a === '--help' || a === '-h') out.help = true;", replace: "    if (a === '--help') out.help = true;", why: '-h 短选项不再被识别', expect: T.C_FLAGS },
  { id: 'C02', file: 'src/cli.mjs', find: "    else if (a === '--version') out.version = true;", replace: "    else if (a === '--ver') out.version = true;", why: '--version 被写成 --ver（版本选项失效）', expect: T.C_VER },
  { id: 'C03', file: 'src/cli.mjs', find: "    else if (a === '--verbose') out.verbose = true;", replace: "    else if (a === '--verb') out.verbose = true;", why: '--verbose 被写成 --verb（展开选项失效）', expect: T.C_FLAGS },
  { id: 'C04', file: 'src/cli.mjs', find: "    else if (a === '--quiet' || a === '-q') out.quiet = true;", replace: "    else if (a === '--quiet') out.quiet = true;", why: '-q 短选项不再被识别', expect: T.C_FLAGS },
  { id: 'C05', file: 'src/cli.mjs', find: "      if (v === undefined) throw new UsageError('--format 需要一个值（text / json / markdown）');", replace: "      if (v === undefined) v = 'text';", why: '--format 缺值时静默回落到 text 而不是报用法错误', expect: T.C_FMT },
  { id: 'C06', file: 'src/cli.mjs', find: "      if (!['text', 'json', 'markdown', 'md'].includes(v)) throw new UsageError(`--format 不支持 ${JSON.stringify(v)}`);", replace: "      if (!['text', 'json', 'markdown'].includes(v)) throw new UsageError(`--format 不支持 ${JSON.stringify(v)}`);", why: '--format 白名单漏了 md', expect: T.C_FMT },
  { id: 'C07', file: 'src/cli.mjs', find: '      throw new UsageError(`不认识的选项：${a}`);', replace: '      throw new UsageError(`未知选项：${a}`);', why: '未知选项的错误消息变了', expect: T.C_FLAGS },
  { id: 'C08', file: 'src/cli.mjs', find: '  out.command = rest[0] ?? null;', replace: "  out.command = rest[0] ?? '';", why: '无子命令时 command 变成空串（走未知子命令分支抛错）', expect: T.C_PARSE },
  { id: 'C09', file: 'src/cli.mjs', find: "  if (out.command === 'audit') out.file = rest[1] ?? null;", replace: "  if (out.command === 'audit') out.file = rest[1] ?? 'policy.json';", why: 'audit 缺文件参数时回落成 policy.json（报读不到文件而不是缺参数）', expect: T.C_FAIL },
  { id: 'C10', file: 'src/cli.mjs', find: "  if (out.command === 'explain') out.code = rest[1] ?? null;", replace: "  if (out.command === 'explain') out.code = rest[1] ?? 'SP101';", why: 'explain 缺规则码时回落成 SP101', expect: T.C_EXPLAIN },
  { id: 'C11', file: 'src/cli.mjs', find: "  if (!path) throw new UsageError('缺少策略文件路径：sigproof audit <policy.json>');", replace: "  if (!path) throw new UsageError('缺少策略文件：sigproof audit <policy.json>');", why: '缺文件路径的错误消息变了', expect: T.C_LOAD },
  { id: 'C12', file: 'src/cli.mjs', find: '    throw new UsageError(`读不到策略文件 ${path}：${e.message}`);', replace: '    throw new PolicyError(`读不到策略文件 ${path}：${e.message}`);', why: '读不到文件被归成 PolicyError 而不是 UsageError', expect: T.C_LOAD },
  { id: 'C13', file: 'src/cli.mjs', find: '    throw new PolicyError(`策略文件不是合法 JSON：${e.message}`);', replace: '    throw new UsageError(`策略文件不是合法 JSON：${e.message}`);', why: '非法 JSON 被归成 UsageError 而不是 PolicyError', expect: T.C_LOAD },
  { id: 'C14', file: 'src/cli.mjs', find: '  return validatePolicy(raw);', replace: '  return raw;', why: 'loadPolicy 不校验归一（返回原始对象）', expect: T.C_LOAD },
  { id: 'C15', file: 'src/cli.mjs', find: '  if (args.version) return { stdout: `sigproof ${VERSION}`, exitCode: EXIT_CODES.SOUND };', replace: '  if (args.version) return { stdout: `sigproof ${VERSION}`, exitCode: EXIT_CODES.BYPASSABLE };', why: '--version 的退出码变成 1', expect: T.C_VER },
  { id: 'C16', file: 'src/cli.mjs', find: '  if (args.help) return { stdout: USAGE, exitCode: EXIT_CODES.SOUND };', replace: '  if (args.help) return { stdout: USAGE, exitCode: EXIT_CODES.USAGE };', why: '--help 的退出码变成 2', expect: T.C_VER },
  { id: 'C17', file: 'src/cli.mjs', find: '  if (args.command === null) return { stdout: USAGE, exitCode: EXIT_CODES.USAGE };', replace: '  if (args.command === null) return { stdout: USAGE, exitCode: EXIT_CODES.SOUND };', why: '无参数时退出码变成 0', expect: T.C_VER },
  { id: 'C18', file: 'src/cli.mjs', find: '      return { stdout: `结论：${result.verdict}\\n退出码：${code}`, exitCode: code };', replace: '      return { stdout: `结论：${result.verdict} 退出码：${code}`, exitCode: code };', why: '--quiet 两行并成一行', expect: T.C_QUIET },
  { id: 'C19', file: 'src/cli.mjs', find: '      const code = exitCodeForVerdict(result.verdict);', replace: '      const code = 0;', why: '--quiet 的退出码恒为 0', expect: T.C_QUIET },
  { id: 'C20', file: 'src/cli.mjs', find: '    return { stdout: render(result, args.format, { verbose: args.verbose }), exitCode: exitCodeForVerdict(result.verdict) };', replace: '    return { stdout: render(result, args.format, { verbose: args.verbose }), exitCode: 0 };', why: 'audit 的退出码恒为 0', expect: T.C_AUDIT },
  { id: 'C21', file: 'src/cli.mjs', find: '{ verbose: args.verbose }', replace: '{ verbose: false }', why: '--verbose 没传给渲染器', expect: T.C_QUIET },
  { id: 'C22', file: 'src/cli.mjs', find: '    return { stdout: renderRules(RULES, args.format), exitCode: EXIT_CODES.SOUND };', replace: "    return { stdout: renderRules(RULES, 'text'), exitCode: EXIT_CODES.SOUND };", why: 'rules 子命令忽略 --format', expect: T.C_RULES },
  { id: 'C23', file: 'src/cli.mjs', find: '    const rule = RULES_BY_CODE.get(args.code.toUpperCase());', replace: '    const rule = RULES_BY_CODE.get(args.code);', why: 'explain 规则码大小写敏感了', expect: T.C_EXPLAIN },
  { id: 'C24', file: 'src/cli.mjs', find: '    if (!rule) throw new UsageError(`未登记的规则码：${args.code}（可用 sigproof rules 查看全部）`);', replace: '    if (!rule) throw new UsageError(`未知的规则码：${args.code}（可用 sigproof rules 查看全部）`);', why: '未登记规则码的错误消息变了', expect: T.C_EXPLAIN },
  { id: 'C25', file: 'src/cli.mjs', find: '  throw new UsageError(`不认识的子命令：${args.command}`);', replace: '  throw new UsageError(`未知子命令：${args.command}`);', why: '未知子命令的错误消息变了', expect: T.C_EXPLAIN },
  { id: 'C26', file: 'src/cli.mjs', find: "  if (format === 'json' || format === 'markdown' || format === 'md') {", replace: "  if (format === 'json') {", why: 'rules 的 markdown/md 格式回落成文本', expect: T.C_RULES },
  { id: 'C27', file: 'src/cli.mjs', find: '      code: r.code, layer: r.layer, severity: r.severity, title: r.title, summary: r.summary, breach: r.breach, witnessKind: r.witnessKind,', replace: '      code: r.code, layer: r.layer, severity: r.severity, title: r.title, summary: r.summary, breach: r.breach,', why: 'rules JSON 缺 witnessKind 字段', expect: T.C_RULES },
  { id: 'C28', file: 'src/cli.mjs', find: "  const L = ['规则码总表（按层级）', ''];", replace: "  const L = ['规则码总表', ''];", why: '规则码总表标题变了', expect: T.C_RULES },
  { id: 'C29', file: 'src/cli.mjs', find: '    L.push(`── ${layer} ──`);', replace: '    L.push(`[${layer}]`);', why: '规则码总表的层级分隔标题变了', expect: T.C_RENDERRULES },
  { id: 'C30', file: 'src/cli.mjs', find: '  L.push(`共 ${rules.length} 条规则码。`);', replace: '  L.push(`共 ${rules.length} 条规则。`);', why: '规则码总表末行的「规则码」少了「码」', expect: T.C_RULES },
  { id: 'C31', file: 'src/cli.mjs', find: "    `严重度：${rule.severity}${rule.severity === 'warning' ? '（提示，不改变结论）' : ''}`,", replace: '    `严重度：${rule.severity}`,', why: 'explain 不再标注 warning 是提示、不改变结论', expect: T.C_RENDERRULES },
  { id: 'C32', file: 'src/cli.mjs', find: "    `是否说明「安全性质被破坏」：${rule.breach ? '是' : '否'}`,", replace: "    `是否说明「安全性质被破坏」：${rule.breach ? '否' : '是'}`,", why: 'explain 的 breach 说明写反', expect: T.C_RENDERRULES },
  { id: 'C33', file: 'src/cli.mjs', find: '      ? `  必须构造出 ${rule.witnessKind} 形态的见证（一个具体请求序列真跑验签求值器），且「只把根因 dial 改回默认值」后该见证消失（受控实验归因）。`', replace: '      ? `  需要构造出 ${rule.witnessKind} 形态的见证（一个具体请求序列真跑验签求值器），且「只把根因 dial 改回默认值」后该见证消失（受控实验归因）。`', why: 'explain 判据文案「必须构造出」被改成「需要构造出」', expect: T.C_RENDERRULES },
  { id: 'C34', file: 'src/cli.mjs', find: "      : '  该规则码由结构证明与见证搜索的交叉核对触发，不需要单独的可复现场景。',", replace: "      : '  该规则码由结构证明与见证搜索的一致性检查触发，不需要单独的可复现场景。',", why: 'explain 对元层规则码的判据文案变了', expect: T.C_RENDERRULES },
  { id: 'C35', file: 'src/cli.mjs', find: "  if (args.command === 'rules') {", replace: "  if (args.command === 'rule') {", why: 'rules 子命令名写错（rules 变成未知子命令）', expect: T.C_RULES },

  // ── bin/sigproof.mjs ─────────────────────────────────────────
  { id: 'B01', file: 'bin/sigproof.mjs', find: '    process.stderr.write(`错误：${e.message}\\n退出码：2\\n`);', replace: '    process.stderr.write(`错误：${e.message}\\n退出码：1\\n`);', why: 'stderr 的退出码行写成 1', expect: T.C_BIN },
  { id: 'B02', file: 'bin/sigproof.mjs', find: '    process.exitCode = 2;', replace: '    process.exitCode = 1;', why: '用法/策略错误的进程退出码变成 1', expect: T.C_BIN },
  { id: 'B03', file: 'bin/sigproof.mjs', find: '  process.exitCode = exitCode;', replace: '  process.exitCode = 0;', why: '进程退出码恒为 0', expect: T.C_BIN },
  { id: 'B04', file: 'bin/sigproof.mjs', find: '    process.stderr.write(`错误：${e.message}\\n退出码：2\\n`);', replace: '    process.stdout.write(`错误：${e.message}\\n退出码：2\\n`);', why: '错误信息写到 stdout 而不是 stderr', expect: T.C_BIN },
  { id: 'B05', file: 'bin/sigproof.mjs', find: '  if (e instanceof UsageError || e instanceof PolicyError) {', replace: '  if (e instanceof UsageError) {', why: 'PolicyError 不再映射到退出码 2（被当未捕获异常抛出）', expect: T.C_BIN },
];

// ── 对账脚本自身的受控实验（铁律 136）─────────────────────────────
// 规则同步门禁如果永远打印「通过」，那它就不是门禁。这里故意把各处对账对象改错。
const SYNC_EXPERIMENTS = [
  {
    id: 'S01',
    why: '把 witness.mjs 的 KIND_OF_CODE 里 SP101 形态改成 alg-none-x（与规则表 witnessKind 不一致）',
    file: 'src/witness.mjs',
    find: "  SP101: 'alg-none',",
    replace: "  SP101: 'alg-none-x',",
  },
  {
    id: 'S02',
    why: '在 audit.mjs 里引用一个未登记的规则码 SP999',
    file: 'src/audit.mjs',
    find: "import { opaqueDials } from './policy.mjs';",
    replace: "import { opaqueDials } from './policy.mjs';\nconst _UNREGISTERED = 'SP999';",
  },
  {
    id: 'S03',
    why: '规则表把 SP112 改名成 SP199（README 里的 SP112 变成已删除码）',
    file: 'src/rules.mjs',
    find: "  { code: 'SP112', layer: 'meta',",
    replace: "  { code: 'SP199', layer: 'meta',",
  },
  {
    id: 'S04',
    why: 'README 里多写一个不存在的规则码 SP999',
    file: 'README.md',
    find: '## 许可',
    replace: '## 许可\n\n另见 SP999。',
  },
  {
    id: 'S05',
    why: '把 LAYER_LABELS 的 secret 键改成 secretX（拒绝密钥层标签缺失）',
    file: 'src/rules.mjs',
    find: "  secret: '密钥层 —— 密钥长度（提示，不改变结论）',",
    replace: "  secretX: '密钥层 —— 密钥长度（提示，不改变结论）',",
  },
  {
    id: 'S06',
    why: '把 SP102 的 witnessKind 删掉（规则表说没有形态，KIND_OF_CODE 里却有）',
    file: 'src/rules.mjs',
    find: "witness: 'fixture', breach: false, witnessKind: 'weak-digest' },",
    replace: "witness: 'fixture', breach: false },",
  },
  {
    id: 'S07',
    why: '让 proof.mjs import 见证层 witness.mjs（同层 L2，不在 L0–L1 允许范围内）—— 结构证明与见证层的独立边界被打破',
    file: 'src/proof.mjs',
    find: "import { opaqueDials } from './policy.mjs';",
    replace: "import { opaqueDials } from './policy.mjs';\nimport { collectWitnesses } from './witness.mjs';",
  },
  {
    id: 'S08',
    why: 'ARCHITECTURE.md 把 report（L4）的允许 import 改成「（无内部依赖）」（与它 import rules.mjs（L0）不符）',
    file: 'ARCHITECTURE.md',
    find: '| L4 | report | L0–L3 |',
    replace: '| L4 | report | （无内部依赖） |',
  },
  {
    id: 'S09',
    why: 'KIND_OF_CODE 多写一个 SP111（规则表里它的 witnessKind 是 null）',
    file: 'src/witness.mjs',
    find: "  SP110: 'short-secret',",
    replace: "  SP110: 'short-secret',\n  SP111: 'empty',",
  },
  {
    id: 'S10',
    why: '规则表把 SP103 的 witnessKind 改成 alg-none（合法形态名但与 KIND_OF_CODE 的 timing-compare 不一致）',
    file: 'src/rules.mjs',
    find: "witness: 'fixture', breach: false, witnessKind: 'timing-compare' },",
    replace: "witness: 'fixture', breach: false, witnessKind: 'alg-none' },",
  },
  {
    id: 'S11',
    why: '规则表把 SP102 的 witness 从 fixture 改成 mutation（带 witnessKind 却不被夹具矩阵触发）',
    file: 'src/rules.mjs',
    find: "witness: 'fixture', breach: false, witnessKind: 'weak-digest' },",
    replace: "witness: 'mutation', breach: false, witnessKind: 'weak-digest' },",
  },
  {
    id: 'S12',
    why: '规则表把 SP112 的 witness 从 mutation 改成 fixture（声明要夹具命中，但没有任何夹具会触发它）',
    file: 'src/rules.mjs',
    find: "witness: 'mutation', breach: false, witnessKind: null },",
    replace: "witness: 'fixture', breach: false, witnessKind: null },",
  },
  {
    id: 'S13',
    why: 'ARCHITECTURE.md 把 audit（L3）的允许 import 改成 L0–L1（与它 import proof.mjs / witness.mjs（L2）不符）',
    file: 'ARCHITECTURE.md',
    find: '| L3 | audit | L0–L2 |',
    replace: '| L3 | audit | L0–L1 |',
  },
  {
    id: 'S14',
    why: 'ARCHITECTURE.md 的分层表删掉 index 一行（分层表比实际模块旧）',
    file: 'ARCHITECTURE.md',
    find: '| L6 | index | L0–L5 |\n',
    replace: '',
  },
  {
    id: 'S15',
    why: 'KIND_OF_CODE 里把 SP101 写两遍（重复登记，后者会静默覆盖前者）',
    file: 'src/witness.mjs',
    find: "  SP101: 'alg-none',",
    replace: "  SP101: 'alg-none',\n  SP101: 'alg-none',",
  },
  {
    id: 'S16',
    why: 'ARCHITECTURE.md 的分层表把 policy 写进两行（同一模块出现两次）',
    file: 'ARCHITECTURE.md',
    find: '| L1 | policy, engine | L0–L1 |',
    replace: '| L1 | policy, engine | L0–L1 |\n| L1 | policy | L0 |',
  },
  {
    id: 'S17',
    why: '规则表把 SP108 的 witnessKind 改成 stale-replay（合法形态名但与 KIND_OF_CODE 的 nonce-gap-replay 不一致）',
    file: 'src/rules.mjs',
    find: "witness: 'fixture', breach: true, witnessKind: 'nonce-gap-replay' },",
    replace: "witness: 'fixture', breach: true, witnessKind: 'stale-replay' },",
  },
  {
    id: 'S18',
    why: '规则表把 SP104 的 witnessKind 改成 null（KIND_OF_CODE 里却还登记着 tampered-field）',
    file: 'src/rules.mjs',
    find: "witness: 'fixture', breach: true, witnessKind: 'tampered-field' },",
    replace: "witness: 'fixture', breach: true, witnessKind: null },",
  },
  {
    id: 'S19',
    why: '规则表把 SP101 的 witnessKind 改成不存在的形态名 alg-none-typo（KIND_OF_CODE 与 WITNESS_KINDS 都没有）',
    file: 'src/rules.mjs',
    find: "witness: 'fixture', breach: true, witnessKind: 'alg-none' },",
    replace: "witness: 'fixture', breach: true, witnessKind: 'alg-none-typo' },",
  },
];

function cleanEnv() {
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  return env;
}

function runTests(dir) {
  const files = readdirSync(join(dir, 'test')).filter((n) => n.endsWith('.test.mjs')).sort().map((n) => join('test', n));
  const r = spawnSync(process.execPath, ['--test', ...files], {
    cwd: dir,
    encoding: 'utf8',
    env: cleanEnv(),
    maxBuffer: 32 * 1024 * 1024,
  });
  const text = `${r.stdout ?? ''}\n${r.stderr ?? ''}`;
  // TAP 输出把反斜杠转义成 \\、# 转义成 \#；还原后再与 test/ 里的用例名逐字比对（铁律 167）
  const failed = [...text.matchAll(/^not ok \d+ - (.+)$/gm)].map((m) => m[1].trim().replace(/\\(.)/g, '$1'));
  const total = Number((/# tests (\d+)/.exec(text) ?? [])[1] ?? -1);
  const pass = Number((/# pass (\d+)/.exec(text) ?? [])[1] ?? -1);
  return { status: r.status, failed, total, pass, text };
}

const countOf = (haystack, needle) => haystack.split(needle).length - 1;

// ── --lint：只核对 find 唯一性（铁律 159：replace 只替换第一次出现）─────
if (ARG === '--lint') {
  let bad = 0;
  for (const m of MUTATIONS) {
    if (!existsSync(join(ROOT, m.file))) {
      process.stdout.write(`无效 ${m.id} ${m.file} 文件不存在\n`);
      bad += 1;
      continue;
    }
    const n = countOf(readFileSync(join(ROOT, m.file), 'utf8'), m.find);
    if (n !== 1) {
      process.stdout.write(`无效 ${m.id} ${m.file} 出现 ${n} 次：${m.find.slice(0, 60).replace(/\n/g, '\\n')}\n`);
      bad += 1;
    }
  }
  for (const e of SYNC_EXPERIMENTS) {
    if (!existsSync(join(ROOT, e.file))) {
      process.stdout.write(`无效 ${e.id} ${e.file} 文件不存在\n`);
      bad += 1;
      continue;
    }
    const n = countOf(readFileSync(join(ROOT, e.file), 'utf8'), e.find);
    if (n !== 1) {
      process.stdout.write(`无效 ${e.id} ${e.file} 出现 ${n} 次：${e.find.slice(0, 60).replace(/\n/g, '\\n')}\n`);
      bad += 1;
    }
  }
  process.stdout.write(`lint：${MUTATIONS.length} 条变异 + ${SYNC_EXPERIMENTS.length} 条对账实验，find 不唯一 ${bad} 条\n`);
  process.exitCode = bad === 0 ? 0 : 1;
} else {
  // ── 基线 ──────────────────────────────────────────────────────
  const base = runTests(ROOT);
  if (base.status !== 0 || base.failed.length > 0) {
    process.stderr.write(`基线不是全绿（${base.pass}/${base.total}），变异测试无意义：\n${base.failed.join('\n')}\n`);
    process.exit(2);
  }

  const selected = MUTATIONS.filter((m) => picked(m.id));
  const work = mkdtempSync(join(tmpdir(), 'sigproof-mutate-'));
  const rows = [];
  let survived = 0;
  let misdirected = 0;

  try {
    for (const m of selected) {
      const dir = join(work, m.id);
      mkdirSync(dir, { recursive: true });
      for (const sub of ['src', 'test', 'examples', 'bin']) {
        cpSync(join(ROOT, sub), join(dir, sub), { recursive: true });
      }
      cpSync(join(ROOT, 'package.json'), join(dir, 'package.json'));

      const target = join(dir, m.file);
      const before = readFileSync(target, 'utf8');
      const n = countOf(before, m.find);
      if (n !== 1) {
        rows.push({ id: m.id, state: '无效', detail: `变异点在 ${m.file} 里出现 ${n} 次（必须恰好 1 次）：${m.find.slice(0, 48)}` });
        misdirected += 1;
        continue;
      }
      writeFileSync(target, before.replace(m.find, () => m.replace));
      const r = runTests(dir);
      writeFileSync(target, before);

      if (r.status === 0) {
        rows.push({ id: m.id, state: '存活', detail: `${m.why}（${r.pass}/${r.total} 仍全绿）` });
        survived += 1;
        continue;
      }
      const hit = r.failed.some((name) => name === m.expect);
      if (!hit) {
        rows.push({ id: m.id, state: '指错', detail: `${m.why} → 红在：${r.failed.slice(0, 2).join(' / ') || '（未捕获）'}；期望 ${m.expect}` });
        misdirected += 1;
        continue;
      }
      rows.push({ id: m.id, state: '被杀', detail: `${m.why} → ${r.failed.length} 条红，含预期用例` });
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }

  // ── 对账脚本受控实验 ────────────────────────────────────────────
  function runSync(dir) {
    const r = spawnSync(process.execPath, ['scripts/check-rules-sync.mjs'], {
      cwd: dir,
      encoding: 'utf8',
      env: cleanEnv(),
      maxBuffer: 32 * 1024 * 1024,
    });
    return { status: r.status, out: `${r.stdout ?? ''}${r.stderr ?? ''}` };
  }

  const selectedSync = SYNC_EXPERIMENTS.filter((e) => picked(e.id));
  const syncRows = [];
  let syncMissed = 0;
  const work2 = mkdtempSync(join(tmpdir(), 'sigproof-sync-'));
  try {
    for (const e of selectedSync) {
      const dir = join(work2, e.id);
      mkdirSync(dir, { recursive: true });
      for (const sub of ['src', 'scripts', 'test', 'examples', 'bin']) {
        cpSync(join(ROOT, sub), join(dir, sub), { recursive: true });
      }
      for (const f of ['package.json', 'README.md', 'ARCHITECTURE.md']) {
        if (existsSync(join(ROOT, f))) cpSync(join(ROOT, f), join(dir, f));
      }
      const target = join(dir, e.file);
      const before = readFileSync(target, 'utf8');
      const n = countOf(before, e.find);
      if (n !== 1) {
        syncRows.push({ id: e.id, state: '无效', detail: `实验点在 ${e.file} 里出现 ${n} 次（必须恰好 1 次）：${e.find.slice(0, 40)}` });
        syncMissed += 1;
        continue;
      }
      writeFileSync(target, before.replace(e.find, () => e.replace));
      const r = runSync(dir);
      writeFileSync(target, before);
      if (r.status === 0) {
        syncRows.push({ id: e.id, state: '漏检', detail: `${e.why}（sync 仍然退出 0）` });
        syncMissed += 1;
      } else {
        const firstFail = (r.out.match(/· (.+)/) ?? [])[1] ?? '（有失败但没印原因）';
        syncRows.push({ id: e.id, state: '被抓', detail: `${e.why} → ${firstFail}` });
      }
    }
  } finally {
    rmSync(work2, { recursive: true, force: true });
  }

  const out = [];
  out.push('sigproof · 变异测试');
  out.push('');
  out.push(`基线 ${base.pass}/${base.total} 全绿，变异 ${selected.length} 条，对账受控实验 ${selectedSync.length} 条`);
  out.push('');
  out.push('【源码变异】');
  for (const row of rows) {
    out.push(`  ${row.id}  ${row.state.padEnd(2, '　')}  ${row.detail}`);
  }
  out.push('');
  out.push('【对账脚本受控实验】');
  for (const row of syncRows) {
    out.push(`  ${row.id}  ${row.state.padEnd(2, '　')}  ${row.detail}`);
  }
  out.push('');
  out.push(`被杀 ${rows.filter((r) => r.state === '被杀').length} / 存活 ${survived} / 指错 ${misdirected}`
    + ` / 对账漏检 ${syncMissed}`);
  const ok = survived === 0 && misdirected === 0 && syncMissed === 0;
  out.push(ok ? '结论 全部变异被杀，对账脚本的每条断言都能被证伪' : '结论 有变异存活、expect 指错或对账漏检');
  out.push(`退出码 ${ok ? 0 : 1}`);
  process.stdout.write(`${out.join('\n')}\n`);
  process.exitCode = ok ? 0 : 1;
}
