// 纯叶子模块：规则表 + 发现构造函数。零内部 import。
//
// ── 收录纪律（铁律 24/83/160/161）──────────────────────────────
//   ① 每条带见证形态的规则码必须配一个**能把它单独隔离出来**的夹具
//      （examples/fixtures 里各有一条），且该夹具的发现集合里只有这一条
//      （SP109 例外：nonce 不在签名覆盖范围内必然同时是「签名只覆盖部分载荷」，
//       它的夹具 sp109-nonce-not-signed.json 命中 SP104 + SP109，两条都是同一个根因 dial）。
//   ② 严重度只有两档会改变结论：`error` / `critical`。`warning` 是**提示**，
//      不改变结论（SP102 弱摘要、SP103 逐字符短路比较、SP110 短密钥只说明强度/侧信道缺口，
//      在签名覆盖、时间戳绑定、新鲜度与重放窗口都健全时，请求仍不可被伪造或重放）。
//   ③ 故意**不收**的观察：
//      · 时间戳窗口「过宽」（toleranceMs 是策略选择；窗口内重放是文档化的已知边界）；
//      · 密钥存储位置、密钥轮换流程（属于部署审计，不在请求求值模型内）；
//      · 传输层（TLS）、请求体大小限制、日志脱敏 —— 与验签判定无关。

export const LAYERS = ['scheme', 'payload', 'timestamp', 'replay', 'secret', 'meta'];

export const LAYER_LABELS = {
  scheme: '方案层 —— 签名算法来源、摘要强度与比较方式',
  payload: '载荷层 —— 签名覆盖了哪些字段（id / amount / nonce）',
  timestamp: '时间戳层 —— 时间戳是否被签名、是否校验、窗口如何设界',
  replay: '重放层 —— nonce 缓存的保留时长与签名绑定',
  secret: '密钥层 —— 密钥长度（提示，不改变结论）',
  meta: '元层 —— 超出模型或两层证据矛盾时弃权',
};

export const SEVERITIES = ['critical', 'error', 'warning', 'unproven'];
export const DECIDING_SEVERITIES = ['critical', 'error', 'unproven'];

// witness: 'fixture' = 必须被夹具矩阵真实触发；'mutation' = 只在变异 / 注入测试里触发。
// breach: true 表示这条规则本身说明「安全性质被破坏」（结论 bypassable）。
// witnessKind: 该规则码的发现必须伴随的见证形态（交叉核对会验形态）。
export const RULES = [
  // ── 方案层 ────────────────────────────────────────────────────
  { code: 'SP101', layer: 'scheme', severity: 'critical', title: 'algorithm-header-trusted', summary: '签名算法由请求头声明（scheme.algorithmSource=header-trusted）：攻击者发送 X-Sig-Alg: none 与空签名，验签被跳过、请求被接受', witness: 'fixture', breach: true, witnessKind: 'alg-none' },
  { code: 'SP102', layer: 'scheme', severity: 'warning', title: 'weak-digest', summary: '摘要算法为 HMAC-SHA1（scheme.algorithm=hmac-sha1）：摘要只有 160 位且 SHA-1 已不推荐 —— 提示，不改变结论', witness: 'fixture', breach: false, witnessKind: 'weak-digest' },
  { code: 'SP103', layer: 'scheme', severity: 'warning', title: 'early-exit-compare', summary: '签名比较逐字符短路（scheme.comparison=early-exit）：首个字符不等即返回，比较耗时可观测（时序侧信道）—— 提示，不改变结论', witness: 'fixture', breach: false, witnessKind: 'timing-compare' },

  // ── 载荷层 ────────────────────────────────────────────────────
  { code: 'SP104', layer: 'payload', severity: 'critical', title: 'partial-payload-coverage', summary: '签名只覆盖部分载荷（payload.scope=partial，仅覆盖 id）：攻击者把 amount 从 100 改成 999999 并换一个新 nonce，原签名仍然通过、请求被接受', witness: 'fixture', breach: true, witnessKind: 'tampered-field' },

  // ── 时间戳层 ──────────────────────────────────────────────────
  { code: 'SP105', layer: 'timestamp', severity: 'critical', title: 'timestamp-not-signed', summary: '时间戳不在签名覆盖范围内（timestamp.binding=unsigned）：攻击者把已过期请求的时间戳改写成当前时间，新鲜度校验通过、原签名仍然有效', witness: 'fixture', breach: true, witnessKind: 'rewritten-timestamp' },
  { code: 'SP106', layer: 'timestamp', severity: 'critical', title: 'freshness-unchecked', summary: '不校验时间戳新鲜度（timestamp.check=none）：捕获到的请求在任意久之后原样重放仍被接受', witness: 'fixture', breach: true, witnessKind: 'stale-replay' },
  { code: 'SP107', layer: 'timestamp', severity: 'error', title: 'future-window-unbounded', summary: '时间戳窗口只设上界（timestamp.window=upper-bound-only）：时间戳在 24 小时之后的请求当下即被接受，捕获后可在 toleranceMs 之外继续重放', witness: 'fixture', breach: true, witnessKind: 'future-dated' },

  // ── 重放层 ────────────────────────────────────────────────────
  { code: 'SP108', layer: 'replay', severity: 'error', title: 'nonce-ttl-shorter-than-window', summary: 'nonce 缓存保留时长短于时间戳窗口（replay.nonceTtlMs < timestamp.toleranceMs）：nonce 过期后、时间戳仍在窗口内的空档里，同一请求重放被接受', witness: 'fixture', breach: true, witnessKind: 'nonce-gap-replay' },
  { code: 'SP109', layer: 'replay', severity: 'error', title: 'nonce-not-signed', summary: '使用 nonce 缓存但 nonce 不在签名覆盖范围内（payload.scope=partial 且 replay.mode=nonce-cache）：攻击者把 nonce 改写成新值即可绕过缓存，已接受过的请求重放被接受', witness: 'fixture', breach: true, witnessKind: 'nonce-rewrite-replay' },

  // ── 密钥层（提示）────────────────────────────────────────────
  { code: 'SP110', layer: 'secret', severity: 'warning', title: 'short-secret', summary: '密钥长度不足 32 字节（secret.lengthBytes < 32）：HMAC 密钥熵不足 —— 提示，不改变结论', witness: 'fixture', breach: false, witnessKind: 'short-secret' },

  // ── 元层 ──────────────────────────────────────────────────────
  { code: 'SP111', layer: 'meta', severity: 'unproven', title: 'opaque-dial', summary: '某个 dial 被声明为 opaque：该处行为不在模型内，相关义务无法证明，结论弃权', witness: 'fixture', breach: false, witnessKind: null },
  { code: 'SP112', layer: 'meta', severity: 'unproven', title: 'proof-witness-contradiction', summary: '结构证明与见证搜索互相矛盾（证明说不成立但造不出见证 / 发现缺少对应形态的见证 / 见证复现了违规但证明说 sound 或义务不成立）', witness: 'mutation', breach: false, witnessKind: null },
];

export const RULES_BY_CODE = new Map(RULES.map((r) => [r.code, r]));
export const RULE_ORDER = new Map(RULES.map((r, i) => [r.code, i]));

// 说明「安全性质被破坏」的规则码。
// 只含会改变结论且 breach=true 的码：这些码出现时必须伴随一条已复现的见证，否则两层证据矛盾（SP112）。
export const BREACH_CODES = new Set(
  RULES.filter((r) => r.breach && (r.severity === 'critical' || r.severity === 'error')).map((r) => r.code),
);

// 全部见证形态。witness.mjs 的 KIND_OF_CODE 必须与此一致（sync 门禁核对）。
export const WITNESS_KINDS = [
  'alg-none', 'weak-digest', 'timing-compare', 'tampered-field', 'rewritten-timestamp',
  'stale-replay', 'future-dated', 'nonce-gap-replay', 'nonce-rewrite-replay', 'short-secret',
];

export function finding(code, subject, message, witness = null) {
  const rule = RULES_BY_CODE.get(code);
  if (!rule) throw new Error(`未登记的规则码：${code}`);
  return {
    code,
    layer: rule.layer,
    severity: rule.severity,
    title: rule.title,
    subject,
    message,
    ...(witness ? { witness } : {}),
  };
}
