// L2：结构证明 —— 只读策略 dial，不构造场景、不 import 求值器（engine）与见证搜索（witness）。
//
// 它只从 dial 之间的结构性关系推导：这份「签名方案 / 载荷 / 时间戳 / 重放 / 密钥」策略有没有结构性缺口。
// 输出 { status: 'sound' | 'unsound' | 'unproven', obligations[], opaqueDials[] }。
// 与 witness.mjs（构造具体请求序列真跑求值器）是两条独立证据；audit.crossCheck 要求两层同向，否则 SP112 弃权。
//
// 义务状态有四种：
//   sound     该向量被关闭（某处拒绝 / 缺陷被别的义务覆盖而在此处无独立见证）；
//   unsound   结构性缺口：必有反例场景（见证层应能复现）；
//   warning   提示级偏离：不改变安全结论（不改变 verdict）；
//   unproven  相关 dial 被声明为 opaque，该义务无法证明。
import { opaqueDials } from './policy.mjs';
import { combineProofStatuses } from './verdict.mjs';

const op = (v) => v === 'opaque';

export function provePolicy(policy) {
  const S = policy.scheme;
  const P = policy.payload;
  const T = policy.timestamp;
  const R = policy.replay;
  const K = policy.secret;
  const obligations = [];
  const add = (id, claim, status, detail) => obligations.push({ id, claim, status, detail });
  const opaque = opaqueDials(policy);

  // ── OPAQUE 义务 ───────────────────────────────────────────────
  for (const name of opaque) {
    add(`OPAQUE-${name}`, `${name} 的行为已声明`, 'unproven', `${name} 标为 opaque：该处行为未声明，无法证明`);
  }

  const blocked = (id, claim, pairs) => {
    const list = pairs.filter(([s, d]) => op(policy[s]?.[d])).map(([s, d]) => `${s}.${d}`);
    if (list.length === 0) return false;
    add(id, claim, 'unproven', `${list.join('、')} 标为 opaque：该义务无法证明`);
    return true;
  };

  // ── P-ALG-FIXED → SP101：签名算法由策略固定 ───────────────────
  const C101 = '签名算法由策略固定，不由请求头声明';
  if (!blocked('P-ALG-FIXED', C101, [['scheme', 'algorithmSource']])) {
    if (S.algorithmSource === 'policy-fixed') {
      add('P-ALG-FIXED', C101, 'sound', 'scheme.algorithmSource=policy-fixed：验签只用策略声明的算法，请求头里的 alg 被忽略');
    } else {
      add('P-ALG-FIXED', C101, 'unsound', 'scheme.algorithmSource=header-trusted：验签按请求头 X-Sig-Alg 选算法，攻击者声明 none 即跳过验签');
    }
  }

  // ── P-DIGEST-STRENGTH → SP102（提示）：摘要强度 ───────────────
  const C102 = '摘要算法不弱于 HMAC-SHA256';
  if (!blocked('P-DIGEST-STRENGTH', C102, [['scheme', 'algorithm']])) {
    if (S.algorithm === 'hmac-sha1') {
      add('P-DIGEST-STRENGTH', C102, 'warning', 'scheme.algorithm=hmac-sha1：HMAC-SHA1 摘要只有 160 位且 SHA-1 已不推荐（应使用 hmac-sha256 / hmac-sha512）');
    } else {
      add('P-DIGEST-STRENGTH', C102, 'sound', `scheme.algorithm=${S.algorithm}：摘要算法不弱于 HMAC-SHA256`);
    }
  }

  // ── P-CONSTANT-TIME → SP103（提示）：常量时间比较 ─────────────
  const C103 = '签名比较使用常量时间比较';
  if (!blocked('P-CONSTANT-TIME', C103, [['scheme', 'comparison']])) {
    if (S.comparison === 'early-exit') {
      add('P-CONSTANT-TIME', C103, 'warning', 'scheme.comparison=early-exit：逐字符短路比较，首个不等字符即返回，比较耗时可观测（时序侧信道）');
    } else {
      add('P-CONSTANT-TIME', C103, 'sound', 'scheme.comparison=constant-time：总是比较全部摘要字符（timingSafeEqual）');
    }
  }

  // ── P-PAYLOAD-FULL → SP104：签名覆盖整个载荷 ──────────────────
  const C104 = '签名覆盖整个载荷（id / amount / nonce），任何字段被改动都会使验签失败';
  if (!blocked('P-PAYLOAD-FULL', C104, [['payload', 'scope']])) {
    if (P.scope === 'full') {
      add('P-PAYLOAD-FULL', C104, 'sound', 'payload.scope=full：id / amount / nonce 都在签名输入内');
    } else {
      add('P-PAYLOAD-FULL', C104, 'unsound', 'payload.scope=partial：签名输入只含 id，amount 与 nonce 被改写后原签名仍通过');
    }
  }

  // ── P-TIMESTAMP-SIGNED → SP105：时间戳被签名覆盖 ──────────────
  const C105 = '时间戳在签名覆盖范围内，不能被改写';
  if (!blocked('P-TIMESTAMP-SIGNED', C105, [['timestamp', 'binding']])) {
    if (T.binding === 'signed') {
      add('P-TIMESTAMP-SIGNED', C105, 'sound', 'timestamp.binding=signed：ts 进签名输入，改写时间戳会使签名失效');
    } else {
      add('P-TIMESTAMP-SIGNED', C105, 'unsound', 'timestamp.binding=unsigned：ts 不在签名输入内，已过期请求改写时间戳后原签名仍有效');
    }
  }

  // ── P-TIMESTAMP-CHECKED → SP106：新鲜度被校验 ─────────────────
  const C106 = '每次接收都校验时间戳新鲜度';
  if (!blocked('P-TIMESTAMP-CHECKED', C106, [['timestamp', 'check']])) {
    if (T.check === 'enforced') {
      add('P-TIMESTAMP-CHECKED', C106, 'sound', 'timestamp.check=enforced：每个请求都按窗口校验时间戳');
    } else {
      add('P-TIMESTAMP-CHECKED', C106, 'unsound', 'timestamp.check=none：不校验时间戳，捕获到的请求任意久之后重放仍被接受');
    }
  }

  // ── P-WINDOW-BOUNDED → SP107：窗口双向有界 ────────────────────
  const C107 = '时间戳窗口双向有界（|now - ts| <= toleranceMs），远未来时间戳不被接受';
  if (!blocked('P-WINDOW-BOUNDED', C107, [['timestamp', 'window'], ['timestamp', 'check']])) {
    if (T.check === 'none') {
      add('P-WINDOW-BOUNDED', C107, 'sound', 'timestamp.check=none（见 P-TIMESTAMP-CHECKED）：时间戳根本不校验，窗口边界无从谈起');
    } else if (T.window === 'absolute') {
      add('P-WINDOW-BOUNDED', C107, 'sound', `timestamp.window=absolute：|now - ts| > toleranceMs=${T.toleranceMs} 即拒绝（过去与未来都设界）`);
    } else {
      add('P-WINDOW-BOUNDED', C107, 'unsound', `timestamp.window=upper-bound-only：只拒绝 now - ts > ${T.toleranceMs}，远未来时间戳（age 为负）被接受，捕获后可在窗口之外继续重放`);
    }
  }

  // ── P-NONCE-COVER → SP108：nonce 缓存保留时长不短于窗口 ───────
  const C108 = '使用 nonce 缓存时，缓存保留时长不短于时间戳窗口（nonceTtlMs >= toleranceMs）';
  if (!blocked('P-NONCE-COVER', C108, [['replay', 'mode'], ['timestamp', 'check']])) {
    if (R.mode !== 'nonce-cache') {
      add('P-NONCE-COVER', C108, 'sound', 'replay.mode=none：未启用 nonce 缓存，重复请求只受时间戳窗口约束');
    } else if (T.check === 'none') {
      add('P-NONCE-COVER', C108, 'sound', 'timestamp.check=none（见 P-TIMESTAMP-CHECKED）：时间戳不校验，nonce 缓存 TTL 不构成独立的新鲜度边界');
    } else if (R.nonceTtlMs >= T.toleranceMs) {
      add('P-NONCE-COVER', C108, 'sound', `replay.nonceTtlMs=${R.nonceTtlMs} >= timestamp.toleranceMs=${T.toleranceMs}：nonce 在时间戳窗口结束前一直留在缓存里`);
    } else {
      add('P-NONCE-COVER', C108, 'unsound', `replay.nonceTtlMs=${R.nonceTtlMs} < timestamp.toleranceMs=${T.toleranceMs}：nonce 在 t+${R.nonceTtlMs} 过期，时间戳到 t+${T.toleranceMs} 才失效，中间 ${T.toleranceMs - R.nonceTtlMs}ms 的空档里同一请求重放被接受`);
    }
  }

  // ── P-NONCE-SIGNED → SP109：nonce 在签名覆盖范围内 ────────────
  const C109 = '使用 nonce 缓存时，nonce 在签名覆盖范围内（payload.scope=full），攻击者不能把它改写成新值';
  if (!blocked('P-NONCE-SIGNED', C109, [['replay', 'mode'], ['payload', 'scope']])) {
    if (R.mode !== 'nonce-cache') {
      add('P-NONCE-SIGNED', C109, 'sound', 'replay.mode=none：未启用 nonce 缓存，不存在 nonce 改写绕过');
    } else if (P.scope === 'full') {
      add('P-NONCE-SIGNED', C109, 'sound', 'payload.scope=full：nonce 在签名输入内，改写 nonce 会使签名失效');
    } else {
      add('P-NONCE-SIGNED', C109, 'unsound', 'payload.scope=partial 且 replay.mode=nonce-cache：nonce 不在签名输入内，攻击者改写成新值即缓存未命中，已接受过的请求重放被接受');
    }
  }

  // ── P-SECRET-LENGTH → SP110（提示）：密钥长度 ─────────────────
  const C110 = '密钥长度不少于 32 字节';
  if (K.lengthBytes >= 32) {
    add('P-SECRET-LENGTH', C110, 'sound', `secret.lengthBytes=${K.lengthBytes} >= 32：HMAC 密钥熵充足`);
  } else {
    add('P-SECRET-LENGTH', C110, 'warning', `secret.lengthBytes=${K.lengthBytes} < 32：HMAC 密钥熵不足（建议至少 32 字节随机密钥）`);
  }

  return {
    status: combineProofStatuses(obligations.map((o) => o.status)),
    obligations,
    opaqueDials: opaque,
  };
}
