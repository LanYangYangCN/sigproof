// L1：确定性场景求值器 —— 把「一份策略 + 一个具体请求序列」翻译成事件时间线与可观测结果。
//
// 这是被审对象的模型：它不读文件、不渲染、不 import 上层模块。
// 语义（每个请求依次经过三道闸）：
//   · 验签：算法 = algorithmSource=header-trusted 时取请求头 alg（"none" 表示不校验，
//     模拟 JWT alg=none 类混淆；不认识的算法直接拒绝），否则取策略的 algorithm。
//     签名输入 signingInput 由 payload.scope 与 timestamp.binding 决定：
//       scope=full    → id / amount / nonce 三个字段都进签名输入
//       scope=partial → 只有 id 进签名输入（amount / nonce 不在签名覆盖范围内）
//       binding=signed → 追加 ts；binding=unsigned → 不追加
//     期望签名 = HMAC(digest, secretFor(policy), signingInput) 的十六进制串（小写）。
//     comparison=constant-time 时总是比较 expectedChars 个字符（timingSafeEqual）；
//     early-exit 时逐字符比较、遇到首个不等字符即返回（comparedChars = 实际比较过的字符数：
//       首个不等位置 + 1；presented 更短时等于短串长度；空串一个字符也没比较 → 0）。
//   · 时间戳（check=enforced 时）：
//       window=absolute        → |now - ts| <= toleranceMs 才通过（双向有界）；
//       window=upper-bound-only → now - ts <= toleranceMs 即通过（不设下界，远未来时间戳被接受）。
//     check=none 时整步跳过（decision=skipped-unchecked）。
//   · 重放（mode=nonce-cache 时）：先清掉 expiresAt <= now 的条目（半开区间 [acceptedAt, expiresAt)），
//     再查 nonce：已在缓存 → 拒绝（replayed-nonce）；否则记入 seen[nonce] = now + nonceTtlMs。
//     mode=none 时不缓存（skipped-no-cache）。
//
// 秘密是模型内的确定性测试串：secretFor 把固定种子截到 policy.secret.lengthBytes 个字节，
// 它只是让 HMAC 真的算起来、让密钥长度可观测，不是任何真实密钥。
//
// opaque dial 的处置：求值器取安全默认值（不凭 opaque 造见证）；是否弃权由结构证明判 unproven。

import { createHmac, timingSafeEqual } from 'node:crypto';
import { DEFAULTS, DIAL_SPECS } from './policy.mjs';

// 见证形态 = 场景类型：每个探针构造一种请求序列。
export const SCENARIO_KINDS = [
  'alg-none', 'weak-digest', 'timing-compare', 'tampered-field', 'rewritten-timestamp',
  'stale-replay', 'future-dated', 'nonce-gap-replay', 'nonce-rewrite-replay', 'short-secret',
];

// 场景基准时刻（固定常量，保证输出逐字节可复现）。
export const T0 = 1700000000000;

const SECRET_SEED = 'sigproof-model-secret-seed-0123456789';
const DIGEST = { 'hmac-sha256': 'sha256', 'hmac-sha512': 'sha512', 'hmac-sha1': 'sha1' };

export function effectivePolicy(policy) {
  const out = { scheme: {}, payload: {}, timestamp: {}, replay: {}, secret: {} };
  for (const spec of DIAL_SPECS) {
    let v = policy?.[spec.section]?.[spec.key];
    if (spec.type === 'enum') {
      if (v === undefined || v === 'opaque') v = DEFAULTS[spec.name];
    } else if (v === undefined) {
      v = DEFAULTS[spec.name];
    }
    out[spec.section][spec.key] = v;
  }
  return out;
}

export function secretFor(eff) {
  return SECRET_SEED.repeat(8).slice(0, eff.secret.lengthBytes);
}

// 签名输入：哪些字段进 HMAC 由 scope 与 binding 决定，顺序固定。
export function signingInput(eff, req) {
  const parts = ['sigproof.v1'];
  if (eff.payload.scope === 'full') {
    parts.push(`id=${req.id}`, `amount=${req.amount}`, `nonce=${req.nonce}`);
  } else {
    parts.push(`id=${req.id}`);
  }
  if (eff.timestamp.binding === 'signed') parts.push(`ts=${req.ts}`);
  return parts.join('\n');
}

export function algorithmFor(eff, req) {
  if (eff.scheme.algorithmSource === 'header-trusted') return req.alg ?? eff.scheme.algorithm;
  return eff.scheme.algorithm;
}

// 用策略声明的规则给一个请求签名（探针构造「发送方诚实签名的请求」时用）。
export function signRequest(policy, req) {
  const eff = effectivePolicy(policy);
  const alg = eff.scheme.algorithm;
  const input = signingInput(eff, req);
  const signature = createHmac(DIGEST[alg], secretFor(eff)).update(input).digest('hex');
  return { ...req, alg, signature };
}

export function createState() {
  return { seen: {} };
}

function verifySignature(eff, req) {
  const alg = algorithmFor(eff, req);
  const secretBytes = eff.secret.lengthBytes;
  if (alg === 'none') {
    return {
      ok: true,
      event: {
        step: 'signature', algorithm: 'none', digest: null, secretBytes,
        ok: true, comparedChars: 0, expectedChars: 0, decision: 'accepted-alg-none',
      },
    };
  }
  const digest = DIGEST[alg];
  if (!digest) {
    return {
      ok: false,
      event: {
        step: 'signature', algorithm: String(alg), digest: null, secretBytes,
        ok: false, comparedChars: 0, expectedChars: 0, decision: 'rejected-unknown-algorithm',
      },
    };
  }
  const expected = createHmac(digest, secretFor(eff)).update(signingInput(eff, req)).digest('hex');
  const presented = typeof req.signature === 'string' ? req.signature : '';
  let comparedChars;
  let equal;
  if (eff.scheme.comparison === 'early-exit') {
    const limit = Math.min(expected.length, presented.length);
    let i = 0;
    while (i < limit && expected[i] === presented[i]) i += 1;
    comparedChars = i < limit ? i + 1 : i;
    equal = expected.length === presented.length && i === expected.length;
  } else {
    comparedChars = expected.length;
    const a = Buffer.from(expected, 'utf8');
    const b = Buffer.from(presented, 'utf8');
    equal = a.length === b.length && timingSafeEqual(a, b);
  }
  return {
    ok: equal,
    event: {
      step: 'signature', algorithm: alg, digest, secretBytes,
      ok: equal, comparedChars, expectedChars: expected.length, decision: equal ? 'valid' : 'invalid',
    },
  };
}

// 对单个请求求值：不改策略，只把新 nonce 记进 state.seen。
export function evaluate(policy, state, request, now) {
  const eff = effectivePolicy(policy);
  const events = [];

  const sig = verifySignature(eff, request);
  events.push({ step: 'signature', at: now, ...sig.event });
  if (!sig.ok) {
    const reason = sig.event.decision === 'rejected-unknown-algorithm' ? 'unknown-algorithm' : 'bad-signature';
    events.push({ step: 'decision', at: now, accepted: false, reason });
    return { accepted: false, reason, events };
  }

  const toleranceMs = eff.timestamp.toleranceMs;
  const ageMs = now - request.ts;
  if (eff.timestamp.check === 'enforced') {
    if (eff.timestamp.window === 'absolute') {
      if (Math.abs(ageMs) > toleranceMs) {
        events.push({ step: 'timestamp', at: now, mode: 'absolute', ageMs, toleranceMs, ok: false, decision: 'rejected-out-of-window' });
        events.push({ step: 'decision', at: now, accepted: false, reason: 'timestamp-out-of-window' });
        return { accepted: false, reason: 'timestamp-out-of-window', events };
      }
      events.push({ step: 'timestamp', at: now, mode: 'absolute', ageMs, toleranceMs, ok: true, decision: 'accepted-within-window' });
    } else {
      if (ageMs > toleranceMs) {
        events.push({ step: 'timestamp', at: now, mode: 'upper-bound-only', ageMs, toleranceMs, ok: false, decision: 'rejected-out-of-window' });
        events.push({ step: 'decision', at: now, accepted: false, reason: 'timestamp-out-of-window' });
        return { accepted: false, reason: 'timestamp-out-of-window', events };
      }
      events.push({
        step: 'timestamp', at: now, mode: 'upper-bound-only', ageMs, toleranceMs, ok: true,
        decision: ageMs < 0 ? 'accepted-future' : 'accepted-within-window',
      });
    }
  } else {
    events.push({ step: 'timestamp', at: now, mode: 'none', ageMs, toleranceMs, ok: true, decision: 'skipped-unchecked' });
  }

  if (eff.replay.mode === 'nonce-cache') {
    const seen = state.seen;
    for (const k of Object.keys(seen)) {
      if (seen[k] <= now) delete seen[k];
    }
    if (Object.prototype.hasOwnProperty.call(seen, request.nonce)) {
      const expiresAt = seen[request.nonce];
      events.push({
        step: 'replay', at: now, mode: 'nonce-cache', nonce: request.nonce, ok: false,
        decision: 'rejected-replayed-nonce', expiresAt,
      });
      events.push({ step: 'decision', at: now, accepted: false, reason: 'replayed-nonce' });
      return { accepted: false, reason: 'replayed-nonce', events };
    }
    const expiresAt = now + eff.replay.nonceTtlMs;
    seen[request.nonce] = expiresAt;
    events.push({
      step: 'replay', at: now, mode: 'nonce-cache', nonce: request.nonce, ok: true,
      decision: 'recorded-nonce', expiresAt,
    });
  } else {
    events.push({ step: 'replay', at: now, mode: 'none', nonce: request.nonce, ok: true, decision: 'skipped-no-cache' });
  }

  events.push({ step: 'decision', at: now, accepted: true, reason: 'accepted' });
  return { accepted: true, reason: 'accepted', events };
}

// 场景是自包含的：{ kind, steps: [{ actor?, now, request }] }。
// 步骤按顺序对同一份 state 求值（nonce 缓存跨步骤保留）；返回全部步骤的观测与扁平事件时间线。
export function simulate(policy, scenario) {
  if (scenario === null || typeof scenario !== 'object' || Array.isArray(scenario)) {
    throw new Error('场景必须是对象');
  }
  if (!SCENARIO_KINDS.includes(scenario.kind)) throw new Error(`未知场景类型：${scenario.kind}`);
  if (!Array.isArray(scenario.steps) || scenario.steps.length === 0) throw new Error('场景至少需要一步请求');
  const state = createState();
  const steps = [];
  const events = [];
  for (let i = 0; i < scenario.steps.length; i += 1) {
    const s = scenario.steps[i];
    if (s === null || typeof s !== 'object' || Array.isArray(s)) throw new Error('场景步骤必须是对象');
    if (s.request === null || typeof s.request !== 'object' || Array.isArray(s.request)) throw new Error('场景步骤缺少 request 对象');
    if (!Number.isInteger(s.now)) throw new Error('场景步骤的 now 必须是整数毫秒时间戳');
    const r = evaluate(policy, state, s.request, s.now);
    steps.push({
      index: i,
      actor: s.actor ?? 'client',
      now: s.now,
      request: { ...s.request },
      accepted: r.accepted,
      reason: r.reason,
      events: r.events,
    });
    events.push(...r.events);
  }
  return { kind: scenario.kind, steps, events, accepted: steps[steps.length - 1].accepted };
}
