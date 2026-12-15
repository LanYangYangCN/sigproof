#!/usr/bin/env node
// 门禁⑥：与独立重实现交叉验证。
//
// 本工具的核心主张是「求值器按策略声明的 dial 运行（验签 / 时间戳 / 重放三道闸）、每条见证真的
// 复现了它声称的违规、结论由发现独立决定」。这些主张不能由实现自己证明，所以这里用 **不经过
// proof.mjs / witness.mjs** 的独立路径逐点对账：
//
//   A. 语义向量表：手写期望（接受 / 拒绝 / 比较字符数 / 事件 decision）↔ 独立参考求值器 ↔ engine.simulate；
//      另核对 engine.signRequest 与参考 HMAC 签名逐字节一致（3 算法 × 3 密钥长度 × 2 覆盖 × 2 绑定）；
//   B. engine.simulate vs 独立重写的参考求值器：策略网格（枚举全组合 + 数值边界）× 10 种场景逐字段比对；
//   C. 见证复核：每条见证的场景用参考求值器重跑 + 独立语义谓词确认它真的构成它声称的违规，
//      必要性归因（controlled / masked 及根因 dial 的选取顺序）由参考实现完整重算；
//   D. 结论 / 退出码 / opaque dial 列表 / 结构证明义务 / 发现集合与顺序 / 见证集合由策略独立重算；
//   E. 策略网格不变量：枚举全组合 × 数值边界（9288 份策略）不抛错、不出现两层矛盾 SP112、结论与发现一致；
//   F. 受控实验：把被对账的对象改坏，对账器必须报红（不是只会打印「一致」的机器）。

import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHmac } from 'node:crypto';
import {
  simulate, validatePolicy, auditPolicy, provePolicy, signRequest, RULES_BY_CODE, exitCodeForVerdict,
} from '../src/index.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..');
const FIX = join(ROOT, 'examples', 'fixtures');
const SCHEMA = 'sigproof.policy.v1';

// ── 独立参照实现（不 import proof.mjs / witness.mjs；自己的默认值表、自己的求值循环）──

const REF_T0 = 1700000000000;
const REF_SEED = 'sigproof-model-secret-seed-0123456789';
const REF_DEFAULTS = {
  'scheme.algorithm': 'hmac-sha256',
  'scheme.algorithmSource': 'policy-fixed',
  'scheme.comparison': 'constant-time',
  'payload.scope': 'full',
  'timestamp.binding': 'signed',
  'timestamp.check': 'enforced',
  'timestamp.window': 'absolute',
  'timestamp.toleranceMs': 300000,
  'replay.mode': 'none',
  'replay.nonceTtlMs': 600000,
  'secret.lengthBytes': 32,
};
const REF_ENUM_DIALS = [
  'scheme.algorithm', 'scheme.algorithmSource', 'scheme.comparison', 'payload.scope',
  'timestamp.binding', 'timestamp.check', 'timestamp.window', 'replay.mode',
];
const REF_NUMERIC_DIALS = ['timestamp.toleranceMs', 'replay.nonceTtlMs', 'secret.lengthBytes'];
const REF_DIALS = [
  'scheme.algorithm', 'scheme.algorithmSource', 'scheme.comparison', 'payload.scope',
  'timestamp.binding', 'timestamp.check', 'timestamp.window', 'timestamp.toleranceMs',
  'replay.mode', 'replay.nonceTtlMs', 'secret.lengthBytes',
];
const REF_SCENARIO_DIALS = new Set(['replay.mode', 'timestamp.check']);
const REF_KINDS = [
  'alg-none', 'weak-digest', 'timing-compare', 'tampered-field', 'rewritten-timestamp',
  'stale-replay', 'future-dated', 'nonce-gap-replay', 'nonce-rewrite-replay', 'short-secret',
];
const REF_DIGEST = { 'hmac-sha256': 'sha256', 'hmac-sha512': 'sha512', 'hmac-sha1': 'sha1' };
const REF_ENUM_VALUES = {
  'scheme.algorithm': ['hmac-sha256', 'hmac-sha512', 'hmac-sha1', 'opaque'],
  'scheme.algorithmSource': ['policy-fixed', 'header-trusted', 'opaque'],
  'scheme.comparison': ['constant-time', 'early-exit', 'opaque'],
  'payload.scope': ['full', 'partial', 'opaque'],
  'timestamp.binding': ['signed', 'unsigned', 'opaque'],
  'timestamp.check': ['enforced', 'none', 'opaque'],
  'timestamp.window': ['absolute', 'upper-bound-only', 'opaque'],
  'replay.mode': ['none', 'nonce-cache', 'opaque'],
};
const REF_SEVERITY = {
  SP101: 'critical', SP102: 'warning', SP103: 'warning', SP104: 'critical', SP105: 'critical',
  SP106: 'critical', SP107: 'error', SP108: 'error', SP109: 'error', SP110: 'warning',
  SP111: 'unproven', SP112: 'unproven',
};
const REF_OBLIGATION_CODES = {
  'P-ALG-FIXED': ['SP101'],
  'P-DIGEST-STRENGTH': ['SP102'],
  'P-CONSTANT-TIME': ['SP103'],
  'P-PAYLOAD-FULL': ['SP104'],
  'P-TIMESTAMP-SIGNED': ['SP105'],
  'P-TIMESTAMP-CHECKED': ['SP106'],
  'P-WINDOW-BOUNDED': ['SP107'],
  'P-NONCE-COVER': ['SP108'],
  'P-NONCE-SIGNED': ['SP109'],
  'P-SECRET-LENGTH': ['SP110'],
};

function refGet(policy, name) {
  const [section, key] = name.split('.');
  return policy?.[section]?.[key];
}

function refEffective(policy) {
  const out = { scheme: {}, payload: {}, timestamp: {}, replay: {}, secret: {} };
  for (const name of REF_DIALS) {
    const [section, key] = name.split('.');
    let v = policy?.[section]?.[key];
    if (REF_ENUM_DIALS.includes(name)) {
      if (v === undefined || v === 'opaque') v = REF_DEFAULTS[name];
    } else if (v === undefined) {
      v = REF_DEFAULTS[name];
    }
    out[section][key] = v;
  }
  return out;
}

function refDeviant(policy, name) {
  const v = refGet(policy, name);
  return v !== undefined && v !== 'opaque' && v !== REF_DEFAULTS[name];
}

function refSet(policy, name, value) {
  const [section, key] = name.split('.');
  return { ...policy, [section]: { ...policy[section], [key]: value } };
}

// 数值 dial 的默认值都落在合法域内，且策略没有跨字段约束，复位不需要夹取。
function refResetDial(policy, name) {
  if (!REF_DIALS.includes(name)) throw new Error(`未知 dial：${name}`);
  return refSet(policy, name, REF_DEFAULTS[name]);
}

function refIsolateDial(policy, name) {
  if (!REF_DIALS.includes(name)) throw new Error(`未知 dial：${name}`);
  let out = policy;
  for (const d of REF_DIALS) {
    if (d === name || REF_SCENARIO_DIALS.has(d)) continue;
    out = refSet(out, d, REF_DEFAULTS[d]);
  }
  return out;
}

function refSecret(eff) {
  return REF_SEED.repeat(8).slice(0, eff.secret.lengthBytes);
}

function refSigningInput(eff, req) {
  const parts = ['sigproof.v1'];
  if (eff.payload.scope === 'full') {
    parts.push(`id=${req.id}`, `amount=${req.amount}`, `nonce=${req.nonce}`);
  } else {
    parts.push(`id=${req.id}`);
  }
  if (eff.timestamp.binding === 'signed') parts.push(`ts=${req.ts}`);
  return parts.join('\n');
}

function refAlgorithmFor(eff, req) {
  if (eff.scheme.algorithmSource === 'header-trusted') return req.alg ?? eff.scheme.algorithm;
  return eff.scheme.algorithm;
}

function refSign(policy, req) {
  const eff = refEffective(policy);
  const alg = eff.scheme.algorithm;
  const signature = createHmac(REF_DIGEST[alg], refSecret(eff)).update(refSigningInput(eff, req)).digest('hex');
  return { ...req, alg, signature };
}

// 验签：返回 { ok, event }（不含 at 字段，由 refEvaluate 补）。
function refVerify(eff, req) {
  const alg = refAlgorithmFor(eff, req);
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
  const digest = REF_DIGEST[alg];
  if (!digest) {
    return {
      ok: false,
      event: {
        step: 'signature', algorithm: String(alg), digest: null, secretBytes,
        ok: false, comparedChars: 0, expectedChars: 0, decision: 'rejected-unknown-algorithm',
      },
    };
  }
  const expected = createHmac(digest, refSecret(eff)).update(refSigningInput(eff, req)).digest('hex');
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
    equal = expected.length === presented.length && [...expected].every((ch, idx) => ch === presented[idx]);
  }
  return {
    ok: equal,
    event: {
      step: 'signature', algorithm: alg, digest, secretBytes,
      ok: equal, comparedChars, expectedChars: expected.length, decision: equal ? 'valid' : 'invalid',
    },
  };
}

function refEvaluate(policy, state, request, now) {
  const eff = refEffective(policy);
  const events = [];

  const sig = refVerify(eff, request);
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

function refSimulate(policy, scenario) {
  if (scenario === null || typeof scenario !== 'object' || Array.isArray(scenario)) {
    throw new Error('场景必须是对象');
  }
  if (!REF_KINDS.includes(scenario.kind)) throw new Error(`未知场景类型：${scenario.kind}`);
  if (!Array.isArray(scenario.steps) || scenario.steps.length === 0) throw new Error('场景至少需要一步请求');
  const state = { seen: {} };
  const steps = [];
  const events = [];
  for (let i = 0; i < scenario.steps.length; i += 1) {
    const s = scenario.steps[i];
    if (s === null || typeof s !== 'object' || Array.isArray(s)) throw new Error('场景步骤必须是对象');
    if (s.request === null || typeof s.request !== 'object' || Array.isArray(s.request)) throw new Error('场景步骤缺少 request 对象');
    if (!Number.isInteger(s.now)) throw new Error('场景步骤的 now 必须是整数毫秒时间戳');
    const r = refEvaluate(policy, state, s.request, s.now);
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

function refScenario(policy, kind) {
  const eff = refEffective(policy);
  const tol = eff.timestamp.toleranceMs;
  const base = { id: 'evt_1', amount: 100, nonce: 'n_1', ts: REF_T0 };
  const signed = refSign(policy, base);

  if (kind === 'alg-none') {
    return {
      kind,
      steps: [{ actor: 'attacker', now: REF_T0, request: { id: 'evt_1', amount: 100, nonce: 'n_1', ts: REF_T0, alg: 'none', signature: '' } }],
    };
  }
  if (kind === 'weak-digest') {
    return { kind, steps: [{ actor: 'sender', now: REF_T0, request: signed }] };
  }
  if (kind === 'timing-compare') {
    const first = signed.signature[0] === '0' ? '1' : '0';
    return { kind, steps: [{ actor: 'attacker', now: REF_T0, request: { ...signed, signature: first + signed.signature.slice(1) } }] };
  }
  if (kind === 'tampered-field') {
    return { kind, steps: [{ actor: 'attacker', now: REF_T0, request: { ...signed, amount: 999999, nonce: 'n_2' } }] };
  }
  if (kind === 'rewritten-timestamp') {
    const oldTs = REF_T0 - tol - 3600000;
    const expired = refSign(policy, { ...base, ts: oldTs });
    return { kind, steps: [{ actor: 'attacker', now: REF_T0, request: { ...expired, ts: REF_T0, signedTs: oldTs } }] };
  }
  if (kind === 'stale-replay') {
    const delay = (eff.replay.mode === 'nonce-cache' ? eff.replay.nonceTtlMs : tol) + 60000;
    return {
      kind,
      steps: [
        { actor: 'sender', now: REF_T0, request: signed },
        { actor: 'attacker', now: REF_T0 + delay, request: signed },
      ],
    };
  }
  if (kind === 'future-dated') {
    const fut = refSign(policy, { ...base, ts: REF_T0 + 86400000 });
    return { kind, steps: [{ actor: 'sender', now: REF_T0, request: fut }] };
  }
  if (kind === 'nonce-gap-replay') {
    return {
      kind,
      steps: [
        { actor: 'sender', now: REF_T0, request: signed },
        { actor: 'attacker', now: REF_T0 + eff.replay.nonceTtlMs + 1, request: signed },
      ],
    };
  }
  if (kind === 'nonce-rewrite-replay') {
    return {
      kind,
      steps: [
        { actor: 'sender', now: REF_T0, request: signed },
        { actor: 'attacker', now: REF_T0 + 1, request: { ...signed, nonce: 'n_2' } },
      ],
    };
  }
  if (kind === 'short-secret') {
    return { kind, steps: [{ actor: 'sender', now: REF_T0, request: signed }] };
  }
  throw new Error(`未知场景类型：${kind}`);
}

// ── 独立语义谓词（10 条规则码各一个，直接看求值器观测结果）─────────────

const lastStep = (res) => res.steps[res.steps.length - 1];
const firstStep = (res) => res.steps[0];
const evOf = (step, name) => step.events.find((e) => e.step === name);

const WITNESS_SPECS = [
  {
    code: 'SP101', kind: 'alg-none', relevant: [['scheme', 'algorithmSource']], candidates: ['scheme.algorithmSource'],
    pred: (res) => {
      const s = lastStep(res);
      return s.accepted === true && evOf(s, 'signature').decision === 'accepted-alg-none';
    },
  },
  {
    code: 'SP102', kind: 'weak-digest', relevant: [['scheme', 'algorithm']], candidates: ['scheme.algorithm'],
    pred: (res) => {
      const s = lastStep(res);
      return s.accepted === true && evOf(s, 'signature').digest === 'sha1';
    },
  },
  {
    code: 'SP103', kind: 'timing-compare', relevant: [['scheme', 'comparison']], candidates: ['scheme.comparison'],
    pred: (res) => {
      const e = evOf(lastStep(res), 'signature');
      return e.ok === false && e.comparedChars === 1 && e.expectedChars > 1;
    },
  },
  {
    code: 'SP104', kind: 'tampered-field', relevant: [['payload', 'scope']], candidates: ['payload.scope'],
    pred: (res) => {
      const s = lastStep(res);
      return s.accepted === true && s.request.amount !== 100 && evOf(s, 'signature').ok === true;
    },
  },
  {
    code: 'SP105', kind: 'rewritten-timestamp', relevant: [['timestamp', 'binding']], candidates: ['timestamp.binding'],
    pred: (res) => {
      const s = lastStep(res);
      return s.accepted === true && evOf(s, 'signature').ok === true
        && typeof s.request.signedTs === 'number' && s.request.ts !== s.request.signedTs;
    },
  },
  {
    code: 'SP106', kind: 'stale-replay', relevant: [['timestamp', 'check']], candidates: ['timestamp.check'],
    pred: (res) => {
      const s = lastStep(res);
      return res.steps.length >= 2 && firstStep(res).accepted === true && s.accepted === true
        && evOf(s, 'timestamp').decision === 'skipped-unchecked';
    },
  },
  {
    code: 'SP107', kind: 'future-dated', relevant: [['timestamp', 'window'], ['timestamp', 'check']], candidates: ['timestamp.window'],
    pred: (res) => {
      const s = lastStep(res);
      return s.accepted === true && evOf(s, 'timestamp').decision === 'accepted-future';
    },
  },
  {
    code: 'SP108', kind: 'nonce-gap-replay', relevant: [['replay', 'mode'], ['timestamp', 'check']],
    candidates: ['replay.nonceTtlMs', 'timestamp.toleranceMs'],
    pred: (res) => {
      const s = lastStep(res);
      return res.steps.length >= 2 && firstStep(res).accepted === true && s.accepted === true
        && evOf(s, 'replay').decision === 'recorded-nonce' && evOf(s, 'timestamp').decision === 'accepted-within-window';
    },
  },
  {
    code: 'SP109', kind: 'nonce-rewrite-replay', relevant: [['replay', 'mode'], ['payload', 'scope']],
    candidates: ['payload.scope', 'replay.mode'],
    pred: (res) => {
      const s = lastStep(res);
      return res.steps.length >= 2 && firstStep(res).accepted === true && s.accepted === true
        && evOf(s, 'replay').decision === 'recorded-nonce' && s.request.nonce !== firstStep(res).request.nonce;
    },
  },
  {
    code: 'SP110', kind: 'short-secret', relevant: [], candidates: ['secret.lengthBytes'],
    pred: (res) => {
      const s = lastStep(res);
      return s.accepted === true && evOf(s, 'signature').secretBytes < 32;
    },
  },
];

const SPEC_BY_CODE = Object.fromEntries(WITNESS_SPECS.map((s) => [s.code, s]));

function refNecessity(policy, spec) {
  const holds = (p) => spec.pred(refSimulate(p, refScenario(p, spec.kind)));
  if (!holds(policy)) return null;
  for (const c of spec.candidates) {
    if (!refDeviant(policy, c)) continue;
    if (!holds(refResetDial(policy, c))) return { root: c, necessity: 'controlled' };
  }
  for (const c of spec.candidates) {
    if (!refDeviant(policy, c)) continue;
    const iso = refIsolateDial(policy, c);
    if (refDeviant(iso, c) && holds(iso) && !holds(refResetDial(iso, c))) return { root: c, necessity: 'masked' };
  }
  return null;
}

function expectedWitnessDetails(policy) {
  const out = [];
  for (const spec of WITNESS_SPECS) {
    if (spec.relevant.some(([s, d]) => policy[s]?.[d] === 'opaque')) continue;
    const nec = refNecessity(policy, spec);
    if (!nec) continue;
    const evalPolicy = nec.necessity === 'masked' ? refIsolateDial(policy, nec.root) : policy;
    const scenario = refScenario(evalPolicy, spec.kind);
    if (!spec.pred(refSimulate(evalPolicy, scenario))) continue;
    out.push({ code: spec.code, kind: spec.kind, rootDial: nec.root, necessity: nec.necessity, evalPolicy });
  }
  return out;
}

function refOpaqueDials(policy) {
  return REF_ENUM_DIALS.filter((d) => refGet(policy, d) === 'opaque');
}

function refObligations(policy) {
  const out = [];
  const add = (id, status) => out.push({ id, status });
  const S = policy.scheme;
  const P = policy.payload;
  const T = policy.timestamp;
  const R = policy.replay;
  const K = policy.secret;
  const opaque = refOpaqueDials(policy);
  for (const name of opaque) add(`OPAQUE-${name}`, 'unproven');
  const blocked = (id, pairs) => {
    if (!pairs.some(([s, d]) => policy[s]?.[d] === 'opaque')) return false;
    add(id, 'unproven');
    return true;
  };
  if (!blocked('P-ALG-FIXED', [['scheme', 'algorithmSource']])) {
    add('P-ALG-FIXED', S.algorithmSource === 'policy-fixed' ? 'sound' : 'unsound');
  }
  if (!blocked('P-DIGEST-STRENGTH', [['scheme', 'algorithm']])) {
    add('P-DIGEST-STRENGTH', S.algorithm === 'hmac-sha1' ? 'warning' : 'sound');
  }
  if (!blocked('P-CONSTANT-TIME', [['scheme', 'comparison']])) {
    add('P-CONSTANT-TIME', S.comparison === 'early-exit' ? 'warning' : 'sound');
  }
  if (!blocked('P-PAYLOAD-FULL', [['payload', 'scope']])) {
    add('P-PAYLOAD-FULL', P.scope === 'full' ? 'sound' : 'unsound');
  }
  if (!blocked('P-TIMESTAMP-SIGNED', [['timestamp', 'binding']])) {
    add('P-TIMESTAMP-SIGNED', T.binding === 'signed' ? 'sound' : 'unsound');
  }
  if (!blocked('P-TIMESTAMP-CHECKED', [['timestamp', 'check']])) {
    add('P-TIMESTAMP-CHECKED', T.check === 'enforced' ? 'sound' : 'unsound');
  }
  if (!blocked('P-WINDOW-BOUNDED', [['timestamp', 'window'], ['timestamp', 'check']])) {
    if (T.check === 'none') add('P-WINDOW-BOUNDED', 'sound');
    else if (T.window === 'absolute') add('P-WINDOW-BOUNDED', 'sound');
    else add('P-WINDOW-BOUNDED', 'unsound');
  }
  if (!blocked('P-NONCE-COVER', [['replay', 'mode'], ['timestamp', 'check']])) {
    if (R.mode !== 'nonce-cache') add('P-NONCE-COVER', 'sound');
    else if (T.check === 'none') add('P-NONCE-COVER', 'sound');
    else if (R.nonceTtlMs >= T.toleranceMs) add('P-NONCE-COVER', 'sound');
    else add('P-NONCE-COVER', 'unsound');
  }
  if (!blocked('P-NONCE-SIGNED', [['replay', 'mode'], ['payload', 'scope']])) {
    if (R.mode !== 'nonce-cache') add('P-NONCE-SIGNED', 'sound');
    else if (P.scope === 'full') add('P-NONCE-SIGNED', 'sound');
    else add('P-NONCE-SIGNED', 'unsound');
  }
  add('P-SECRET-LENGTH', K.lengthBytes >= 32 ? 'sound' : 'warning');
  return out;
}

function refProofStatus(obligations) {
  if (obligations.some((o) => o.status === 'unsound')) return 'unsound';
  if (obligations.some((o) => o.status === 'unproven')) return 'unproven';
  return 'sound';
}

function refExpectedFindingCodes(policy) {
  const wcodes = expectedWitnessDetails(policy).map((d) => d.code);
  const set = new Set();
  for (const o of refObligations(policy)) {
    if (o.status !== 'unsound' && o.status !== 'warning') continue;
    const allowed = REF_OBLIGATION_CODES[o.id] ?? ['SP112'];
    set.add(allowed.find((c) => wcodes.includes(c)) ?? allowed[0]);
  }
  for (const c of wcodes) set.add(c);
  if (refOpaqueDials(policy).length > 0) set.add('SP111');
  return [...set].sort((a, b) => Number(a.slice(2)) - Number(b.slice(2)));
}

function refVerdictFromCodes(codes) {
  if (codes.some((c) => REF_SEVERITY[c] === 'critical' || REF_SEVERITY[c] === 'error')) return 'bypassable';
  if (codes.some((c) => REF_SEVERITY[c] === 'unproven')) return 'unproven';
  return 'sound';
}

const REF_EXIT = { sound: 0, bypassable: 1, unproven: 3 };

const stable = (value) => {
  if (Array.isArray(value)) return `[${value.map(stable).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${stable(value[k])}`).join(',')}}`;
  }
  return JSON.stringify(value);
};

function pick(obj, path) {
  return path.split('.').reduce((o, k) => (o === null || o === undefined ? undefined : o[k]), obj);
}

// ── A. 语义向量表 ──────────────────────────────────────────────────

const BASE_REQ = { id: 'evt_1', amount: 100, nonce: 'n_1', ts: REF_T0 };
const one = (req, now = REF_T0) => ({ kind: 'weak-digest', steps: [{ actor: 'client', now, request: req }] });
const flipAt = (s, idx) => `${s.slice(0, idx)}${s[idx] === '0' ? '1' : '0'}${s.slice(idx + 1)}`;

// 每条向量：[说明, 策略覆盖, 由策略生成场景的函数（用参考签名构造请求）, 期望（点路径 → 值）]
const VECTORS = [
  ['strict：合法签名请求被接受，完整时间线四事件', {},
    (p) => one(refSign(p, BASE_REQ)),
    [['accepted', true], ['steps.0.accepted', true], ['steps.0.reason', 'accepted'],
      ['steps.0.events.0.decision', 'valid'], ['steps.0.events.0.digest', 'sha256'], ['steps.0.events.0.algorithm', 'hmac-sha256'],
      ['steps.0.events.0.comparedChars', 64], ['steps.0.events.0.expectedChars', 64], ['steps.0.events.0.secretBytes', 32],
      ['steps.0.events.1.decision', 'accepted-within-window'], ['steps.0.events.1.ageMs', 0], ['steps.0.events.1.mode', 'absolute'],
      ['steps.0.events.2.decision', 'skipped-no-cache'], ['steps.0.events.3.accepted', true], ['steps.0.events.3.reason', 'accepted'],
      ['events.length', 4]]],

  ['strict：窗口上界恰好 +300000ms 接受', {},
    (p) => one(refSign(p, BASE_REQ), REF_T0 + 300000),
    [['accepted', true], ['steps.0.events.1.decision', 'accepted-within-window'], ['steps.0.events.1.ageMs', 300000], ['events.length', 4]]],

  ['strict：窗口上界 +300001ms 超 1ms 拒绝', {},
    (p) => one(refSign(p, BASE_REQ), REF_T0 + 300001),
    [['accepted', false], ['steps.0.reason', 'timestamp-out-of-window'], ['steps.0.events.1.decision', 'rejected-out-of-window'],
      ['steps.0.events.1.ageMs', 300001], ['steps.0.events.2.accepted', false], ['steps.0.events.2.reason', 'timestamp-out-of-window'], ['events.length', 3]]],

  ['strict：窗口下界（未来 300000ms）恰好接受', {},
    (p) => one(refSign(p, { ...BASE_REQ, ts: REF_T0 + 300000 })),
    [['accepted', true], ['steps.0.events.1.decision', 'accepted-within-window'], ['steps.0.events.1.ageMs', -300000]]],

  ['strict：窗口下界（未来 300001ms）超 1ms 拒绝', {},
    (p) => one(refSign(p, { ...BASE_REQ, ts: REF_T0 + 300001 })),
    [['accepted', false], ['steps.0.reason', 'timestamp-out-of-window'], ['steps.0.events.1.decision', 'rejected-out-of-window'], ['steps.0.events.1.ageMs', -300001]]],

  ['header-trusted + alg=none：验签被跳过、空签名被接受', { scheme: { algorithmSource: 'header-trusted' } },
    (p) => one({ id: 'evt_1', amount: 100, nonce: 'n_1', ts: REF_T0, alg: 'none', signature: '' }),
    [['accepted', true], ['steps.0.events.0.decision', 'accepted-alg-none'], ['steps.0.events.0.algorithm', 'none'],
      ['steps.0.events.0.digest', null], ['steps.0.events.0.comparedChars', 0], ['steps.0.events.0.expectedChars', 0],
      ['steps.0.events.0.secretBytes', 32], ['steps.0.events.1.decision', 'accepted-within-window'],
      ['steps.0.events.2.decision', 'skipped-no-cache'], ['events.length', 4]]],

  ['header-trusted + 未知算法 rsa-md5：拒绝（unknown-algorithm）', { scheme: { algorithmSource: 'header-trusted' } },
    (p) => one({ ...BASE_REQ, alg: 'rsa-md5', signature: '00' }),
    [['accepted', false], ['steps.0.reason', 'unknown-algorithm'], ['steps.0.events.0.decision', 'rejected-unknown-algorithm'],
      ['steps.0.events.0.algorithm', 'rsa-md5'], ['steps.0.events.0.digest', null], ['steps.0.events.0.comparedChars', 0],
      ['steps.0.events.1.accepted', false], ['steps.0.events.1.reason', 'unknown-algorithm'], ['events.length', 2]]],

  ['constant-time：首字符翻转 → 仍比较全部 64 字符后判不等', {},
    (p) => { const s = refSign(p, BASE_REQ); return one({ ...s, signature: flipAt(s.signature, 0) }); },
    [['accepted', false], ['steps.0.reason', 'bad-signature'], ['steps.0.events.0.decision', 'invalid'],
      ['steps.0.events.0.comparedChars', 64], ['steps.0.events.0.expectedChars', 64], ['steps.0.events.1.reason', 'bad-signature'], ['events.length', 2]]],

  ['constant-time：短签名（8 字符）→ 仍比较全部 64 字符', {},
    (p) => { const s = refSign(p, BASE_REQ); return one({ ...s, signature: s.signature.slice(0, 8) }); },
    [['accepted', false], ['steps.0.events.0.comparedChars', 64], ['steps.0.events.0.expectedChars', 64], ['steps.0.events.0.decision', 'invalid']]],

  ['early-exit：首字符不同 → 只比较 1 个字符', { scheme: { comparison: 'early-exit' } },
    (p) => { const s = refSign(p, BASE_REQ); return one({ ...s, signature: flipAt(s.signature, 0) }); },
    [['accepted', false], ['steps.0.events.0.comparedChars', 1], ['steps.0.events.0.expectedChars', 64], ['steps.0.events.0.decision', 'invalid']]],

  ['early-exit：第 8 个字符不同 → 比较 8 个字符', { scheme: { comparison: 'early-exit' } },
    (p) => { const s = refSign(p, BASE_REQ); return one({ ...s, signature: flipAt(s.signature, 7) }); },
    [['accepted', false], ['steps.0.events.0.comparedChars', 8], ['steps.0.events.0.expectedChars', 64]]],

  ['early-exit：短签名 8 字符 → 比较 8 个字符（不是 9）', { scheme: { comparison: 'early-exit' } },
    (p) => { const s = refSign(p, BASE_REQ); return one({ ...s, signature: s.signature.slice(0, 8) }); },
    [['accepted', false], ['steps.0.events.0.comparedChars', 8], ['steps.0.events.0.expectedChars', 64]]],

  ['early-exit：空签名 → 一个字符也没比较（0）', { scheme: { comparison: 'early-exit' } },
    (p) => { const s = refSign(p, BASE_REQ); return one({ ...s, signature: '' }); },
    [['accepted', false], ['steps.0.events.0.comparedChars', 0], ['steps.0.events.0.expectedChars', 64]]],

  ['early-exit：完全匹配 → 比较 64 个字符后通过', { scheme: { comparison: 'early-exit' } },
    (p) => one(refSign(p, BASE_REQ)),
    [['accepted', true], ['steps.0.events.0.decision', 'valid'], ['steps.0.events.0.comparedChars', 64]]],

  ['hmac-sha1：摘要 sha1、40 字符，提示级偏离仍接受', { scheme: { algorithm: 'hmac-sha1' } },
    (p) => one(refSign(p, BASE_REQ)),
    [['accepted', true], ['steps.0.events.0.algorithm', 'hmac-sha1'], ['steps.0.events.0.digest', 'sha1'],
      ['steps.0.events.0.expectedChars', 40], ['steps.0.events.0.comparedChars', 40]]],

  ['hmac-sha512 + 64 字节密钥：摘要 sha512、128 字符', { scheme: { algorithm: 'hmac-sha512' }, secret: { lengthBytes: 64 } },
    (p) => one(refSign(p, BASE_REQ)),
    [['accepted', true], ['steps.0.events.0.digest', 'sha512'], ['steps.0.events.0.expectedChars', 128],
      ['steps.0.events.0.comparedChars', 128], ['steps.0.events.0.secretBytes', 64]]],

  ['lengthBytes=16：密钥 16 字节仍能通过验签（secretBytes 可观测）', { secret: { lengthBytes: 16 } },
    (p) => one(refSign(p, BASE_REQ)),
    [['accepted', true], ['steps.0.events.0.secretBytes', 16], ['steps.0.events.0.decision', 'valid']]],

  ['partial scope：篡改 amount 与 nonce 后原签名仍通过', { payload: { scope: 'partial' } },
    (p) => { const s = refSign(p, BASE_REQ); return one({ ...s, amount: 999999, nonce: 'n_2' }); },
    [['accepted', true], ['steps.0.events.0.decision', 'valid'], ['steps.0.request.amount', 999999], ['steps.0.request.nonce', 'n_2']]],

  ['partial scope + binding=signed：改写 ts 仍会使签名失效', { payload: { scope: 'partial' } },
    (p) => { const s = refSign(p, BASE_REQ); return one({ ...s, ts: REF_T0 + 5 }); },
    [['accepted', false], ['steps.0.reason', 'bad-signature'], ['steps.0.events.0.decision', 'invalid']]],

  ['binding=unsigned：改写已过期请求的时间戳后原签名仍有效', { timestamp: { binding: 'unsigned' } },
    (p) => { const expired = refSign(p, { ...BASE_REQ, ts: REF_T0 - 400000 }); return one({ ...expired, ts: REF_T0 }); },
    [['accepted', true], ['steps.0.events.0.decision', 'valid'], ['steps.0.events.1.decision', 'accepted-within-window'], ['steps.0.events.1.ageMs', 0]]],

  ['check=none：10^7 ms 后的陈旧请求原样重放仍被接受', { timestamp: { check: 'none' } },
    (p) => one(refSign(p, BASE_REQ), REF_T0 + 10000000),
    [['accepted', true], ['steps.0.events.1.decision', 'skipped-unchecked'], ['steps.0.events.1.ageMs', 10000000], ['steps.0.events.1.mode', 'none']]],

  ['upper-bound-only：未来 86400000ms 的时间戳当下即被接受（age 为负）', { timestamp: { window: 'upper-bound-only' } },
    (p) => one(refSign(p, { ...BASE_REQ, ts: REF_T0 + 86400000 })),
    [['accepted', true], ['steps.0.events.1.decision', 'accepted-future'], ['steps.0.events.1.ageMs', -86400000], ['steps.0.events.1.mode', 'upper-bound-only']]],

  ['upper-bound-only：过去 300001ms 仍被拒绝', { timestamp: { window: 'upper-bound-only' } },
    (p) => one(refSign(p, { ...BASE_REQ, ts: REF_T0 - 300001 })),
    [['accepted', false], ['steps.0.reason', 'timestamp-out-of-window'], ['steps.0.events.1.decision', 'rejected-out-of-window'],
      ['steps.0.events.1.mode', 'upper-bound-only'], ['steps.0.events.1.ageMs', 300001]]],

  ['toleranceMs=1000：恰好 +1000ms 接受、+1001ms 拒绝（两步共用同一签名）', { timestamp: { toleranceMs: 1000 } },
    (p) => {
      const s = refSign(p, BASE_REQ);
      return { kind: 'stale-replay', steps: [{ actor: 'sender', now: REF_T0 + 1000, request: s }, { actor: 'attacker', now: REF_T0 + 1001, request: s }] };
    },
    [['steps.0.accepted', true], ['steps.0.events.1.decision', 'accepted-within-window'], ['steps.0.events.1.ageMs', 1000],
      ['steps.1.accepted', false], ['steps.1.reason', 'timestamp-out-of-window'], ['steps.1.events.1.ageMs', 1001], ['accepted', false]]],

  ['nonce-cache：首次记入缓存，1ms 后同 nonce 重放被拒', { replay: { mode: 'nonce-cache' } },
    (p) => { const s = refSign(p, BASE_REQ); return { kind: 'stale-replay', steps: [{ actor: 'sender', now: REF_T0, request: s }, { actor: 'attacker', now: REF_T0 + 1, request: s }] }; },
    [['accepted', false], ['steps.0.accepted', true], ['steps.0.events.2.decision', 'recorded-nonce'], ['steps.0.events.2.expiresAt', REF_T0 + 600000],
      ['steps.1.reason', 'replayed-nonce'], ['steps.1.events.2.decision', 'rejected-replayed-nonce'], ['steps.1.events.2.expiresAt', REF_T0 + 600000],
      ['steps.1.events.3.reason', 'replayed-nonce'], ['steps.1.events.length', 4]]],

  // 两条边界向量把时间戳窗口放到 600000ms，让第二步落在时间戳窗口内，专门考 nonce 缓存的半开区间 [acceptedAt, expiresAt)。
  ['nonce-cache：到期前 1ms（T0+599999）仍被拒', { replay: { mode: 'nonce-cache' }, timestamp: { toleranceMs: 600000 } },
    (p) => { const s = refSign(p, BASE_REQ); return { kind: 'stale-replay', steps: [{ actor: 'sender', now: REF_T0, request: s }, { actor: 'attacker', now: REF_T0 + 599999, request: s }] }; },
    [['accepted', false], ['steps.1.reason', 'replayed-nonce'], ['steps.1.events.2.decision', 'rejected-replayed-nonce'], ['steps.1.events.2.expiresAt', REF_T0 + 600000]]],

  ['nonce-cache：恰在到期时刻 T0+600000 清除旧条目并重新记入', { replay: { mode: 'nonce-cache' }, timestamp: { toleranceMs: 600000 } },
    (p) => { const s = refSign(p, BASE_REQ); return { kind: 'stale-replay', steps: [{ actor: 'sender', now: REF_T0, request: s }, { actor: 'attacker', now: REF_T0 + 600000, request: s }] }; },
    [['accepted', true], ['steps.1.reason', 'accepted'], ['steps.1.events.2.decision', 'recorded-nonce'], ['steps.1.events.2.expiresAt', REF_T0 + 1200000]]],

  ['nonce 缺口：TTL 100000ms < 窗口 300000ms，TTL 过期 1ms 后重放被接受', { replay: { mode: 'nonce-cache', nonceTtlMs: 100000 }, timestamp: { toleranceMs: 300000 } },
    (p) => { const s = refSign(p, BASE_REQ); return { kind: 'stale-replay', steps: [{ actor: 'sender', now: REF_T0, request: s }, { actor: 'attacker', now: REF_T0 + 100001, request: s }] }; },
    [['accepted', true], ['steps.0.events.2.expiresAt', REF_T0 + 100000], ['steps.1.events.1.decision', 'accepted-within-window'],
      ['steps.1.events.1.ageMs', 100001], ['steps.1.events.2.decision', 'recorded-nonce'], ['steps.1.events.2.expiresAt', REF_T0 + 200001]]],

  ['nonce 改写：partial scope + nonce 缓存，换成新 nonce 后缓存未命中', { payload: { scope: 'partial' }, replay: { mode: 'nonce-cache' } },
    (p) => { const s = refSign(p, BASE_REQ); return { kind: 'nonce-rewrite-replay', steps: [{ actor: 'sender', now: REF_T0, request: s }, { actor: 'attacker', now: REF_T0 + 1, request: { ...s, nonce: 'n_2' } }] }; },
    [['accepted', true], ['steps.1.events.0.decision', 'valid'], ['steps.1.events.2.decision', 'recorded-nonce'], ['steps.1.events.2.nonce', 'n_2'], ['steps.1.events.2.expiresAt', REF_T0 + 600001]]],

  ['非字符串签名按空串处理（constant-time 仍比较 64 字符）', {},
    (p) => { const s = refSign(p, BASE_REQ); return one({ ...s, signature: 12345 }); },
    [['accepted', false], ['steps.0.events.0.decision', 'invalid'], ['steps.0.events.0.comparedChars', 64], ['steps.0.events.0.expectedChars', 64]]],
];

function checkVectors(simFn = refSimulate) {
  const problems = [];
  let checks = 0;
  for (const [name, overrides, build, expects] of VECTORS) {
    checks += 1;
    const policy = validatePolicy({ schema: SCHEMA, name: 'vector', ...overrides });
    const scenario = build(policy);
    let refRes;
    let engRes;
    try {
      refRes = simFn(policy, scenario);
    } catch (e) {
      problems.push(`向量「${name}」：参考求值器抛错 ${e.message}`);
      continue;
    }
    try {
      engRes = simulate(policy, scenario);
    } catch (e) {
      problems.push(`向量「${name}」：engine 抛错 ${e.message}`);
      continue;
    }
    for (const [who, got] of [['参考求值器', refRes], ['engine', engRes]]) {
      for (const [path, want] of expects) {
        const actual = pick(got, path);
        if (stable(actual) !== stable(want)) {
          problems.push(`向量「${name}」：${who} 的 ${path} = ${JSON.stringify(actual)}，期望 ${JSON.stringify(want)}`);
        }
      }
    }
    if (stable(refRes) !== stable(engRes)) problems.push(`向量「${name}」：参考求值器与 engine 的整体结果不一致`);
  }

  // 签名向量：engine.signRequest vs 参考 HMAC 签名（3 算法 × 3 密钥长度 × 2 覆盖 × 2 绑定）
  let signChecks = 0;
  for (const algorithm of ['hmac-sha256', 'hmac-sha512', 'hmac-sha1']) {
    for (const lengthBytes of [16, 32, 64]) {
      for (const scope of ['full', 'partial']) {
        for (const binding of ['signed', 'unsigned']) {
          signChecks += 1;
          const policy = validatePolicy({ schema: SCHEMA, name: 'sign', scheme: { algorithm }, secret: { lengthBytes }, payload: { scope }, timestamp: { binding } });
          const eng = signRequest(policy, BASE_REQ);
          const ref = refSign(policy, BASE_REQ);
          if (stable(eng) !== stable(ref)) {
            problems.push(`签名向量 ${algorithm}/${lengthBytes}/${scope}/${binding}：engine=${eng.signature} ≠ 参考=${ref.signature}`);
          }
        }
      }
    }
  }
  return { problems, checks, signChecks };
}

// ── B. 求值器网格：engine.simulate vs 参考求值器 ─────────────────────

function buildGridPolicies() {
  const out = [];
  const values = REF_ENUM_VALUES;
  for (const algorithm of values['scheme.algorithm']) {
    for (const algorithmSource of values['scheme.algorithmSource']) {
      for (const comparison of values['scheme.comparison']) {
        for (const scope of values['payload.scope']) {
          for (const binding of values['timestamp.binding']) {
            for (const check of values['timestamp.check']) {
              for (const window of values['timestamp.window']) {
                for (const mode of values['replay.mode']) {
                  out.push({
                    tag: `enum:${algorithm}/${algorithmSource}/${comparison}/${scope}/${binding}/${check}/${window}/${mode}`,
                    raw: {
                      schema: SCHEMA, name: 'grid',
                      scheme: { algorithm, algorithmSource, comparison },
                      payload: { scope },
                      timestamp: { binding, check, window },
                      replay: { mode },
                    },
                  });
                }
              }
            }
          }
        }
      }
    }
  }
  for (const toleranceMs of [1000, 100000, 300000, 600000, 1000000, 86400000]) {
    for (const nonceTtlMs of [1000, 100000, 600000, 1000000, 604800000]) {
      for (const lengthBytes of [16, 32, 64]) {
        for (const mode of ['none', 'nonce-cache', 'opaque']) {
          for (const check of ['enforced', 'none']) {
            out.push({
              tag: `num:${toleranceMs}/${nonceTtlMs}/${lengthBytes}/${mode}/${check}`,
              raw: {
                schema: SCHEMA, name: 'numgrid',
                timestamp: { check, toleranceMs },
                replay: { mode, nonceTtlMs },
                secret: { lengthBytes },
              },
            });
          }
        }
      }
    }
  }
  return out;
}

function checkEvaluator(simFn = refSimulate) {
  const problems = [];
  const policies = buildGridPolicies();
  let cells = 0;
  for (const { tag, raw } of policies) {
    const policy = validatePolicy(raw);
    for (const kind of REF_KINDS) {
      cells += 1;
      const scenario = refScenario(policy, kind);
      const eng = stable(simulate(policy, scenario));
      const ref = stable(simFn(policy, scenario));
      if (eng !== ref) {
        if (problems.length < 12) {
          problems.push(`策略 ${tag} × 场景 ${kind}：engine=${eng.slice(0, 200)} ≠ 参考=${ref.slice(0, 200)}`);
        } else {
          problems.push(`策略 ${tag} × 场景 ${kind} 不一致`);
        }
      }
    }
  }
  return { problems, policies: policies.length, scenarios: REF_KINDS.length, cells };
}

// ── C. 见证复核 + D. 结论 / 证明 / 发现重算 ──────────────────────────

function validFixtureNames() {
  return readdirSync(FIX).filter((n) => n.endsWith('.json') && !n.startsWith('invalid-')).sort();
}

function checkWitnesses(opts = {}) {
  const problems = [];
  const predicates = opts.predicates ?? Object.fromEntries(WITNESS_SPECS.map((s) => [s.code, s.pred]));
  let fixtures = 0;
  let witnesses = 0;
  let predicatesChecked = 0;
  let controlled = 0;
  let masked = 0;

  for (const name of validFixtureNames()) {
    fixtures += 1;
    const raw = JSON.parse(readFileSync(join(FIX, name), 'utf8'));
    const policy = validatePolicy(raw);
    const res = auditPolicy(policy);

    // D. 结构证明义务与状态由参考实现重算
    const proof = provePolicy(policy);
    const wantObl = refObligations(policy);
    if (stable(proof.obligations.map((o) => ({ id: o.id, status: o.status }))) !== stable(wantObl)) {
      problems.push(`${name}: 结构证明义务与参考重算不一致`);
    }
    if (proof.status !== refProofStatus(wantObl)) {
      problems.push(`${name}: 结构证明状态 ${proof.status} 与参考重算 ${refProofStatus(wantObl)} 不一致`);
    }
    // opaque dial 列表按 REF_ENUM_DIALS 的登记顺序重算
    const expectedOpaque = refOpaqueDials(policy);
    if (JSON.stringify(res.opaqueDials) !== JSON.stringify(expectedOpaque)) {
      problems.push(`${name}: opaqueDials=${JSON.stringify(res.opaqueDials)} 与重算 ${JSON.stringify(expectedOpaque)} 不一致`);
    }
    // 发现集合（含提示级与 SP111）与顺序由参考实现独立重算
    const wantCodes = refExpectedFindingCodes(policy);
    const gotCodes = res.findings.map((f) => f.code);
    if (JSON.stringify(gotCodes) !== JSON.stringify(wantCodes)) {
      problems.push(`${name}: 发现集合 ${JSON.stringify(gotCodes)} 与参考重算 ${JSON.stringify(wantCodes)} 不一致`);
    }
    if (res.findings.some((f) => f.code === 'SP112')) problems.push(`${name}: 合法夹具上出现了两层证据矛盾 SP112`);
    // 结论 / 退出码由发现独立重算
    const wantVerdict = refVerdictFromCodes(gotCodes);
    if (res.verdict !== wantVerdict) problems.push(`${name}: 结论 ${res.verdict} 与发现重算 ${wantVerdict} 不一致`);
    if (exitCodeForVerdict(res.verdict) !== REF_EXIT[wantVerdict]) {
      problems.push(`${name}: 结论 ${res.verdict} 的退出码 ${exitCodeForVerdict(res.verdict)} 与期望 ${REF_EXIT[wantVerdict]} 不一致`);
    }
    for (const f of res.findings) {
      if (f.severity !== REF_SEVERITY[f.code]) problems.push(`${name}: 发现 ${f.code} 的严重度 ${f.severity} 与参考表不一致`);
      if (f.witness) {
        if (f.subject !== f.witness.rootDial) problems.push(`${name}: 带见证发现 ${f.code} 的 subject=${f.subject} 不是根因 dial`);
      } else if (f.code === 'SP111') {
        if (f.subject !== 'policy') problems.push(`${name}: SP111 的 subject 应为 policy，实得 ${f.subject}`);
      } else {
        problems.push(`${name}: 发现 ${f.code} 没有见证也不是 SP111`);
      }
    }
    const withWitness = res.findings.filter((f) => f.witness).length;
    if (withWitness !== res.witnesses.length) {
      problems.push(`${name}: 带见证的发现 ${withWitness} 条与 witnesses ${res.witnesses.length} 条不一致`);
    }
    // 见证集合由参考实现独立重算（顺序固定为 WITNESS_SPECS 顺序）
    const expectedW = expectedWitnessDetails(policy);
    const gotW = res.witnesses.map((w) => w.code);
    const wantW = expectedW.map((d) => d.code);
    if (JSON.stringify(gotW) !== JSON.stringify(wantW)) {
      problems.push(`${name}: 见证集合 ${JSON.stringify(gotW)} 与参考重算 ${JSON.stringify(wantW)} 不一致`);
    }

    for (const w of res.witnesses) {
      witnesses += 1;
      const code = w.code;
      const spec = SPEC_BY_CODE[code];
      const rule = RULES_BY_CODE.get(code);
      if (!spec || !rule) { problems.push(`${name}: 见证 ${code} 不在参考规格或规则表`); continue; }
      if (w.witness.kind !== spec.kind) {
        problems.push(`${name}: 见证 ${code} 的形态 ${w.witness.kind} 与参考规格 ${spec.kind} 不一致`);
      }
      if (rule.witnessKind !== spec.kind) {
        problems.push(`${name}: 规则表 witnessKind=${rule.witnessKind} 与参考规格 ${spec.kind} 不一致`);
      }
      if (!['controlled', 'masked'].includes(w.witness.necessity)) {
        problems.push(`${name}: 见证 ${code} 的 necessity=${JSON.stringify(w.witness.necessity)} 不在 controlled / masked 内`);
      }
      // 场景由参考实现按 evalPolicy 重建
      const evalPolicy = w.witness.necessity === 'masked' ? refIsolateDial(policy, w.witness.rootDial) : policy;
      const scenario = refScenario(evalPolicy, spec.kind);
      if (stable(w.witness.scenario) !== stable(scenario)) {
        problems.push(`${name}: 见证 ${code} 的场景与参考重建不一致`);
      }
      // 用参考求值器重跑场景，逐字段比对观测结果与事件时间线
      const refRes = refSimulate(evalPolicy, w.witness.scenario);
      const { events, ...observation } = refRes;
      if (stable(observation) !== stable(w.witness.observation)) {
        problems.push(`${name}: 见证 ${code} 的观测结果与参考求值器重跑不一致`);
      }
      if (stable(events) !== stable(w.witness.trace)) {
        problems.push(`${name}: 见证 ${code} 的事件时间线与参考求值器重跑不一致`);
      }
      if (stable(refRes) !== stable(simulate(evalPolicy, w.witness.scenario))) {
        problems.push(`${name}: 见证 ${code} 的场景经 engine 与参考求值器重跑结果不一致`);
      }
      const pred = predicates[code];
      if (!pred) { problems.push(`${name}: 见证 ${code} 没有对应的语义谓词`); continue; }
      predicatesChecked += 1;
      if (!pred(refRes)) {
        problems.push(`${name}: 见证 ${code} 的场景经参考求值器重跑后不构成它声称的违规`);
      }
      // 必要性归因：根因 dial 与 controlled / masked 由参考实现完整重算
      const want = refNecessity(policy, spec);
      if (!want) {
        problems.push(`${name}: 见证 ${code} 声称有归因，但参考实现重算 necessityOf 为 null`);
      } else if (want.root !== w.witness.rootDial || want.necessity !== w.witness.necessity) {
        problems.push(`${name}: 见证 ${code} 的归因（${w.witness.rootDial} / ${w.witness.necessity}）与参考重算（${want.root} / ${want.necessity}）不一致`);
      }
      if (w.witness.necessity === 'controlled') {
        controlled += 1;
        const resetPolicy = refResetDial(evalPolicy, w.witness.rootDial);
        const resetRes = refSimulate(resetPolicy, refScenario(resetPolicy, spec.kind));
        if (pred(resetRes)) {
          problems.push(`${name}: 见证 ${code} 声称受控归因，但把 ${w.witness.rootDial} 改回默认值后违规仍在（参考求值器复核）`);
        }
      } else if (w.witness.necessity === 'masked') {
        masked += 1;
        const iso = refIsolateDial(policy, w.witness.rootDial);
        if (!refDeviant(iso, w.witness.rootDial)) {
          problems.push(`${name}: 见证 ${code} 声称 masked，但隔离后 ${w.witness.rootDial} 已不是偏离值`);
        }
        if (!pred(refSimulate(iso, refScenario(iso, spec.kind)))) {
          problems.push(`${name}: 见证 ${code} 声称 masked，但隔离策略上谓词不成立`);
        }
        const resetIso = refResetDial(iso, w.witness.rootDial);
        if (pred(refSimulate(resetIso, refScenario(resetIso, spec.kind)))) {
          problems.push(`${name}: 见证 ${code} 声称 masked，但在隔离策略上把 ${w.witness.rootDial} 改回默认后违规仍在`);
        }
        // 原策略上确实成立（holds(policy) 为真），只是没有任何单一复位能消掉它
        if (!pred(refSimulate(policy, refScenario(policy, spec.kind)))) {
          problems.push(`${name}: 见证 ${code} 声称 masked，但原策略上谓词并不成立`);
        }
        for (const c of spec.candidates) {
          if (!refDeviant(policy, c)) continue;
          const resetC = refResetDial(policy, c);
          if (!pred(refSimulate(resetC, refScenario(resetC, spec.kind)))) {
            problems.push(`${name}: 见证 ${code} 声称 masked，但只复位 ${c} 就消掉了违规（应为 controlled）`);
          }
        }
      }
    }
  }
  return { problems, fixtures, witnesses, predicatesChecked, controlled, masked };
}

// ── E. 策略网格不变量 ───────────────────────────────────────────────

// 对一份审计结果做不变量检查；返回违反项列表（空 = 通过）。
function invariantViolations(res, label) {
  const out = [];
  if (res.findings.some((f) => f.code === 'SP112')) out.push(`${label}: 出现两层证据矛盾 SP112`);
  const expected = res.findings.some((f) => f.severity === 'critical' || f.severity === 'error')
    ? 'bypassable'
    : (res.findings.some((f) => f.severity === 'unproven') ? 'unproven' : 'sound');
  if (res.verdict !== expected) out.push(`${label}: 结论 ${res.verdict} 与发现重算 ${expected} 不一致`);
  if (exitCodeForVerdict(res.verdict) !== REF_EXIT[expected]) {
    out.push(`${label}: 退出码与结论不一致`);
  }
  for (let i = 1; i < res.findings.length; i += 1) {
    if (!(Number(res.findings[i - 1].code.slice(2)) < Number(res.findings[i].code.slice(2)))) {
      out.push(`${label}: 发现顺序不是严格递增（${res.findings[i - 1].code} → ${res.findings[i].code}）`);
    }
  }
  for (const f of res.findings) {
    if (!RULES_BY_CODE.has(f.code)) out.push(`${label}: 发现引用了未登记规则码 ${f.code}`);
    if (f.severity !== REF_SEVERITY[f.code]) out.push(`${label}: 发现 ${f.code} 的严重度与参考表不一致`);
    if (f.witness && f.witness.kind !== RULES_BY_CODE.get(f.code)?.witnessKind) {
      out.push(`${label}: 发现 ${f.code} 的见证形态与规则表不一致`);
    }
  }
  const withWitness = res.findings.filter((f) => f.witness).length;
  if (withWitness !== res.witnesses.length) out.push(`${label}: 带见证发现 ${withWitness} 条与 witnesses ${res.witnesses.length} 条不一致`);
  const opaque = res.opaqueDials.length;
  if ((opaque > 0) !== res.findings.some((f) => f.code === 'SP111')) {
    out.push(`${label}: SP111 的出现与 opaqueDials 数量（${opaque}）不一致`);
  }
  return out;
}

function checkInvariant() {
  const problems = [];
  let count = 0;
  for (const { tag, raw } of buildGridPolicies()) {
    count += 1;
    let policy;
    let res;
    try {
      policy = validatePolicy(raw);
      res = auditPolicy(policy);
    } catch (e) {
      problems.push(`策略网格抛错：${e.message} @ ${tag}`);
      continue;
    }
    const v = invariantViolations(res, `策略网格 ${tag}`);
    // 结构证明义务与参考重算一致（9288 份策略逐条核对 id + status）
    const wantObl = refObligations(policy);
    const gotObl = res.proof.obligations.map((o) => ({ id: o.id, status: o.status }));
    if (stable(gotObl) !== stable(wantObl)) v.push(`策略网格 ${tag}: 结构证明义务与参考重算不一致`);
    if (res.proof.status !== refProofStatus(wantObl)) v.push(`策略网格 ${tag}: 结构证明状态与参考重算不一致`);
    if (v.length > 0 && problems.length < 20) problems.push(...v);
  }
  return { problems, count };
}

// ── F. 受控实验 ─────────────────────────────────────────────────────

function controlledExperiments() {
  const problems = [];
  let checks = 0;

  // 1) 宽松参考求值器（忽略 timestamp.check，一律当 none）→ 向量表必须报红
  checks += 1;
  const lenientCheck = (policy, scenario) => refSimulate(refSet(policy, 'timestamp.check', 'none'), scenario);
  const v1 = checkVectors(lenientCheck);
  if (v1.problems.length === 0) problems.push('受控实验 1 失败：把参考求值器的 timestamp.check 一律当 none，向量表仍报一致');

  // 2) 忽略 payload.scope 的参考求值器（一律当 full）→ 求值网格必须出现不一致
  checks += 1;
  const ignoreScope = (policy, scenario) => refSimulate(refSet(policy, 'payload.scope', 'full'), scenario);
  const g1 = checkEvaluator(ignoreScope);
  if (g1.problems.length === 0) problems.push('受控实验 2 失败：让参考求值器忽略 payload.scope，求值网格仍报一致');

  // 3) 忽略 scheme.comparison 的参考求值器（一律当 constant-time）→ 求值网格必须出现不一致
  checks += 1;
  const ignoreComparison = (policy, scenario) => refSimulate(refSet(policy, 'scheme.comparison', 'constant-time'), scenario);
  const g2 = checkEvaluator(ignoreComparison);
  if (g2.problems.length === 0) problems.push('受控实验 3 失败：让参考求值器忽略 scheme.comparison，求值网格仍报一致');

  // 4) 恒真语义谓词 → 见证复核必须抓到「见证集合对不上 / 改回默认后谓词仍成立」之类的矛盾
  checks += 1;
  const alwaysTrue = new Proxy({}, { get: () => () => true });
  const weak = checkWitnesses({ predicates: alwaysTrue });
  if (weak.problems.length === 0) problems.push('受控实验 4 失败：把见证谓词换成恒真，见证复核仍报一致');

  // 5) 不变量检查器自测：伪造一份含 SP112 且结论不符、顺序颠倒的审计结果，必须报出违反项
  checks += 1;
  const fake = {
    findings: [
      { code: 'SP112', severity: 'unproven' },
      { code: 'SP101', severity: 'critical' },
    ],
    verdict: 'sound',
    witnesses: [],
    opaqueDials: [],
  };
  const v = invariantViolations(fake, '自测');
  if (!v.some((s) => s.includes('SP112')) || !v.some((s) => s.includes('结论')) || !v.some((s) => s.includes('顺序'))) {
    problems.push(`受控实验 5 失败：不变量检查器没抓到伪造结果的违反项（${JSON.stringify(v)}）`);
  }

  // 6) 伪造一份发现集合与参考重算不符的策略检查：直接验证 refExpectedFindingCodes 对策略的敏感性
  //    （同一份策略把 payload.scope 改成 partial 后，参考重算的发现集合必须变化）
  checks += 1;
  const basePolicy = validatePolicy({ schema: SCHEMA, name: 'ctrl' });
  const partialPolicy = validatePolicy({ schema: SCHEMA, name: 'ctrl', payload: { scope: 'partial' } });
  const c1 = refExpectedFindingCodes(basePolicy);
  const c2 = refExpectedFindingCodes(partialPolicy);
  if (JSON.stringify(c1) !== '[]' || JSON.stringify(c2) !== '["SP104"]') {
    problems.push(`受控实验 6 失败：参考发现重算对 payload.scope 不敏感（${JSON.stringify(c1)} / ${JSON.stringify(c2)}）`);
  }

  return { problems, checks };
}

const vec = checkVectors();
const grid = checkEvaluator();
const wit = checkWitnesses();
const inv = checkInvariant();
const ctrl = controlledExperiments();

const problems = [...vec.problems, ...grid.problems, ...wit.problems, ...inv.problems, ...ctrl.problems];

if (problems.length === 0) {
  console.log(
    `语义向量 ${vec.checks}/${vec.checks} 逐条一致（参考求值器 ↔ engine ↔ 手写期望；签名向量 ${vec.signChecks}/${vec.signChecks} 一致）· `
    + `求值网格 ${grid.policies} 份策略 × ${grid.scenarios} 个场景 = ${grid.cells} 格逐字段一致 · `
    + `见证复核 ${wit.fixtures} 份夹具 / ${wit.witnesses} 条（语义谓词 ${wit.predicatesChecked}/${wit.witnesses}；controlled ${wit.controlled} · masked ${wit.masked}；归因由参考实现重算）· `
    + `策略网格不变量 ${inv.count} 份策略无 SP112 / 结论一致 · 受控实验 ${ctrl.checks} 项通过`,
  );
  console.log('退出码 0');
  process.exitCode = 0;
} else {
  for (const p of problems.slice(0, 20)) console.log(`问题 ${p}`);
  console.log(`问题 ${problems.length} 条`);
  console.log('退出码 1');
  process.exitCode = 1;
}
