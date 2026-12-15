import test from 'node:test';
import assert from 'node:assert/strict';
import {
  SCHEMA, T0, SCENARIO_KINDS, DEFAULTS, effectivePolicy, secretFor, signingInput, algorithmFor,
  signRequest, createState, evaluate, simulate,
} from '../src/index.mjs';
import { makePolicy } from './helpers.mjs';

const raw = (extra = {}) => ({ schema: SCHEMA, name: 'e', ...extra });
const BASE = { id: 'evt_1', amount: 100, nonce: 'n_1', ts: T0 };
const ev = (r, step) => r.events.find((e) => e.step === step);

test('effectivePolicy：opaque dial 回落为安全默认值，缺省字段回落 DEFAULTS', () => {
  const p = makePolicy({ scheme: { algorithm: 'opaque', algorithmSource: 'opaque', comparison: 'opaque' }, payload: { scope: 'opaque' } });
  const eff = effectivePolicy(p);
  assert.equal(eff.scheme.algorithm, 'hmac-sha256');
  assert.equal(eff.scheme.algorithmSource, 'policy-fixed');
  assert.equal(eff.scheme.comparison, 'constant-time');
  assert.equal(eff.payload.scope, 'full');
  assert.equal(eff.timestamp.check, 'enforced');
  assert.equal(eff.replay.mode, 'none');
  assert.equal(eff.timestamp.toleranceMs, 300000);
  assert.equal(eff.replay.nonceTtlMs, 600000);
  assert.equal(eff.secret.lengthBytes, 32);
  assert.deepEqual(effectivePolicy({}), effectivePolicy(makePolicy()));
  assert.equal(DEFAULTS['scheme.algorithm'], 'hmac-sha256');
});

test('signingInput：scope=full/partial 与 binding=signed/unsigned 的四种签名输入', () => {
  const mk = (scope, binding) => effectivePolicy(makePolicy({ payload: { scope }, timestamp: { binding } }));
  assert.equal(signingInput(mk('full', 'signed'), BASE), `sigproof.v1\nid=evt_1\namount=100\nnonce=n_1\nts=${T0}`);
  assert.equal(signingInput(mk('full', 'unsigned'), BASE), 'sigproof.v1\nid=evt_1\namount=100\nnonce=n_1');
  assert.equal(signingInput(mk('partial', 'signed'), BASE), `sigproof.v1\nid=evt_1\nts=${T0}`);
  assert.equal(signingInput(mk('partial', 'unsigned'), BASE), 'sigproof.v1\nid=evt_1');
  const changed = { ...BASE, amount: 999999, nonce: 'n_2' };
  assert.notEqual(signingInput(mk('full', 'signed'), BASE), signingInput(mk('full', 'signed'), { ...BASE, ts: T0 + 5 }));
  assert.notEqual(signingInput(mk('full', 'signed'), BASE), signingInput(mk('full', 'signed'), changed));
  assert.equal(signingInput(mk('partial', 'unsigned'), BASE), signingInput(mk('partial', 'unsigned'), { ...changed, ts: T0 + 5 }));
});

test('signRequest / secretFor：按策略算法与密钥长度真算 HMAC，算法不同签名不同', () => {
  const p256 = makePolicy();
  const p512 = makePolicy({ scheme: { algorithm: 'hmac-sha512' }, secret: { lengthBytes: 64 } });
  const p1 = makePolicy({ scheme: { algorithm: 'hmac-sha1' } });
  const s256 = signRequest(p256, BASE);
  const s512 = signRequest(p512, BASE);
  const s1 = signRequest(p1, BASE);
  assert.equal(s256.alg, 'hmac-sha256');
  assert.equal(s256.signature.length, 64);
  assert.equal(s512.alg, 'hmac-sha512');
  assert.equal(s512.signature.length, 128);
  assert.equal(s1.alg, 'hmac-sha1');
  assert.equal(s1.signature.length, 40);
  assert.notEqual(s256.signature, s512.signature);
  assert.match(s256.signature, /^[0-9a-f]+$/);
  assert.equal(secretFor(effectivePolicy(p256)).length, 32);
  assert.equal(secretFor(effectivePolicy(p512)).length, 64);
  assert.equal(secretFor(effectivePolicy(p256)), secretFor(effectivePolicy(makePolicy({ secret: { lengthBytes: 32 } }))));
  assert.equal(signRequest(p256, BASE).signature, s256.signature);
  const pShort = makePolicy({ secret: { lengthBytes: 16 } });
  assert.notEqual(signRequest(pShort, BASE).signature, s256.signature);
});

test('evaluate：严格策略下合法请求被接受，完整事件时间线（signature → timestamp → replay → decision）', () => {
  const p = makePolicy();
  const st = createState();
  const r = evaluate(p, st, signRequest(p, BASE), T0);
  assert.equal(r.accepted, true);
  assert.equal(r.reason, 'accepted');
  assert.deepEqual(r.events.map((e) => e.step), ['signature', 'timestamp', 'replay', 'decision']);
  assert.deepEqual(r.events[0], {
    step: 'signature', at: T0, algorithm: 'hmac-sha256', digest: 'sha256', secretBytes: 32,
    ok: true, comparedChars: 64, expectedChars: 64, decision: 'valid',
  });
  assert.deepEqual(r.events[1], {
    step: 'timestamp', at: T0, mode: 'absolute', ageMs: 0, toleranceMs: 300000, ok: true, decision: 'accepted-within-window',
  });
  assert.deepEqual(r.events[2], {
    step: 'replay', at: T0, mode: 'none', nonce: 'n_1', ok: true, decision: 'skipped-no-cache',
  });
  assert.deepEqual(r.events[3], { step: 'decision', at: T0, accepted: true, reason: 'accepted' });
  assert.deepEqual(st, { seen: {} });
});

test('evaluate：验签失败与未知算法被拒，不再进入时间戳与重放阶段', () => {
  const p = makePolicy();
  const signed = signRequest(p, BASE);
  const bad = evaluate(p, createState(), { ...signed, signature: '0'.repeat(64) }, T0);
  assert.equal(bad.accepted, false);
  assert.equal(bad.reason, 'bad-signature');
  assert.deepEqual(bad.events.map((e) => e.step), ['signature', 'decision']);
  assert.equal(ev(bad, 'signature').ok, false);
  assert.equal(ev(bad, 'signature').decision, 'invalid');
  assert.equal(ev(bad, 'signature').comparedChars, 64);
  assert.deepEqual(ev(bad, 'decision'), { step: 'decision', at: T0, accepted: false, reason: 'bad-signature' });

  const ht = makePolicy({ scheme: { algorithmSource: 'header-trusted' } });
  const unknown = evaluate(ht, createState(), { ...signRequest(ht, BASE), alg: 'rsa-md5' }, T0);
  assert.equal(unknown.accepted, false);
  assert.equal(unknown.reason, 'unknown-algorithm');
  assert.equal(ev(unknown, 'signature').decision, 'rejected-unknown-algorithm');
  assert.equal(ev(unknown, 'signature').algorithm, 'rsa-md5');
  assert.equal(ev(unknown, 'signature').digest, null);
  assert.equal(ev(unknown, 'signature').comparedChars, 0);
  assert.equal(unknown.events.length, 2);

  const noSig = evaluate(p, createState(), { ...BASE }, T0);
  assert.equal(noSig.accepted, false);
  assert.equal(ev(noSig, 'signature').decision, 'invalid');
});

test('evaluate：algorithmSource=header-trusted 时 alg=none 跳过验签、未知算法拒绝', () => {
  const ht = makePolicy({ scheme: { algorithmSource: 'header-trusted' } });
  const r = evaluate(ht, createState(), { ...BASE, alg: 'none', signature: '' }, T0);
  assert.equal(r.accepted, true);
  assert.equal(ev(r, 'signature').decision, 'accepted-alg-none');
  assert.equal(ev(r, 'signature').algorithm, 'none');
  assert.equal(ev(r, 'signature').digest, null);
  assert.equal(ev(r, 'signature').comparedChars, 0);
  assert.equal(ev(r, 'signature').expectedChars, 0);
  assert.equal(ev(r, 'signature').secretBytes, 32);

  const fixed = makePolicy();
  const f = evaluate(fixed, createState(), { ...BASE, alg: 'none', signature: '' }, T0);
  assert.equal(f.accepted, false);
  assert.equal(f.reason, 'bad-signature');
  assert.equal(ev(f, 'signature').algorithm, 'hmac-sha256');
  assert.equal(algorithmFor(effectivePolicy(fixed), { alg: 'none' }), 'hmac-sha256');
  assert.equal(algorithmFor(effectivePolicy(ht), { alg: 'none' }), 'none');
  assert.equal(algorithmFor(effectivePolicy(ht), {}), 'hmac-sha256');

  const good = signRequest(ht, BASE);
  assert.equal(evaluate(ht, createState(), good, T0).accepted, true);
  const sha512Header = evaluate(ht, createState(), { ...BASE, alg: 'hmac-sha512', signature: signRequest(makePolicy({ scheme: { algorithm: 'hmac-sha512' } }), BASE).signature }, T0);
  assert.equal(sha512Header.accepted, true);
  assert.equal(ev(sha512Header, 'signature').digest, 'sha512');
});

test('evaluate：comparison=early-exit 的 comparedChars 等于首个不等位置 +1，constant-time 恒为全长', () => {
  const p = makePolicy();
  const signed = signRequest(p, BASE);
  const flip = (sig, idx) => {
    const c = sig[idx] === '0' ? '1' : '0';
    return sig.slice(0, idx) + c + sig.slice(idx + 1);
  };
  const ct = evaluate(p, createState(), { ...signed, signature: flip(signed.signature, 10) }, T0);
  assert.equal(ev(ct, 'signature').ok, false);
  assert.equal(ev(ct, 'signature').comparedChars, 64);
  assert.equal(ev(ct, 'signature').expectedChars, 64);
  const ctOk = evaluate(p, createState(), signed, T0);
  assert.equal(ev(ctOk, 'signature').comparedChars, 64);

  const ee = makePolicy({ scheme: { comparison: 'early-exit' } });
  for (const idx of [0, 1, 10, 63]) {
    const r = evaluate(ee, createState(), { ...signed, signature: flip(signed.signature, idx) }, T0);
    assert.equal(ev(r, 'signature').ok, false);
    assert.equal(ev(r, 'signature').comparedChars, idx + 1, `首个不等位置 ${idx}`);
    assert.equal(ev(r, 'signature').expectedChars, 64);
  }
  const eeOk = evaluate(ee, createState(), signed, T0);
  assert.equal(ev(eeOk, 'signature').ok, true);
  assert.equal(ev(eeOk, 'signature').comparedChars, 64);
  const short = evaluate(ee, createState(), { ...signed, signature: signed.signature.slice(0, 8) }, T0);
  assert.equal(ev(short, 'signature').ok, false);
  assert.equal(ev(short, 'signature').comparedChars, 8);
  const empty = evaluate(ee, createState(), { ...signed, signature: '' }, T0);
  assert.equal(ev(empty, 'signature').ok, false);
  assert.equal(ev(empty, 'signature').comparedChars, 0);
});

test('evaluate：时间戳窗口 absolute 双向设界（恰在边界内接受、超 1ms 拒绝）', () => {
  const p = makePolicy();
  const signed = signRequest(p, BASE);
  const at = (now) => evaluate(p, createState(), signed, now);
  assert.equal(at(T0 + 300000).accepted, true);
  assert.equal(ev(at(T0 + 300000), 'timestamp').decision, 'accepted-within-window');
  assert.equal(at(T0 + 300001).accepted, false);
  assert.equal(at(T0 + 300001).reason, 'timestamp-out-of-window');
  assert.deepEqual(ev(at(T0 + 300001), 'timestamp'), {
    step: 'timestamp', at: T0 + 300001, mode: 'absolute', ageMs: 300001, toleranceMs: 300000, ok: false, decision: 'rejected-out-of-window',
  });
  assert.equal(at(T0 - 300000).accepted, true);
  assert.equal(ev(at(T0 - 300000), 'timestamp').ageMs, -300000);
  assert.equal(at(T0 - 300001).accepted, false);
  assert.equal(ev(at(T0 - 300001), 'timestamp').ageMs, -300001);
  assert.deepEqual(at(T0 - 300001).events.map((e) => e.step), ['signature', 'timestamp', 'decision']);
  const strict = makePolicy({ timestamp: { toleranceMs: 1000 } });
  const s = signRequest(strict, BASE);
  assert.equal(evaluate(strict, createState(), s, T0 + 1000).accepted, true);
  assert.equal(evaluate(strict, createState(), s, T0 + 1001).accepted, false);
});

test('evaluate：window=upper-bound-only 接受未来时间戳（accepted-future），check=none 跳过校验', () => {
  const ub = makePolicy({ timestamp: { window: 'upper-bound-only' } });
  const future = signRequest(ub, { ...BASE, ts: T0 + 86400000 });
  const r = evaluate(ub, createState(), future, T0);
  assert.equal(r.accepted, true);
  assert.equal(ev(r, 'timestamp').decision, 'accepted-future');
  assert.equal(ev(r, 'timestamp').mode, 'upper-bound-only');
  assert.equal(ev(r, 'timestamp').ageMs, -86400000);
  assert.equal(ev(r, 'timestamp').toleranceMs, 300000);
  const exact = evaluate(ub, createState(), future, T0 + 86400000 + 300000);
  assert.equal(exact.accepted, true);
  assert.equal(ev(exact, 'timestamp').decision, 'accepted-within-window');
  assert.equal(ev(exact, 'timestamp').ageMs, 300000);
  const late = evaluate(ub, createState(), future, T0 + 86400000 + 300001);
  assert.equal(late.accepted, false);
  assert.equal(ev(late, 'timestamp').decision, 'rejected-out-of-window');
  assert.equal(late.events.length, 3);

  const none = makePolicy({ timestamp: { check: 'none' } });
  const stale = signRequest(none, { ...BASE, ts: T0 - 99999999 });
  const s = evaluate(none, createState(), stale, T0);
  assert.equal(s.accepted, true);
  assert.equal(ev(s, 'timestamp').decision, 'skipped-unchecked');
  assert.equal(ev(s, 'timestamp').mode, 'none');
  assert.equal(ev(s, 'timestamp').ok, true);
  assert.equal(ev(s, 'timestamp').ageMs, 99999999);
});

test('evaluate：nonce 缓存半开区间 [acceptedAt, expiresAt) —— 恰在到期时刻可再次使用，提前 1ms 被拒', () => {
  const p = makePolicy({ replay: { mode: 'nonce-cache', nonceTtlMs: 5000 } });
  const signed = signRequest(p, BASE);
  const st = createState();
  const first = evaluate(p, st, signed, T0);
  assert.equal(first.accepted, true);
  assert.deepEqual(ev(first, 'replay'), {
    step: 'replay', at: T0, mode: 'nonce-cache', nonce: 'n_1', ok: true, decision: 'recorded-nonce', expiresAt: T0 + 5000,
  });
  assert.deepEqual(st, { seen: { n_1: T0 + 5000 } });
  const early = evaluate(p, st, signed, T0 + 4999);
  assert.equal(early.accepted, false);
  assert.equal(early.reason, 'replayed-nonce');
  assert.deepEqual(ev(early, 'replay'), {
    step: 'replay', at: T0 + 4999, mode: 'nonce-cache', nonce: 'n_1', ok: false, decision: 'rejected-replayed-nonce', expiresAt: T0 + 5000,
  });
  assert.deepEqual(early.events.map((e) => e.step), ['signature', 'timestamp', 'replay', 'decision']);
  const atExpiry = evaluate(p, st, signed, T0 + 5000);
  assert.equal(atExpiry.accepted, true);
  assert.equal(ev(atExpiry, 'replay').decision, 'recorded-nonce');
  assert.equal(ev(atExpiry, 'replay').expiresAt, T0 + 10000);
  const fresh = evaluate(p, createState(), signRequest(p, { ...BASE, nonce: 'n_2' }), T0);
  assert.equal(fresh.accepted, true);
  assert.equal(ev(fresh, 'replay').nonce, 'n_2');
});

test('simulate：场景校验（非对象 / 数组 / 未知 kind / 空 steps / 步骤缺 request / now 非整数）抛错', () => {
  const p = makePolicy();
  const s = signRequest(p, BASE);
  const okStep = { actor: 'sender', now: T0, request: s };
  assert.throws(() => simulate(p, null), /场景必须是对象/);
  assert.throws(() => simulate(p, []), /场景必须是对象/);
  assert.throws(() => simulate(p, 'x'), /场景必须是对象/);
  assert.throws(() => simulate(p, { kind: 'nope', steps: [okStep] }), /未知场景类型：nope/);
  assert.throws(() => simulate(p, { kind: 'weak-digest' }), /场景至少需要一步请求/);
  assert.throws(() => simulate(p, { kind: 'weak-digest', steps: [] }), /场景至少需要一步请求/);
  assert.throws(() => simulate(p, { kind: 'weak-digest', steps: [null] }), /场景步骤必须是对象/);
  assert.throws(() => simulate(p, { kind: 'weak-digest', steps: [[]] }), /场景步骤必须是对象/);
  assert.throws(() => simulate(p, { kind: 'weak-digest', steps: [{ now: T0 }] }), /场景步骤缺少 request 对象/);
  assert.throws(() => simulate(p, { kind: 'weak-digest', steps: [{ now: T0, request: 'x' }] }), /场景步骤缺少 request 对象/);
  assert.throws(() => simulate(p, { kind: 'weak-digest', steps: [{ now: 1.5, request: s }] }), /now 必须是整数毫秒时间戳/);
  assert.throws(() => simulate(p, { kind: 'weak-digest', steps: [{ request: s }] }), /now 必须是整数毫秒时间戳/);
  assert.equal(SCENARIO_KINDS.length, 10);
});

test('simulate：跨步骤共享 nonce 缓存，返回 steps 与扁平 events，accepted 取最后一步', () => {
  const p = makePolicy({ replay: { mode: 'nonce-cache' }, timestamp: { toleranceMs: 800000 } });
  const signed = signRequest(p, BASE);
  const res = simulate(p, {
    kind: 'stale-replay',
    steps: [
      { actor: 'sender', now: T0, request: signed },
      { actor: 'attacker', now: T0 + 1000, request: signed },
      { actor: 'attacker', now: T0 + 700000, request: signed },
    ],
  });
  assert.equal(res.kind, 'stale-replay');
  assert.equal(res.steps.length, 3);
  assert.deepEqual(res.steps.map((s) => s.index), [0, 1, 2]);
  assert.deepEqual(res.steps.map((s) => s.actor), ['sender', 'attacker', 'attacker']);
  assert.deepEqual(res.steps.map((s) => s.accepted), [true, false, true]);
  assert.deepEqual(res.steps.map((s) => s.reason), ['accepted', 'replayed-nonce', 'accepted']);
  assert.equal(res.accepted, true);
  assert.equal(res.steps[0].events.length, 4);
  assert.equal(res.steps[1].events.length, 4);
  assert.equal(res.steps[2].events.length, 4);
  assert.equal(res.events.length, 12);
  assert.equal(res.events[4].step, 'signature');
  assert.equal(res.events[4].at, T0 + 1000);
  assert.equal(res.events[10].decision, 'recorded-nonce');
  assert.equal(res.events[10].expiresAt, T0 + 700000 + 600000);
  const noActor = simulate(p, { kind: 'weak-digest', steps: [{ now: T0, request: signed }] });
  assert.equal(noActor.steps[0].actor, 'client');
  assert.equal(noActor.accepted, true);
  assert.deepEqual(noActor.steps[0].request, signed);
  assert.notEqual(noActor.steps[0].request, signed);
});
