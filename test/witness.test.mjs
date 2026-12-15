import test from 'node:test';
import assert from 'node:assert/strict';
import {
  T0, KIND_OF_CODE, ALL_DIALS, DIAL_NAMES, DEFAULTS, isDeviant, resetDial, isolateDial,
  necessityOf, buildScenario, collectWitnesses, signRequest, simulate, RULES, RULES_BY_CODE,
} from '../src/index.mjs';
import { fixturePolicy, makePolicy, validFixtureNames } from './helpers.mjs';

const witnessOf = (policy, code) => collectWitnesses(policy).find((w) => w.code === code);

test('KIND_OF_CODE / ALL_DIALS：10 种见证形态与规则表一致，ALL_DIALS 等于 DIAL_NAMES', () => {
  assert.deepEqual(Object.keys(KIND_OF_CODE), ['SP101', 'SP102', 'SP103', 'SP104', 'SP105', 'SP106', 'SP107', 'SP108', 'SP109', 'SP110']);
  for (const [code, kind] of Object.entries(KIND_OF_CODE)) {
    assert.equal(RULES_BY_CODE.get(code).witnessKind, kind);
    assert.equal(typeof kind, 'string');
  }
  assert.deepEqual([...new Set(Object.values(KIND_OF_CODE))].sort(), RULES.filter((r) => r.witnessKind).map((r) => r.witnessKind).sort());
  assert.equal(ALL_DIALS, DIAL_NAMES);
  assert.equal(ALL_DIALS.length, 11);
  assert.equal(KIND_OF_CODE.SP112, undefined);
  assert.equal(KIND_OF_CODE.SP111, undefined);
});

test('isDeviant / resetDial / isolateDial：只改目标 dial，其余保持或复位，未知 dial 抛错', () => {
  const p = fixturePolicy('sp108-masked-short-ttl.json');
  assert.equal(isDeviant(p, 'replay.nonceTtlMs'), true);
  assert.equal(isDeviant(p, 'timestamp.toleranceMs'), true);
  assert.equal(isDeviant(p, 'payload.scope'), false);
  assert.equal(isDeviant(p, 'replay.mode'), true);
  assert.equal(isDeviant(p, 'scheme.algorithm'), false);
  assert.equal(isDeviant(makePolicy({ payload: { scope: 'opaque' } }), 'payload.scope'), false);

  const r = resetDial(p, 'replay.nonceTtlMs');
  assert.equal(r.replay.nonceTtlMs, 600000);
  assert.equal(r.timestamp.toleranceMs, 1000000);
  assert.equal(r.replay.mode, 'nonce-cache');
  assert.equal(p.replay.nonceTtlMs, 100000);
  const r2 = resetDial(p, 'timestamp.toleranceMs');
  assert.equal(r2.timestamp.toleranceMs, 300000);
  assert.equal(r2.replay.nonceTtlMs, 100000);
  assert.equal(r2.timestamp.binding, 'signed');
  assert.throws(() => resetDial(p, 'replay.nope'), /未知 dial：replay\.nope/);

  const iso = isolateDial(p, 'replay.nonceTtlMs');
  assert.equal(iso.replay.nonceTtlMs, 100000);
  assert.equal(iso.replay.mode, 'nonce-cache');
  assert.equal(iso.timestamp.check, 'enforced');
  assert.equal(iso.timestamp.toleranceMs, 300000);
  assert.equal(iso.timestamp.window, 'absolute');
  assert.equal(iso.secret.lengthBytes, 32);
  assert.equal(p.timestamp.toleranceMs, 1000000);
  const iso2 = isolateDial(p, 'scheme.algorithm');
  assert.equal(iso2.timestamp.toleranceMs, 300000);
  assert.equal(iso2.replay.nonceTtlMs, 600000);
  assert.equal(iso2.replay.mode, 'nonce-cache');
  assert.equal(iso2.timestamp.check, 'enforced');
  assert.throws(() => isolateDial(p, 'nope'), /未知 dial：nope/);
});

test('necessityOf：谓词不成立返回 null；受控路径优先；两端都偏离时返回 masked', () => {
  const p = makePolicy({ scheme: { algorithm: 'hmac-sha1', comparison: 'early-exit' } });
  assert.equal(necessityOf(p, () => false, ['scheme.algorithm']), null);
  const controlled = necessityOf(p, (x) => x.scheme.algorithm === 'hmac-sha1', ['scheme.comparison', 'scheme.algorithm']);
  assert.deepEqual(controlled, { root: 'scheme.algorithm', necessity: 'controlled' });
  const either = (x) => x.scheme.algorithm === 'hmac-sha1' || x.scheme.comparison === 'early-exit';
  const masked = necessityOf(p, either, ['scheme.algorithm']);
  assert.deepEqual(masked, { root: 'scheme.algorithm', necessity: 'masked' });
  assert.equal(necessityOf(p, either, ['scheme.algorithm', 'scheme.comparison']).root, 'scheme.algorithm');
  assert.equal(necessityOf(makePolicy(), either, ['scheme.algorithm']), null);
});

test('collectWitnesses：单缺陷夹具各出一条见证，形态与 KIND_OF_CODE 一致', () => {
  const cases = [
    ['sp101-alg-none.json', ['SP101']],
    ['sp102-weak-digest.json', ['SP102']],
    ['sp103-early-exit.json', ['SP103']],
    ['sp104-partial-scope.json', ['SP104']],
    ['sp105-unsigned-ts.json', ['SP105']],
    ['sp106-no-freshness.json', ['SP106']],
    ['sp106-window-upper-unchecked.json', ['SP106']],
    ['sp107-future-window.json', ['SP107']],
    ['sp108-nonce-gap.json', ['SP108']],
    ['sp110-short-secret.json', ['SP110']],
  ];
  for (const [file, codes] of cases) {
    const ws = collectWitnesses(fixturePolicy(file));
    assert.deepEqual(ws.map((w) => w.code), codes, file);
    for (const w of ws) {
      assert.equal(w.witness.kind, KIND_OF_CODE[w.code], `${file} 的 ${w.code}`);
      assert.equal(w.witness.necessity, 'controlled');
      assert.equal(typeof w.message, 'string');
      assert.ok(w.message.length > 10);
      assert.equal(typeof w.witness.rootDial, 'string');
    }
  }
  assert.deepEqual(collectWitnesses(fixturePolicy('sp109-nonce-rewrite.json')).map((w) => w.code), ['SP104', 'SP109']);
  assert.deepEqual(collectWitnesses(fixturePolicy('multi-unsafe.json')).map((w) => w.code), ['SP101', 'SP105', 'SP106']);
  assert.deepEqual(collectWitnesses(fixturePolicy('mixed-hints-and-breach.json')).map((w) => w.code), ['SP102', 'SP103', 'SP104', 'SP110']);
});

test('collectWitnesses：严格健全夹具不出见证', () => {
  for (const file of ['minimal.json', 'sound-strict.json', 'sound-hmac-sha512.json', 'sound-nonce-cache.json', 'sound-nonce-cache-equal.json', 'sound-window-min.json', 'sound-window-max.json']) {
    assert.deepEqual(collectWitnesses(fixturePolicy(file)), [], file);
  }
});

test('collectWitnesses：opaque 相关探针跳过，不凭 opaque 造见证', () => {
  assert.deepEqual(collectWitnesses(fixturePolicy('opaque-check.json')), []);
  assert.deepEqual(collectWitnesses(fixturePolicy('opaque-payload-scope.json')), []);
  assert.deepEqual(collectWitnesses(fixturePolicy('opaque-replay-mode.json')), []);
  assert.deepEqual(collectWitnesses(fixturePolicy('opaque-algorithm.json')), []);
  assert.deepEqual(collectWitnesses(fixturePolicy('opaque-multi.json')), []);
  const partialOpaque = collectWitnesses(fixturePolicy('unsafe-plus-opaque.json'));
  assert.deepEqual(partialOpaque.map((w) => w.code), ['SP104']);
  const p = makePolicy({ scheme: { comparison: 'opaque' }, payload: { scope: 'partial' } });
  assert.deepEqual(collectWitnesses(p).map((w) => w.code), ['SP104']);
  const q = makePolicy({ timestamp: { binding: 'unsigned' }, payload: { scope: 'opaque' } });
  assert.deepEqual(collectWitnesses(q).map((w) => w.code), ['SP105']);
});

test('collectWitnesses：见证带场景、事件时间线、观测与受控归因', () => {
  const ws = collectWitnesses(fixturePolicy('sp104-partial-scope.json'));
  assert.equal(ws.length, 1);
  const w = ws[0];
  assert.equal(w.code, 'SP104');
  assert.equal(w.witness.kind, 'tampered-field');
  assert.equal(w.witness.rootDial, 'payload.scope');
  assert.equal(w.witness.necessity, 'controlled');
  assert.equal(w.witness.scenario.kind, 'tampered-field');
  assert.equal(w.witness.scenario.steps.length, 1);
  assert.equal(w.witness.scenario.steps[0].request.amount, 999999);
  assert.equal(w.witness.scenario.steps[0].request.nonce, 'n_2');
  assert.equal(w.witness.trace.length, 4);
  assert.deepEqual(w.witness.trace.map((e) => e.step), ['signature', 'timestamp', 'replay', 'decision']);
  assert.equal(w.witness.observation.kind, 'tampered-field');
  assert.equal(w.witness.observation.accepted, true);
  assert.equal(w.witness.observation.steps.length, 1);
  assert.equal('events' in w.witness.observation, false);
  const observed = simulate(fixturePolicy('sp104-partial-scope.json'), w.witness.scenario);
  assert.deepEqual(w.witness.observation, { kind: observed.kind, steps: observed.steps, accepted: observed.accepted });
  assert.match(w.message, /amount 改成 999999/);
  const reset = resetDial(fixturePolicy('sp104-partial-scope.json'), 'payload.scope');
  assert.equal(simulate(reset, buildScenario(reset, 'tampered-field')).accepted, false);
});

test('collectWitnesses：SP108 窗口加宽归因到 timestamp.toleranceMs；两端都偏离且短 TTL 被遮蔽时归因 replay.nonceTtlMs（masked）', () => {
  const gap = witnessOf(fixturePolicy('sp108-nonce-gap.json'), 'SP108');
  assert.equal(gap.witness.rootDial, 'replay.nonceTtlMs');
  assert.equal(gap.witness.necessity, 'controlled');
  assert.equal(gap.witness.scenario.steps[1].now, T0 + 100000 + 1);

  const wide = witnessOf(fixturePolicy('sp108-window-too-wide.json'), 'SP108');
  assert.equal(wide.witness.rootDial, 'timestamp.toleranceMs');
  assert.equal(wide.witness.necessity, 'controlled');
  assert.equal(wide.witness.scenario.steps[1].now, T0 + 600000 + 1);

  const both = witnessOf(fixturePolicy('sp108-both-deviant.json'), 'SP108');
  assert.equal(both.witness.rootDial, 'timestamp.toleranceMs');
  assert.equal(both.witness.necessity, 'controlled');
  assert.equal(both.witness.scenario.steps[1].now, T0 + 400000 + 1);

  const masked = witnessOf(fixturePolicy('sp108-masked-short-ttl.json'), 'SP108');
  assert.equal(masked.witness.rootDial, 'replay.nonceTtlMs');
  assert.equal(masked.witness.necessity, 'masked');
  assert.equal(masked.witness.scenario.steps[1].now, T0 + 100000 + 1);
  assert.match(masked.message, /nonceTtlMs=100000 < toleranceMs=300000/);
  assert.equal(masked.witness.observation.steps[1].events.find((e) => e.step === 'timestamp').toleranceMs, 300000);
  const orig = fixturePolicy('sp108-masked-short-ttl.json');
  const resetTtl = resetDial(orig, 'replay.nonceTtlMs');
  assert.equal(simulate(resetTtl, buildScenario(resetTtl, 'nonce-gap-replay')).accepted, true);
  const resetWin = resetDial(orig, 'timestamp.toleranceMs');
  assert.equal(simulate(resetWin, buildScenario(resetWin, 'nonce-gap-replay')).accepted, true);
  const iso = isolateDial(orig, 'replay.nonceTtlMs');
  assert.equal(simulate(iso, buildScenario(iso, 'nonce-gap-replay')).accepted, true);
  assert.equal(simulate(resetDial(iso, 'replay.nonceTtlMs'), buildScenario(resetDial(iso, 'replay.nonceTtlMs'), 'nonce-gap-replay')).accepted, false);
});

test('collectWitnesses：SP109 夹具同时命中 SP104 与 SP109，根因均为 payload.scope', () => {
  const ws = collectWitnesses(fixturePolicy('sp109-nonce-rewrite.json'));
  assert.deepEqual(ws.map((w) => w.code), ['SP104', 'SP109']);
  for (const w of ws) {
    assert.equal(w.witness.rootDial, 'payload.scope');
    assert.equal(w.witness.necessity, 'controlled');
  }
  const sp109 = ws[1];
  assert.equal(sp109.witness.kind, 'nonce-rewrite-replay');
  assert.equal(sp109.witness.scenario.steps.length, 2);
  assert.equal(sp109.witness.scenario.steps[0].request.nonce, 'n_1');
  assert.equal(sp109.witness.scenario.steps[1].request.nonce, 'n_2');
  assert.equal(sp109.witness.scenario.steps[1].now, T0 + 1);
  assert.equal(sp109.witness.observation.steps[0].accepted, true);
  assert.equal(sp109.witness.observation.steps[1].accepted, true);
  assert.equal(sp109.witness.observation.steps[1].events.find((e) => e.step === 'replay').decision, 'recorded-nonce');
  assert.match(sp109.message, /nonce 不在签名覆盖范围内/);
  const noCache = makePolicy({ payload: { scope: 'partial' } });
  assert.deepEqual(collectWitnesses(noCache).map((w) => w.code), ['SP104']);
});

test('buildScenario：10 种场景的类型与步骤数、数值符合策略 dial', () => {
  const p = fixturePolicy('sp108-nonce-gap.json');
  const tol = p.timestamp.toleranceMs;
  const ttl = p.replay.nonceTtlMs;
  const base = { id: 'evt_1', amount: 100, nonce: 'n_1', ts: T0 };
  const signed = signRequest(p, base);
  const sc = (kind, pol = p) => buildScenario(pol, kind);

  const alg = sc('alg-none');
  assert.equal(alg.kind, 'alg-none');
  assert.deepEqual(alg.steps, [{ actor: 'attacker', now: T0, request: { id: 'evt_1', amount: 100, nonce: 'n_1', ts: T0, alg: 'none', signature: '' } }]);

  const weak = sc('weak-digest');
  assert.equal(weak.steps.length, 1);
  assert.deepEqual(weak.steps[0].request, signed);
  assert.equal(weak.steps[0].actor, 'sender');
  assert.equal(weak.steps[0].now, T0);

  const timing = sc('timing-compare');
  assert.equal(timing.steps.length, 1);
  assert.notEqual(timing.steps[0].request.signature[0], signed.signature[0]);
  assert.equal(timing.steps[0].request.signature.slice(1), signed.signature.slice(1));
  assert.equal(timing.steps[0].request.signature.length, signed.signature.length);

  const tampered = sc('tampered-field');
  assert.equal(tampered.steps[0].request.amount, 999999);
  assert.equal(tampered.steps[0].request.nonce, 'n_2');
  assert.equal(tampered.steps[0].request.signature, signed.signature);

  const rewritten = sc('rewritten-timestamp');
  assert.equal(rewritten.steps.length, 1);
  assert.equal(rewritten.steps[0].request.ts, T0);
  assert.equal(rewritten.steps[0].request.signedTs, T0 - tol - 3600000);
  assert.equal(rewritten.steps[0].now, T0);

  const stale = sc('stale-replay');
  assert.equal(stale.steps.length, 2);
  assert.equal(stale.steps[0].now, T0);
  assert.equal(stale.steps[1].now, T0 + ttl + 60000);
  assert.deepEqual(stale.steps[0].request, stale.steps[1].request);
  const staleNoCache = sc('stale-replay', makePolicy());
  assert.equal(staleNoCache.steps[1].now, T0 + 300000 + 60000);

  const future = sc('future-dated');
  assert.equal(future.steps[0].request.ts, T0 + 86400000);
  assert.equal(future.steps[0].now, T0);

  const gap = sc('nonce-gap-replay');
  assert.equal(gap.steps.length, 2);
  assert.equal(gap.steps[1].now, T0 + ttl + 1);
  assert.equal(gap.steps[1].request.nonce, 'n_1');

  const rewrite = sc('nonce-rewrite-replay');
  assert.equal(rewrite.steps.length, 2);
  assert.equal(rewrite.steps[1].now, T0 + 1);
  assert.equal(rewrite.steps[1].request.nonce, 'n_2');
  assert.equal(rewrite.steps[1].request.signature, signed.signature);

  const short = sc('short-secret');
  assert.equal(short.steps.length, 1);
  assert.deepEqual(short.steps[0].request, signed);

  assert.equal(DEFAULTS['timestamp.toleranceMs'], 300000);
  assert.throws(() => buildScenario(p, 'nope'), /未知场景类型：nope/);
  assert.equal(validFixtureNames().length, 31);
});
