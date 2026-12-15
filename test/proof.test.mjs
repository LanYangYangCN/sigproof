import test from 'node:test';
import assert from 'node:assert/strict';
import { provePolicy, RULES, RULES_BY_CODE } from '../src/index.mjs';
import { fixturePolicy, makePolicy } from './helpers.mjs';

const OBLIGATION_IDS = [
  'P-ALG-FIXED', 'P-DIGEST-STRENGTH', 'P-CONSTANT-TIME', 'P-PAYLOAD-FULL', 'P-TIMESTAMP-SIGNED',
  'P-TIMESTAMP-CHECKED', 'P-WINDOW-BOUNDED', 'P-NONCE-COVER', 'P-NONCE-SIGNED', 'P-SECRET-LENGTH',
];
const byId = (proof) => Object.fromEntries(proof.obligations.map((o) => [o.id, o]));

test('provePolicy：严格默认 10 条义务全部 sound，status=sound', () => {
  const proof = provePolicy(makePolicy());
  assert.equal(proof.status, 'sound');
  assert.deepEqual(proof.obligations.map((o) => o.id), OBLIGATION_IDS);
  assert.deepEqual(proof.opaqueDials, []);
  for (const o of proof.obligations) {
    assert.equal(o.status, 'sound', `${o.id} 应为 sound`);
    assert.equal(typeof o.claim, 'string');
    assert.ok(o.claim.length > 5);
    assert.equal(typeof o.detail, 'string');
    assert.ok(o.detail.length > 5);
  }
  assert.equal(byId(proof)['P-ALG-FIXED'].detail, 'scheme.algorithmSource=policy-fixed：验签只用策略声明的算法，请求头里的 alg 被忽略');
  assert.equal(byId(proof)['P-PAYLOAD-FULL'].detail, 'payload.scope=full：id / amount / nonce 都在签名输入内');
  assert.equal(byId(proof)['P-NONCE-COVER'].detail, 'replay.mode=none：未启用 nonce 缓存，重复请求只受时间戳窗口约束');
  assert.equal(byId(proof)['P-NONCE-SIGNED'].detail, 'replay.mode=none：未启用 nonce 缓存，不存在 nonce 改写绕过');
});

test('provePolicy：每个单点偏离夹具只让对应义务 unsound/warning，其余 sound', () => {
  const cases = [
    ['sp101-alg-none.json', 'P-ALG-FIXED', 'unsound', 'unsound'],
    ['sp102-weak-digest.json', 'P-DIGEST-STRENGTH', 'warning', 'sound'],
    ['sp103-early-exit.json', 'P-CONSTANT-TIME', 'warning', 'sound'],
    ['sp104-partial-scope.json', 'P-PAYLOAD-FULL', 'unsound', 'unsound'],
    ['sp105-unsigned-ts.json', 'P-TIMESTAMP-SIGNED', 'unsound', 'unsound'],
    ['sp106-no-freshness.json', 'P-TIMESTAMP-CHECKED', 'unsound', 'unsound'],
    ['sp107-future-window.json', 'P-WINDOW-BOUNDED', 'unsound', 'unsound'],
    ['sp108-nonce-gap.json', 'P-NONCE-COVER', 'unsound', 'unsound'],
    ['sp110-short-secret.json', 'P-SECRET-LENGTH', 'warning', 'sound'],
  ];
  for (const [file, id, status, proofStatus] of cases) {
    const proof = provePolicy(fixturePolicy(file));
    const map = byId(proof);
    assert.equal(proof.obligations.length, 10, `${file} 应有 10 条义务`);
    assert.equal(map[id].status, status, `${file} 的 ${id}`);
    assert.equal(proof.status, proofStatus, `${file} 的 proof.status`);
    for (const o of proof.obligations) {
      if (o.id !== id) assert.equal(o.status, 'sound', `${file} 的 ${o.id} 应为 sound`);
    }
  }
  const partial = provePolicy(fixturePolicy('sp109-nonce-rewrite.json'));
  assert.equal(byId(partial)['P-PAYLOAD-FULL'].status, 'unsound');
  assert.equal(byId(partial)['P-NONCE-SIGNED'].status, 'unsound');
  assert.equal(partial.status, 'unsound');
  assert.equal(partial.obligations.filter((o) => o.status !== 'sound').length, 2);
});

test('provePolicy：opaque dial 生成 OPAQUE 义务并让相关义务 unproven', () => {
  const proof = provePolicy(fixturePolicy('opaque-check.json'));
  assert.equal(proof.status, 'unproven');
  assert.deepEqual(proof.opaqueDials, ['timestamp.check']);
  const map = byId(proof);
  assert.equal(map['OPAQUE-timestamp.check'].status, 'unproven');
  assert.equal(map['OPAQUE-timestamp.check'].detail, 'timestamp.check 标为 opaque：该处行为未声明，无法证明');
  for (const id of ['P-TIMESTAMP-CHECKED', 'P-WINDOW-BOUNDED', 'P-NONCE-COVER']) {
    assert.equal(map[id].status, 'unproven', `${id} 应 unproven`);
    assert.match(map[id].detail, /timestamp\.check 标为 opaque：该义务无法证明/);
  }
  for (const id of ['P-ALG-FIXED', 'P-DIGEST-STRENGTH', 'P-CONSTANT-TIME', 'P-PAYLOAD-FULL', 'P-TIMESTAMP-SIGNED', 'P-NONCE-SIGNED', 'P-SECRET-LENGTH']) {
    assert.equal(map[id].status, 'sound', `${id} 应仍为 sound`);
  }
  assert.equal(proof.obligations.length, 11);

  const multi = provePolicy(fixturePolicy('opaque-multi.json'));
  assert.equal(multi.status, 'unproven');
  assert.deepEqual(multi.opaqueDials, ['scheme.comparison', 'timestamp.check', 'replay.mode']);
  assert.deepEqual(multi.obligations.filter((o) => o.id.startsWith('OPAQUE-')).map((o) => o.id), [
    'OPAQUE-scheme.comparison', 'OPAQUE-timestamp.check', 'OPAQUE-replay.mode',
  ]);
  const m = byId(multi);
  assert.equal(m['P-CONSTANT-TIME'].status, 'unproven');
  assert.equal(m['P-NONCE-COVER'].status, 'unproven');
  assert.equal(m['P-NONCE-SIGNED'].status, 'unproven');
  assert.equal(m['P-PAYLOAD-FULL'].status, 'sound');
});

test('provePolicy：关闭路径（check=none 时 P-WINDOW-BOUNDED 与 P-NONCE-COVER sound；mode≠nonce-cache 时 P-NONCE-* sound）', () => {
  const a = byId(provePolicy(fixturePolicy('sp106-window-upper-unchecked.json')));
  assert.equal(a['P-TIMESTAMP-CHECKED'].status, 'unsound');
  assert.equal(a['P-WINDOW-BOUNDED'].status, 'sound');
  assert.equal(a['P-NONCE-COVER'].status, 'sound');
  assert.equal(a['P-NONCE-SIGNED'].status, 'sound');
  const b = byId(provePolicy(fixturePolicy('sp108-closure-unchecked.json')));
  assert.equal(b['P-TIMESTAMP-CHECKED'].status, 'unsound');
  assert.equal(b['P-NONCE-COVER'].status, 'sound');
  assert.equal(b['P-WINDOW-BOUNDED'].status, 'sound');
  const c = byId(provePolicy(makePolicy({ payload: { scope: 'partial' } })));
  assert.equal(c['P-NONCE-SIGNED'].status, 'sound');
  assert.equal(c['P-NONCE-COVER'].status, 'sound');
  const d = byId(provePolicy(makePolicy({ replay: { mode: 'nonce-cache' } })));
  assert.equal(d['P-NONCE-COVER'].status, 'sound');
  assert.equal(d['P-NONCE-SIGNED'].status, 'sound');
  const e = byId(provePolicy(makePolicy({ payload: { scope: 'partial' }, replay: { mode: 'nonce-cache' } })));
  assert.equal(e['P-NONCE-SIGNED'].status, 'unsound');
  assert.equal(e['P-NONCE-COVER'].status, 'sound');
  const f = byId(provePolicy(makePolicy({ timestamp: { check: 'enforced', window: 'upper-bound-only' } })));
  assert.equal(f['P-WINDOW-BOUNDED'].status, 'unsound');
});

test('provePolicy：提示级偏离不改变 proof.status（warning 仍为 sound）', () => {
  for (const file of ['sp102-weak-digest.json', 'sp103-early-exit.json', 'sp110-short-secret.json', 'sound-hints-all.json']) {
    const proof = provePolicy(fixturePolicy(file));
    assert.equal(proof.status, 'sound', `${file} 的 proof.status 应为 sound`);
    assert.ok(proof.obligations.some((o) => o.status === 'warning'), `${file} 应有 warning 义务`);
    assert.equal(proof.obligations.some((o) => o.status === 'unsound' || o.status === 'unproven'), false);
  }
  const all = provePolicy(fixturePolicy('sound-hints-all.json'));
  assert.deepEqual(all.obligations.filter((o) => o.status === 'warning').map((o) => o.id), [
    'P-DIGEST-STRENGTH', 'P-CONSTANT-TIME', 'P-SECRET-LENGTH',
  ]);
});

test('provePolicy：数值边界（nonceTtlMs==toleranceMs sound、少 1ms unsound；lengthBytes==32 sound、31 warning）', () => {
  const eq = byId(provePolicy(makePolicy({ replay: { mode: 'nonce-cache', nonceTtlMs: 600000 }, timestamp: { toleranceMs: 600000 } })));
  assert.equal(eq['P-NONCE-COVER'].status, 'sound');
  assert.match(eq['P-NONCE-COVER'].detail, /nonceTtlMs=600000 >= timestamp\.toleranceMs=600000/);
  const less = byId(provePolicy(makePolicy({ replay: { mode: 'nonce-cache', nonceTtlMs: 599999 }, timestamp: { toleranceMs: 600000 } })));
  assert.equal(less['P-NONCE-COVER'].status, 'unsound');
  assert.match(less['P-NONCE-COVER'].detail, /中间 1ms 的空档/);
  const wide = byId(provePolicy(makePolicy({ replay: { mode: 'nonce-cache' }, timestamp: { toleranceMs: 600001 } })));
  assert.equal(wide['P-NONCE-COVER'].status, 'unsound');
  assert.match(wide['P-NONCE-COVER'].detail, /中间 1ms 的空档/);
  const s32 = byId(provePolicy(makePolicy({ secret: { lengthBytes: 32 } })));
  assert.equal(s32['P-SECRET-LENGTH'].status, 'sound');
  const s31 = byId(provePolicy(makePolicy({ secret: { lengthBytes: 31 } })));
  assert.equal(s31['P-SECRET-LENGTH'].status, 'warning');
  assert.match(s31['P-SECRET-LENGTH'].detail, /lengthBytes=31 < 32/);
  const s16 = byId(provePolicy(makePolicy({ secret: { lengthBytes: 16 } })));
  assert.equal(s16['P-SECRET-LENGTH'].status, 'warning');
  assert.equal(RULES.length, 12);
  assert.equal(RULES_BY_CODE.get('SP112').witness, 'mutation');
});
