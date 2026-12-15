import test from 'node:test';
import assert from 'node:assert/strict';
import {
  SCHEMA, SECTIONS, ENUMS, NUMERIC, DEFAULTS, DIAL_SPECS, DIAL_NAMES, ENUM_DIAL_NAMES,
  validatePolicy, opaqueDials, getDial, setDial, clonePolicy, PolicyError,
} from '../src/index.mjs';

const raw = (extra = {}) => ({ schema: SCHEMA, name: 'p', ...extra });

test('validatePolicy：默认值归一（严格基线 + 300000/600000/32）', () => {
  const p = validatePolicy({ schema: SCHEMA });
  assert.equal(p.schema, 'sigproof.policy.v1');
  assert.equal(p.name, 'unnamed');
  assert.deepEqual(p.scheme, { algorithm: 'hmac-sha256', algorithmSource: 'policy-fixed', comparison: 'constant-time' });
  assert.deepEqual(p.payload, { scope: 'full' });
  assert.deepEqual(p.timestamp, { binding: 'signed', check: 'enforced', window: 'absolute', toleranceMs: 300000 });
  assert.deepEqual(p.replay, { mode: 'none', nonceTtlMs: 600000 });
  assert.deepEqual(p.secret, { lengthBytes: 32 });
  assert.deepEqual(Object.keys(p), ['schema', 'name', ...SECTIONS]);
  // DEFAULTS 里的数值默认值必须与 NUMERIC 登记表一致（否则 effectivePolicy 与 validatePolicy 会悄悄分叉）
  assert.equal(DEFAULTS['timestamp.toleranceMs'], NUMERIC.timestamp.toleranceMs.default);
  assert.equal(DEFAULTS['replay.nonceTtlMs'], NUMERIC.replay.nonceTtlMs.default);
  assert.equal(DEFAULTS['secret.lengthBytes'], NUMERIC.secret.lengthBytes.default);
});

test('validatePolicy：显式枚举值原样保留、name 缺省为 unnamed', () => {
  const p = validatePolicy(raw({
    scheme: { algorithm: 'hmac-sha1', algorithmSource: 'header-trusted', comparison: 'early-exit' },
    payload: { scope: 'partial' },
    timestamp: { binding: 'unsigned', check: 'none', window: 'upper-bound-only', toleranceMs: 1234 },
    replay: { mode: 'nonce-cache', nonceTtlMs: 5678 },
    secret: { lengthBytes: 64 },
  }));
  assert.equal(p.name, 'p');
  assert.equal(p.scheme.algorithm, 'hmac-sha1');
  assert.equal(p.scheme.algorithmSource, 'header-trusted');
  assert.equal(p.scheme.comparison, 'early-exit');
  assert.equal(p.payload.scope, 'partial');
  assert.equal(p.timestamp.binding, 'unsigned');
  assert.equal(p.timestamp.check, 'none');
  assert.equal(p.timestamp.window, 'upper-bound-only');
  assert.equal(p.timestamp.toleranceMs, 1234);
  assert.equal(p.replay.mode, 'nonce-cache');
  assert.equal(p.replay.nonceTtlMs, 5678);
  assert.equal(p.secret.lengthBytes, 64);
  const q = validatePolicy(raw({ name: undefined }));
  assert.equal(q.name, 'unnamed');
  assert.equal(q.scheme.algorithm, 'hmac-sha256');
});

test('validatePolicy：未知字段 / schema 错 / 非对象 / 非法枚举 / 非整数 / 越界 / name 非法一律 PolicyError', () => {
  const bad = [
    [[], /策略必须是 JSON 对象/],
    ['text', /策略必须是 JSON 对象/],
    [null, /策略必须是 JSON 对象/],
    [{ name: 'x' }, /schema 必须是 "sigproof.policy.v1"/],
    [{ schema: 'sigproof.policy.v2', name: 'x' }, /schema 必须是 "sigproof.policy.v1"/],
    [{ schema: SCHEMA, name: 'x', extra: true }, /不认识的字段：extra/],
    [raw({ scheme: 'strict' }), /scheme 必须是 JSON 对象/],
    [raw({ payload: [] }), /payload 必须是 JSON 对象/],
    [raw({ scheme: { algo: 'hmac-sha256' } }), /scheme 里不认识的字段：algo/],
    [raw({ secret: { lengthBytes: 32, rotation: 7 } }), /secret 里不认识的字段：rotation/],
    [raw({ scheme: { algorithm: 'md5' } }), /scheme\.algorithm 必须是 hmac-sha256 \/ hmac-sha512 \/ hmac-sha1 \/ opaque 之一/],
    [raw({ scheme: { algorithm: 7 } }), /scheme\.algorithm 必须是/],
    [raw({ payload: { scope: 'all' } }), /payload\.scope 必须是 full \/ partial \/ opaque 之一/],
    [raw({ timestamp: { toleranceMs: 1.5 } }), /timestamp\.toleranceMs 必须是整数/],
    [raw({ timestamp: { toleranceMs: '300000' } }), /timestamp\.toleranceMs 必须是整数/],
    [raw({ timestamp: { toleranceMs: 999 } }), /timestamp\.toleranceMs 必须在 \[1000, 86400000\] 内（收到 999）/],
    [raw({ timestamp: { toleranceMs: 86400001 } }), /timestamp\.toleranceMs 必须在 \[1000, 86400000\] 内/],
    [raw({ replay: { nonceTtlMs: 999 } }), /replay\.nonceTtlMs 必须在 \[1000, 604800000\] 内/],
    [raw({ replay: { nonceTtlMs: 604800001 } }), /replay\.nonceTtlMs 必须在 \[1000, 604800000\] 内/],
    [raw({ secret: { lengthBytes: 15 } }), /secret\.lengthBytes 必须在 \[16, 128\] 内/],
    [raw({ secret: { lengthBytes: 129 } }), /secret\.lengthBytes 必须在 \[16, 128\] 内/],
    [raw({ name: '' }), /name 必须是非空字符串/],
    [raw({ name: 42 }), /name 必须是非空字符串/],
    [raw({ name: null }), /name 必须是非空字符串/],
  ];
  for (const [input, re] of bad) {
    assert.throws(() => validatePolicy(input), (e) => e instanceof PolicyError && e.code === 'ERR_POLICY' && re.test(e.message),
      `应拒绝：${JSON.stringify(input)}`);
  }
});

test('validatePolicy：数值边界 min/max 恰好合法、越界 1 被拒', () => {
  const min = validatePolicy(raw({
    timestamp: { toleranceMs: 1000 }, replay: { nonceTtlMs: 1000 }, secret: { lengthBytes: 16 },
  }));
  assert.equal(min.timestamp.toleranceMs, 1000);
  assert.equal(min.replay.nonceTtlMs, 1000);
  assert.equal(min.secret.lengthBytes, 16);
  const max = validatePolicy(raw({
    timestamp: { toleranceMs: 86400000 }, replay: { nonceTtlMs: 604800000 }, secret: { lengthBytes: 128 },
  }));
  assert.equal(max.timestamp.toleranceMs, 86400000);
  assert.equal(max.replay.nonceTtlMs, 604800000);
  assert.equal(max.secret.lengthBytes, 128);
  assert.throws(() => validatePolicy(raw({ timestamp: { toleranceMs: 86400000 + 1 } })), PolicyError);
  assert.throws(() => validatePolicy(raw({ replay: { nonceTtlMs: 604800001 } })), PolicyError);
  assert.throws(() => validatePolicy(raw({ secret: { lengthBytes: 129 } })), PolicyError);
  // 下界越界 1：恰好是 min - 1 的值必须被拒（边界比较变异取恰好落边界的输入）
  assert.throws(() => validatePolicy(raw({ timestamp: { toleranceMs: 999 } })), PolicyError);
  assert.throws(() => validatePolicy(raw({ replay: { nonceTtlMs: 999 } })), PolicyError);
  assert.throws(() => validatePolicy(raw({ secret: { lengthBytes: 15 } })), PolicyError);
  assert.throws(() => validatePolicy(raw({ timestamp: { toleranceMs: 0 } })), PolicyError);
});

test('opaqueDials：按固定顺序列出 opaque 的 dial', () => {
  assert.deepEqual(opaqueDials(validatePolicy(raw())), []);
  const p = validatePolicy(raw({
    scheme: { algorithm: 'opaque', comparison: 'opaque' },
    payload: { scope: 'opaque' },
    timestamp: { check: 'opaque', window: 'opaque' },
    replay: { mode: 'opaque' },
    secret: { lengthBytes: 16 },
  }));
  assert.deepEqual(opaqueDials(p), [
    'scheme.algorithm', 'scheme.comparison', 'payload.scope', 'timestamp.check', 'timestamp.window', 'replay.mode',
  ]);
});

test('getDial / setDial / clonePolicy：读取、改写与深拷贝', () => {
  const p = validatePolicy(raw({ payload: { scope: 'partial' } }));
  assert.equal(getDial(p, 'payload.scope'), 'partial');
  assert.equal(getDial(p, 'timestamp.toleranceMs'), 300000);
  assert.equal(getDial(p, 'nope.nothing'), undefined);
  const q = setDial(p, 'payload.scope', 'full');
  assert.equal(q.payload.scope, 'full');
  assert.equal(p.payload.scope, 'partial');
  assert.notEqual(q.payload, p.payload);
  assert.throws(() => setDial(p, 'payload.nope', 1), /未知 dial：payload\.nope/);
  assert.throws(() => setDial(p, 'scheme', 'x'), /未知 dial：scheme/);
  const c = clonePolicy(p);
  assert.deepEqual(c, p);
  c.payload.scope = 'full';
  c.timestamp.toleranceMs = 1000;
  assert.equal(p.payload.scope, 'partial');
  assert.equal(p.timestamp.toleranceMs, 300000);
  assert.notEqual(c.timestamp, p.timestamp);
});

test('DIAL_SPECS / DIAL_NAMES / ENUM_DIAL_NAMES：11 个 dial，8 枚举 + 3 数值', () => {
  assert.equal(DIAL_SPECS.length, 11);
  assert.equal(DIAL_NAMES.length, 11);
  assert.equal(ENUM_DIAL_NAMES.length, 8);
  assert.deepEqual(ENUM_DIAL_NAMES, [
    'scheme.algorithm', 'scheme.algorithmSource', 'scheme.comparison', 'payload.scope',
    'timestamp.binding', 'timestamp.check', 'timestamp.window', 'replay.mode',
  ]);
  assert.deepEqual(DIAL_NAMES, [
    'scheme.algorithm', 'scheme.algorithmSource', 'scheme.comparison', 'payload.scope',
    'timestamp.binding', 'timestamp.check', 'timestamp.window', 'timestamp.toleranceMs',
    'replay.mode', 'replay.nonceTtlMs', 'secret.lengthBytes',
  ]);
  assert.deepEqual(DIAL_SPECS.filter((d) => d.type === 'int').map((d) => d.name), ['timestamp.toleranceMs', 'replay.nonceTtlMs', 'secret.lengthBytes']);
  for (const d of DIAL_NAMES) {
    assert.ok(d in DEFAULTS, `${d} 缺默认值`);
  }
  assert.equal(Object.keys(DEFAULTS).length, 11);
  assert.equal(NUMERIC.timestamp.toleranceMs.min, 1000);
  assert.equal(NUMERIC.timestamp.toleranceMs.max, 86400000);
  assert.equal(NUMERIC.replay.nonceTtlMs.default, 600000);
  assert.equal(NUMERIC.secret.lengthBytes.min, 16);
  assert.deepEqual(ENUMS.replay.mode, ['none', 'nonce-cache', 'opaque']);
});

test('validatePolicy：section 缺省与部分填写分别回落默认值，非对象 section 被拒', () => {
  const p = validatePolicy(raw({ replay: { mode: 'nonce-cache' }, scheme: {} }));
  assert.equal(p.replay.mode, 'nonce-cache');
  assert.equal(p.replay.nonceTtlMs, 600000);
  assert.equal(p.scheme.algorithm, 'hmac-sha256');
  assert.equal(p.timestamp.check, 'enforced');
  const q = validatePolicy(raw({ timestamp: { toleranceMs: 5000 } }));
  assert.equal(q.timestamp.toleranceMs, 5000);
  assert.equal(q.timestamp.binding, 'signed');
  assert.equal(q.timestamp.window, 'absolute');
  assert.throws(() => validatePolicy(raw({ timestamp: null })), /timestamp 必须是 JSON 对象/);
  assert.throws(() => validatePolicy(raw({ secret: 32 })), /secret 必须是 JSON 对象/);
});
