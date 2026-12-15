import test from 'node:test';
import assert from 'node:assert/strict';
import {
  LAYERS, LAYER_LABELS, SEVERITIES, DECIDING_SEVERITIES, RULES, RULES_BY_CODE,
  RULE_ORDER, BREACH_CODES, WITNESS_KINDS, finding,
} from '../src/index.mjs';

test('规则表：12 条规则码按顺序登记，10 条带见证形态、3 条提示、2 条元层', () => {
  assert.deepEqual(RULES.map((r) => r.code), [
    'SP101', 'SP102', 'SP103', 'SP104', 'SP105', 'SP106', 'SP107', 'SP108', 'SP109', 'SP110', 'SP111', 'SP112',
  ]);
  assert.equal(RULES.length, 12);
  assert.equal(RULES.filter((r) => r.witnessKind).length, 10);
  assert.equal(RULES.filter((r) => r.severity === 'warning').length, 3);
  assert.equal(RULES.filter((r) => r.layer === 'meta').length, 2);
  assert.deepEqual(RULES.filter((r) => r.severity === 'warning').map((r) => r.code), ['SP102', 'SP103', 'SP110']);
  assert.deepEqual(RULES.filter((r) => r.layer === 'meta').map((r) => r.code), ['SP111', 'SP112']);
  assert.deepEqual(RULES.filter((r) => r.witness === 'mutation').map((r) => r.code), ['SP112']);
  assert.equal(RULES.filter((r) => r.breach).length, 7);
});

test('规则表：层级标签、严重度枚举与见证形态表双向一致', () => {
  assert.deepEqual(LAYERS, ['scheme', 'payload', 'timestamp', 'replay', 'secret', 'meta']);
  for (const layer of LAYERS) {
    assert.equal(typeof LAYER_LABELS[layer], 'string');
    assert.ok(LAYER_LABELS[layer].length > 0, `层级 ${layer} 缺少标签`);
  }
  assert.deepEqual(Object.keys(LAYER_LABELS), LAYERS);
  assert.deepEqual(SEVERITIES, ['critical', 'error', 'warning', 'unproven']);
  assert.deepEqual(DECIDING_SEVERITIES, ['critical', 'error', 'unproven']);
  const kinds = RULES.filter((r) => r.witnessKind).map((r) => r.witnessKind);
  assert.deepEqual([...kinds].sort(), [...WITNESS_KINDS].sort());
  assert.equal(new Set(WITNESS_KINDS).size, WITNESS_KINDS.length);
  for (const r of RULES) {
    assert.ok(LAYERS.includes(r.layer), `${r.code} 的层级 ${r.layer} 未登记`);
    assert.ok(SEVERITIES.includes(r.severity), `${r.code} 的严重度 ${r.severity} 未登记`);
    assert.equal(typeof r.summary, 'string');
    assert.ok(r.summary.length > 10);
    if (r.witnessKind) assert.equal(r.witness, 'fixture');
  }
});

test('BREACH_CODES：只含会改变结论且 breach=true 的规则码（7 条，不含提示与元层）', () => {
  assert.deepEqual([...BREACH_CODES].sort(), ['SP101', 'SP104', 'SP105', 'SP106', 'SP107', 'SP108', 'SP109']);
  for (const code of BREACH_CODES) {
    const r = RULES_BY_CODE.get(code);
    assert.equal(r.breach, true);
    assert.ok(r.severity === 'critical' || r.severity === 'error');
    assert.ok(r.witnessKind, `${code} 必须带见证形态`);
  }
  assert.equal(BREACH_CODES.has('SP102'), false);
  assert.equal(BREACH_CODES.has('SP111'), false);
  assert.equal(BREACH_CODES.has('SP112'), false);
});

test('finding：返回规则元数据 + subject/message，未登记规则码抛错', () => {
  const f = finding('SP101', 'scheme.algorithmSource', '说明文字');
  assert.equal(f.code, 'SP101');
  assert.equal(f.layer, 'scheme');
  assert.equal(f.severity, 'critical');
  assert.equal(f.title, 'algorithm-header-trusted');
  assert.equal(f.subject, 'scheme.algorithmSource');
  assert.equal(f.message, '说明文字');
  assert.equal('witness' in f, false);
  const w = finding('SP104', 'payload.scope', '带见证', { kind: 'tampered-field' });
  assert.deepEqual(w.witness, { kind: 'tampered-field' });
  assert.throws(() => finding('SP999', 'x', 'y'), /未登记的规则码：SP999/);
});

test('RULES_BY_CODE / RULE_ORDER：每条规则都能按码查到且顺序连续', () => {
  assert.equal(RULES_BY_CODE.size, RULES.length);
  assert.equal(RULE_ORDER.size, RULES.length);
  RULES.forEach((r, i) => {
    assert.equal(RULES_BY_CODE.get(r.code), r);
    assert.equal(RULE_ORDER.get(r.code), i);
  });
  assert.equal(RULE_ORDER.get('SP101'), 0);
  assert.equal(RULE_ORDER.get('SP112'), 11);
});
