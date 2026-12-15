import test from 'node:test';
import assert from 'node:assert/strict';
import {
  auditPolicy, validatePolicy, crossCheck, finding, exitCodeForVerdict,
  ENUMS, SCHEMA, VERDICTS, RULES, RULE_ORDER,
} from '../src/index.mjs';
import { makePolicy, fixturePolicy, auditFixture, validFixtureNames } from './helpers.mjs';

const codesOf = (res) => res.findings.map((f) => f.code);

test('auditPolicy：每个单缺陷夹具只命中对应规则码（SP109 夹具同时命中 SP104）', () => {
  const cases = [
    ['sp101-alg-none.json', ['SP101'], 'bypassable', 'unsound', 'critical'],
    ['sp102-weak-digest.json', ['SP102'], 'sound', 'sound', 'warning'],
    ['sp103-early-exit.json', ['SP103'], 'sound', 'sound', 'warning'],
    ['sp104-partial-scope.json', ['SP104'], 'bypassable', 'unsound', 'critical'],
    ['sp105-unsigned-ts.json', ['SP105'], 'bypassable', 'unsound', 'critical'],
    ['sp106-no-freshness.json', ['SP106'], 'bypassable', 'unsound', 'critical'],
    ['sp106-window-upper-unchecked.json', ['SP106'], 'bypassable', 'unsound', 'critical'],
    ['sp107-future-window.json', ['SP107'], 'bypassable', 'unsound', 'error'],
    ['sp108-nonce-gap.json', ['SP108'], 'bypassable', 'unsound', 'error'],
    ['sp108-window-too-wide.json', ['SP108'], 'bypassable', 'unsound', 'error'],
    ['sp108-both-deviant.json', ['SP108'], 'bypassable', 'unsound', 'error'],
    ['sp108-masked-short-ttl.json', ['SP108'], 'bypassable', 'unsound', 'error'],
    ['sp108-closure-unchecked.json', ['SP106'], 'bypassable', 'unsound', 'critical'],
    ['sp110-short-secret.json', ['SP110'], 'sound', 'sound', 'warning'],
  ];
  for (const [file, codes, verdict, proofStatus, severity] of cases) {
    const res = auditFixture(file);
    assert.deepEqual(codesOf(res), codes, `${file} 只应命中 ${codes.join('+')}`);
    assert.equal(res.verdict, verdict, `${file} 的结论`);
    assert.equal(res.proof.status, proofStatus, `${file} 的 proof.status`);
    assert.equal(res.findings[0].severity, severity, `${file} 的严重度`);
    assert.equal(res.witnesses.length, 1, `${file} 应有一条见证`);
    assert.equal(res.witnesses[0].code, codes[0]);
    const f = res.findings[0];
    assert.equal(f.witness.kind, res.witnesses[0].witness.kind);
    assert.equal(f.witness.rootDial, res.witnesses[0].witness.rootDial);
    assert.equal(f.subject, res.witnesses[0].witness.rootDial);
    assert.equal(f.message, res.witnesses[0].message);
    assert.equal(res.policy, fixturePolicy(file).name);
  }
  // SP109 夹具：partial scope 同时破坏「整条载荷被签名覆盖」与「nonce 在签名覆盖范围内」
  const sp109 = auditFixture('sp109-nonce-rewrite.json');
  assert.deepEqual(codesOf(sp109), ['SP104', 'SP109']);
  assert.equal(sp109.verdict, 'bypassable');
  assert.equal(sp109.witnesses.length, 2);
  assert.deepEqual(sp109.witnesses.map((w) => w.code), ['SP104', 'SP109']);
  assert.deepEqual(sp109.findings.map((f) => f.severity), ['critical', 'error']);
  assert.equal(sp109.findings.every((f) => f.subject === 'payload.scope'), true);
  assert.equal(sp109.findings.every((f) => f.witness.necessity === 'controlled'), true);
  assert.equal(exitCodeForVerdict(sp109.verdict), 1);
});

test('auditPolicy：multi-unsafe 与 mixed-hints-and-breach 的发现集合、顺序与结论', () => {
  const multi = auditFixture('multi-unsafe.json');
  assert.deepEqual(codesOf(multi), ['SP101', 'SP105', 'SP106']);
  assert.equal(multi.verdict, 'bypassable');
  assert.equal(multi.proof.status, 'unsound');
  assert.equal(multi.witnesses.length, 3);
  assert.equal(multi.findings.every((f) => f.witness), true);
  assert.equal(multi.findings.every((f) => f.severity === 'critical'), true);

  const mixed = auditFixture('mixed-hints-and-breach.json');
  assert.deepEqual(codesOf(mixed), ['SP102', 'SP103', 'SP104', 'SP110']);
  assert.equal(mixed.verdict, 'bypassable');
  assert.equal(mixed.proof.status, 'unsound');
  assert.equal(mixed.witnesses.length, 4);
  assert.deepEqual(mixed.findings.map((f) => f.severity), ['warning', 'warning', 'critical', 'warning']);
  // 决定性发现只有 SP104；三条提示不改变结论（结论来自 SP104，不是提示累加）
  assert.deepEqual(mixed.findings.filter((f) => f.severity === 'critical' || f.severity === 'error').map((f) => f.code), ['SP104']);
  assert.equal(mixed.findings.find((f) => f.code === 'SP102').subject, 'scheme.algorithm');
  assert.equal(mixed.findings.find((f) => f.code === 'SP103').subject, 'scheme.comparison');
  assert.equal(mixed.findings.find((f) => f.code === 'SP110').subject, 'secret.lengthBytes');
  // 同一条规则码只出一条发现
  assert.equal(new Set(codesOf(mixed)).size, mixed.findings.length);
});

test('auditPolicy：opaque 夹具只出 SP111，结论 unproven，无见证', () => {
  const cases = [
    ['opaque-algorithm.json', ['scheme.algorithm']],
    ['opaque-check.json', ['timestamp.check']],
    ['opaque-payload-scope.json', ['payload.scope']],
    ['opaque-replay-mode.json', ['replay.mode']],
    ['opaque-multi.json', ['scheme.comparison', 'timestamp.check', 'replay.mode']],
  ];
  for (const [file, dials] of cases) {
    const res = auditFixture(file);
    assert.deepEqual(codesOf(res), ['SP111'], `${file} 只应出 SP111`);
    assert.equal(res.verdict, 'unproven', `${file} 的结论`);
    assert.equal(exitCodeForVerdict(res.verdict), 3);
    assert.equal(res.witnesses.length, 0);
    assert.equal(res.proof.status, 'unproven');
    assert.deepEqual(res.opaqueDials, dials, `${file} 的 opaqueDials`);
    const f = res.findings[0];
    assert.equal(f.severity, 'unproven');
    assert.equal(f.subject, 'policy');
    assert.equal('witness' in f, false, 'SP111 由结构证明触发，不带 witness 字段');
    assert.equal(f.message, `策略声明了模型外行为：${dials.join('、')}`);
  }
});

test('auditPolicy：unsafe 与 opaque 并存时 bypassable 优先（SP104 + SP111）', () => {
  const res = auditFixture('unsafe-plus-opaque.json');
  assert.deepEqual(codesOf(res), ['SP104', 'SP111']);
  assert.equal(res.verdict, 'bypassable');
  assert.equal(exitCodeForVerdict(res.verdict), 1);
  assert.equal(res.proof.status, 'unsound');
  assert.deepEqual(res.opaqueDials, ['timestamp.check']);
  assert.equal(res.witnesses.length, 1);
  assert.equal(res.findings[0].severity, 'critical');
  assert.equal(res.findings[0].witness.kind, 'tampered-field');
  assert.equal(res.findings[1].severity, 'unproven');
  assert.equal('witness' in res.findings[1], false);
  // 结论行里的计数：见证 1 条、发现 2 条
  assert.equal(res.witnesses.length, 1);
  assert.equal(res.findings.length, 2);
});

test('auditPolicy：提示级发现不改变结论（SP102 / SP103 / SP110 / sound-hints-all）', () => {
  const cases = [
    ['sp102-weak-digest.json', ['SP102'], 'scheme.algorithm'],
    ['sp103-early-exit.json', ['SP103'], 'scheme.comparison'],
    ['sp110-short-secret.json', ['SP110'], 'secret.lengthBytes'],
    ['sound-hints-all.json', ['SP102', 'SP103', 'SP110'], null],
  ];
  for (const [file, codes, rootDial] of cases) {
    const res = auditFixture(file);
    assert.deepEqual(codesOf(res), codes, `${file} 的规则码`);
    assert.equal(res.verdict, 'sound', `${file} 结论应为 sound`);
    assert.equal(exitCodeForVerdict(res.verdict), 0);
    assert.equal(res.proof.status, 'sound');
    assert.equal(res.findings.length, codes.length);
    assert.equal(res.findings.every((f) => f.severity === 'warning'), true);
    assert.equal(res.witnesses.length, codes.length, '提示级同样要有可复现见证');
    assert.equal(res.findings.every((f) => f.witness.necessity === 'controlled'), true);
    if (rootDial) assert.equal(res.findings[0].subject, rootDial);
  }
});

test('auditPolicy：严格健全夹具无发现、结论 sound、无见证', () => {
  for (const file of [
    'minimal.json', 'sound-strict.json', 'sound-hmac-sha512.json', 'sound-nonce-cache.json',
    'sound-nonce-cache-equal.json', 'sound-window-min.json', 'sound-window-max.json',
  ]) {
    const res = auditFixture(file);
    assert.deepEqual(res.findings, [], `${file} 不应有发现`);
    assert.deepEqual(res.witnesses, [], `${file} 不应有见证`);
    assert.equal(res.verdict, 'sound');
    assert.equal(res.proof.status, 'sound');
    assert.equal(res.opaqueDials.length, 0);
    assert.equal(res.proof.obligations.length, 10);
    assert.equal(res.proof.obligations.every((o) => o.status === 'sound'), true);
    assert.equal(exitCodeForVerdict(res.verdict), 0);
  }
});

test('auditPolicy：发现按 RULE_ORDER 排序，带见证的 subject 是根因 dial，无见证发现不带 witness 字段', () => {
  for (const file of validFixtureNames()) {
    const res = auditFixture(file);
    const codes = codesOf(res);
    const sorted = [...codes].sort((a, b) => RULE_ORDER.get(a) - RULE_ORDER.get(b));
    assert.deepEqual(codes, sorted, `${file} 的发现应按 RULE_ORDER 排序`);
    assert.equal(new Set(codes).size, codes.length, `${file} 出现重复规则码`);
    for (const f of res.findings) {
      const rule = RULES.find((r) => r.code === f.code);
      assert.ok(rule, `${file} 出现未登记规则码 ${f.code}`);
      assert.equal(f.severity, rule.severity, `${f.code} 的严重度应与规则表一致`);
      assert.equal(f.layer, rule.layer, `${f.code} 的层级应与规则表一致`);
      assert.equal(f.title, rule.title, `${f.code} 的标题应与规则表一致`);
      if (f.witness) {
        assert.equal(f.subject, f.witness.rootDial ?? f.witness.kind);
        assert.equal(f.witness.kind, rule.witnessKind ?? f.witness.kind);
      } else {
        assert.equal(f.code, 'SP111', `${file} 只有 SP111 允许无见证`);
        assert.equal('witness' in f, false);
      }
    }
  }
});

test('crossCheck：四条矛盾判据各自返回对应说明，同向时返回 null', () => {
  const okWitness = {
    code: 'SP104',
    message: '篡改 amount 后仍被接受',
    witness: { kind: 'tampered-field', rootDial: 'payload.scope', necessity: 'controlled', scenario: {}, trace: [], observation: {} },
  };
  const okFinding = finding('SP104', 'payload.scope', okWitness.message, okWitness.witness);
  const obligation = (id, status) => ({ id, claim: 'claim', status, detail: 'detail' });

  // ① 结构证明说 unsound / warning，但没有任何见证
  const p1 = { status: 'unsound', obligations: [obligation('P-PAYLOAD-FULL', 'unsound')] };
  const m1 = crossCheck(p1, [], [finding('SP104', 'P-PAYLOAD-FULL', 'detail')]);
  assert.equal(m1, '结构证明判定 P-PAYLOAD-FULL 不成立（应发 SP104 之一），但见证搜索未能复现任何场景：两层证据矛盾');
  const p1w = { status: 'sound', obligations: [obligation('P-DIGEST-STRENGTH', 'warning')] };
  const m1w = crossCheck(p1w, [], [finding('SP102', 'P-DIGEST-STRENGTH', 'detail')]);
  assert.equal(m1w, '结构证明判定 P-DIGEST-STRENGTH 存在提示级偏离（应发 SP102 之一），但见证搜索未能复现任何场景：两层证据矛盾');

  // ② 发现码有证据形态要求：无见证 → 「未构造出任何复现」；形态不符 → 「形态不一致」
  const p2 = { status: 'unsound', obligations: [obligation('P-PAYLOAD-FULL', 'sound')] };
  const m2a = crossCheck(p2, [], [finding('SP104', 'payload.scope', 'x')]);
  assert.match(m2a, /^SP104 被判为缺陷（.+），但见证搜索未构造出任何复现$/);
  const wrongKind = { ...okWitness, witness: { ...okWitness.witness, kind: 'alg-none' } };
  const m2b = crossCheck(p2, [wrongKind], [finding('SP104', 'payload.scope', 'x', wrongKind.witness)]);
  assert.match(m2b, /^SP104（.+）要求 tampered-field 形态的见证，实际只有 alg-none：两层证据形态不一致$/);
  // 同一码两条见证、其中一条形态正确 → 不报矛盾
  assert.equal(crossCheck({ status: 'unsound', obligations: [obligation('P-PAYLOAD-FULL', 'unsound')] }, [wrongKind, okWitness], [okFinding]), null);

  // ③ 见证复现了 breach 违规，但结构证明判定 sound
  const p3 = { status: 'sound', obligations: [obligation('P-PAYLOAD-FULL', 'sound')] };
  const m3 = crossCheck(p3, [okWitness], [okFinding]);
  assert.equal(m3, '见证搜索复现了违规（SP104），但结构证明判定 sound：两层证据矛盾');

  // ④ 见证存在，但对应义务判 unproven / sound（proof.status 不是 sound，避开 ③）
  const p4u = { status: 'unproven', obligations: [obligation('P-PAYLOAD-FULL', 'unproven')] };
  const m4u = crossCheck(p4u, [okWitness], [okFinding]);
  assert.equal(m4u, '见证搜索复现了 SP104，但结构证明对应义务 P-PAYLOAD-FULL 判定 unproven：两层证据矛盾');
  const p4s = { status: 'unproven', obligations: [obligation('P-PAYLOAD-FULL', 'sound')] };
  const m4s = crossCheck(p4s, [okWitness], [okFinding]);
  assert.equal(m4s, '见证搜索复现了 SP104，但结构证明对应义务 P-PAYLOAD-FULL 判定 sound：两层证据矛盾');

  // 同向：两层一致时不报矛盾
  assert.equal(crossCheck({ status: 'unsound', obligations: [obligation('P-PAYLOAD-FULL', 'unsound')] }, [okWitness], [okFinding]), null);
  assert.equal(crossCheck({ status: 'sound', obligations: [] }, [], []), null);
});

test('auditPolicy：全部合法夹具不出现 SP112，verdict 与 findings / exitCode 一致', () => {
  for (const file of validFixtureNames()) {
    const res = auditFixture(file);
    assert.equal(codesOf(res).includes('SP112'), false, `${file} 不应出现两层证据矛盾 SP112`);
    assert.ok(Object.values(VERDICTS).includes(res.verdict), `${file} 的 verdict 必须是三值之一`);
    const deciding = res.findings.some((f) => f.severity === 'critical' || f.severity === 'error');
    const expected = deciding ? 'bypassable' : res.opaqueDials.length > 0 ? 'unproven' : 'sound';
    assert.equal(res.verdict, expected, `${file} 的结论应由决定性发现 / opaque 唯一决定`);
    assert.equal(exitCodeForVerdict(res.verdict), { sound: 0, bypassable: 1, unproven: 3 }[res.verdict]);
    assert.equal(res.proof.obligations.length >= 10, true);
  }
});

test('auditPolicy：枚举 dial 全组合（8748 份）与数值边界网格（540 份）均不出现 SP112', () => {
  const e = ENUMS;
  let n = 0;
  for (const algorithm of e.scheme.algorithm) {
    for (const algorithmSource of e.scheme.algorithmSource) {
      for (const comparison of e.scheme.comparison) {
        for (const scope of e.payload.scope) {
          for (const binding of e.timestamp.binding) {
            for (const check of e.timestamp.check) {
              for (const window of e.timestamp.window) {
                for (const mode of e.replay.mode) {
                  const p = validatePolicy({
                    schema: SCHEMA, name: 'grid',
                    scheme: { algorithm, algorithmSource, comparison },
                    payload: { scope },
                    timestamp: { binding, check, window },
                    replay: { mode },
                  });
                  const res = auditPolicy(p);
                  n += 1;
                  assert.equal(codesOf(res).includes('SP112'), false,
                    `网格组合出现 SP112：${JSON.stringify({ algorithm, algorithmSource, comparison, scope, binding, check, window, mode })}`);
                  const deciding = res.findings.some((f) => f.severity === 'critical' || f.severity === 'error');
                  const expected = deciding ? 'bypassable' : res.opaqueDials.length > 0 ? 'unproven' : 'sound';
                  assert.equal(res.verdict, expected);
                }
              }
            }
          }
        }
      }
    }
  }
  assert.equal(n, 8748);

  let m = 0;
  for (const toleranceMs of [1000, 100000, 300000, 600000, 1000000, 86400000]) {
    for (const nonceTtlMs of [1000, 100000, 600000, 1000000, 604800000]) {
      for (const lengthBytes of [16, 32, 64]) {
        for (const mode of ['none', 'nonce-cache', 'opaque']) {
          for (const check of ['enforced', 'none']) {
            const p = validatePolicy({
              schema: SCHEMA, name: 'numgrid',
              timestamp: { check, toleranceMs },
              replay: { mode, nonceTtlMs },
              secret: { lengthBytes },
            });
            const res = auditPolicy(p);
            m += 1;
            assert.equal(codesOf(res).includes('SP112'), false,
              `数值网格出现 SP112：${JSON.stringify({ toleranceMs, nonceTtlMs, lengthBytes, mode, check })}`);
            const deciding = res.findings.some((f) => f.severity === 'critical' || f.severity === 'error');
            const expected = deciding ? 'bypassable' : res.opaqueDials.length > 0 ? 'unproven' : 'sound';
            assert.equal(res.verdict, expected);
          }
        }
      }
    }
  }
  assert.equal(m, 540);
});

test('auditPolicy：不修改输入策略，重复调用结果一致', () => {
  const p = fixturePolicy('sp108-masked-short-ttl.json');
  const before = JSON.stringify(p);
  const r1 = auditPolicy(p);
  const r2 = auditPolicy(p);
  assert.equal(JSON.stringify(p), before, '审计不应改写输入策略');
  assert.deepEqual(r1, r2, '同一策略重复审计结果应逐字段一致');
  const q = makePolicy({ payload: { scope: 'partial' }, timestamp: { binding: 'unsigned' } });
  const qBefore = JSON.stringify(q);
  const qr = auditPolicy(q);
  assert.equal(JSON.stringify(q), qBefore);
  assert.deepEqual(codesOf(qr), ['SP104', 'SP105']);
});
