import test from 'node:test';
import assert from 'node:assert/strict';
import {
  auditPolicy, render, renderText, renderJson, renderMarkdown,
  scenarioLabel, eventLabel, traceLine, layerShort, severityTag,
  VERDICT_MARK, EXIT_CODES, EXIT_CODES as EC, VERDICTS, T0,
} from '../src/index.mjs';
import { auditFixture, fixturePolicy, makePolicy } from './helpers.mjs';

test('renderText：结论行第一屏可见，末行是退出码，三分栏按严重度分组', () => {
  const mixed = auditFixture('mixed-hints-and-breach.json');
  const text = renderText(mixed);
  const lines = text.split('\n');
  assert.equal(lines[0], '策略：mixed-hints-and-breach');
  assert.equal(lines[1], '结论：✘ bypassable（结构证明 unsound｜见证 4 条｜发现 4 条）');
  assert.equal(lines.at(-1), '退出码：1');
  // 分栏顺序：会改变结论的发现 → 提示 → 模型外行为与弃权
  const iDeciding = lines.findIndex((l) => l.startsWith('── 会改变结论的发现（1）'));
  const iHints = lines.findIndex((l) => l.startsWith('── 提示（3）· 不改变结论，仅供排查 '));
  assert.ok(iDeciding > 0 && iHints > iDeciding, '提示分栏必须排在决定性发现之后');
  assert.equal(lines.some((l) => l.startsWith('── 模型外行为与弃权')), false, '没有 unproven 发现时不应有弃权分栏');
  assert.ok(lines.includes('  [严重] SP104 partial-payload-coverage（载荷层）'));
  assert.ok(lines.includes('  [提示] SP102 weak-digest（方案层）'));
  assert.ok(lines.includes('  [提示] SP103 early-exit-compare（方案层）'));
  assert.ok(lines.includes('  [提示] SP110 short-secret（密钥层）'));

  const opaque = auditFixture('opaque-check.json');
  const oLines = renderText(opaque).split('\n');
  assert.equal(oLines[1], '结论：？ unproven（结构证明 unproven｜见证 0 条｜发现 1 条）');
  const iUnproven = oLines.findIndex((l) => l.startsWith('── 模型外行为与弃权（1）'));
  assert.ok(iUnproven > 0);
  assert.ok(oLines.includes('  [未决] SP111 opaque-dial（元层）'));
  assert.equal(oLines.some((l) => l.startsWith('── 会改变结论的发现')), false);
  assert.equal(oLines.some((l) => l.startsWith('── 提示')), false, 'opaque 策略的 SP111 不能落进提示分栏');
  assert.equal(oLines.at(-1), '退出码：3');

  const minimal = auditFixture('minimal.json');
  const mText = renderText(minimal);
  assert.equal(mText.split('\n')[1], '结论：✔ sound（结构证明 sound｜见证 0 条｜发现 0 条）');
  assert.match(mText, /未发现任何会改变结论的发现。\n结构证明的每条义务都成立，见证搜索也未能复现伪造、改写或超出窗口的重放被接受。\n退出码：0$/);
  assert.equal(mText.includes('── '), false, '无发现时不应打印任何分栏');
});

test('renderText：verbose 展开见证类型与根因 dial，非 verbose 不出现', () => {
  const masked = auditFixture('sp108-masked-short-ttl.json');
  const plain = renderText(masked);
  assert.match(plain, /      归因：原策略上被其他 dial 遮蔽；隔离该 dial 后独立复现/);
  assert.match(plain, /      请求序列：\[sender@t=1700000000000 .*\] → \[attacker@t=1700000100001 .*\]/);
  assert.match(plain, /      时间线：t=1700000000000 验签通过（hmac-sha256，比较 64\/64 字符，密钥 32 字节） → /);
  assert.equal(plain.includes('见证类型：'), false);
  assert.equal(plain.includes('根因 dial：'), false);
  const verbose = renderText(masked, { verbose: true });
  assert.match(verbose, /      见证类型：nonce-gap-replay/);
  assert.match(verbose, /      根因 dial：replay\.nonceTtlMs/);
  // 受控归因的文案与 masked 不同
  const controlled = renderText(auditFixture('sp104-partial-scope.json'));
  assert.match(controlled, /      归因：只把该 dial 改回默认值，该见证消失（受控）/);
  assert.equal(controlled.includes('遮蔽'), false);
});

test('renderText：opaque 策略的说明两行，SP111 不带请求序列与归因', () => {
  const res = auditFixture('opaque-multi.json');
  const text = renderText(res);
  assert.match(text, /  声明为 opaque 的 dial：scheme\.comparison、timestamp\.check、replay\.mode\n/);
  assert.match(text, /  这些地方的行为无法从策略文本判读；结论为 unproven —— 本工具不把「不知道」当成「没问题」。/);
  assert.equal(text.includes('请求序列：'), false);
  assert.equal(text.includes('时间线：'), false);
  assert.equal(text.includes('归因：'), false);
  assert.match(text, /  \[未决\] SP111 opaque-dial（元层）\n      策略声明了模型外行为：scheme\.comparison、timestamp\.check、replay\.mode/);
  assert.equal(text.split('\n').at(-1), '退出码：3');
});

test('renderText：末行退出码与 verdict 一致（sound→0 / bypassable→1 / unproven→3）', () => {
  const expect = [['minimal.json', 'sound', 0], ['sp104-partial-scope.json', 'bypassable', 1], ['opaque-check.json', 'unproven', 3]];
  for (const [file, verdict, code] of expect) {
    const text = renderText(auditFixture(file));
    const last = text.split('\n').at(-1);
    assert.equal(last, `退出码：${code}`, `${file} 末行`);
    assert.match(text.split('\n')[1], new RegExp(`^结论：${VERDICT_MARK[verdict]} ${verdict}（`));
  }
});

test('renderJson：schema、字段集合、witnessCount、无见证发现不含 witness 键', () => {
  const res = auditFixture('sp104-partial-scope.json');
  const json = renderJson(res);
  const obj = JSON.parse(json);
  assert.deepEqual(Object.keys(obj), ['schema', 'policy', 'verdict', 'exitCode', 'proof', 'witnessCount', 'opaqueDials', 'findings']);
  assert.equal(obj.schema, 'sigproof.report.v1');
  assert.equal(obj.policy, 'sp104-partial-scope');
  assert.equal(obj.verdict, 'bypassable');
  assert.equal(obj.exitCode, 1);
  assert.equal(obj.witnessCount, 1);
  assert.deepEqual(obj.opaqueDials, []);
  assert.equal(obj.proof.status, 'unsound');
  assert.equal(obj.proof.obligations.length, 10);
  assert.equal(obj.findings.length, 1);
  assert.deepEqual(Object.keys(obj.findings[0]), ['code', 'layer', 'severity', 'title', 'subject', 'message', 'witness']);
  assert.equal(obj.findings[0].code, 'SP104');
  assert.equal(obj.findings[0].witness.kind, 'tampered-field');
  assert.equal(obj.findings[0].witness.necessity, 'controlled');
  assert.equal(obj.findings[0].witness.scenario.steps[0].request.amount, 999999);

  const opaque = JSON.parse(renderJson(auditFixture('opaque-check.json')));
  assert.equal(opaque.verdict, 'unproven');
  assert.equal(opaque.exitCode, 3);
  assert.equal(opaque.witnessCount, 0);
  assert.deepEqual(opaque.opaqueDials, ['timestamp.check']);
  assert.deepEqual(Object.keys(opaque.findings[0]), ['code', 'layer', 'severity', 'title', 'subject', 'message']);
  assert.equal('witness' in opaque.findings[0], false);

  const minimal = JSON.parse(renderJson(auditFixture('minimal.json')));
  assert.equal(minimal.exitCode, 0);
  assert.equal(minimal.witnessCount, 0);
  assert.deepEqual(minimal.findings, []);
});

test('renderMarkdown：标题、结论、义务表、发现表与可复现请求序列', () => {
  const res = auditFixture('sp104-partial-scope.json');
  const md = renderMarkdown(res);
  assert.match(md, /^# Webhook 签名验证策略审计 — sp104-partial-scope\n/);
  assert.match(md, /\*\*结论：bypassable\*\*（结构证明 unsound，见证 1 条，发现 1 条）/);
  assert.match(md, /## 结构证明义务\n\n\| 义务 \| 主张 \| 状态 \| 说明 \|\n\|---\|---\|---\|---\|\n/);
  const obligationRows = md.split('\n').filter((l) => l.startsWith('| `P-'));
  assert.equal(obligationRows.length, 10);
  assert.ok(obligationRows.some((l) => l.startsWith('| `P-PAYLOAD-FULL` | ') && l.includes('| unsound |')));
  assert.match(md, /\| `SP104` \| critical \| payload \| partial-payload-coverage \| .*amount 改成 999999/);
  assert.match(md, /## 可复现请求序列\n\n- `SP104` — \[attacker@t=1700000000000 /);
  assert.match(md, /\]；发送方签名的 amount=100/);
  assert.match(md, /\n  - 时间线：t=1700000000000 验签通过/);
  assert.match(md, /\n  - 根因 dial：`payload\.scope`（controlled）/);

  const minimal = renderMarkdown(auditFixture('minimal.json'));
  assert.match(minimal, /## 发现\n\n无。\n/);
  assert.equal(minimal.includes('## 可复现请求序列'), false);
  assert.equal(minimal.includes('| `SP'), false);
});

test('render：format 分派（json / markdown / md / text / 缺省与未知格式）', () => {
  const res = auditFixture('sp108-nonce-gap.json');
  assert.equal(render(res, 'json'), renderJson(res));
  assert.equal(render(res, 'markdown'), renderMarkdown(res));
  assert.equal(render(res, 'md'), renderMarkdown(res));
  assert.equal(render(res, 'text'), renderText(res));
  assert.equal(render(res), renderText(res));
  assert.equal(render(res, 'text', { verbose: true }), renderText(res, { verbose: true }));
  assert.match(render(res, 'text', { verbose: true }), /见证类型：nonce-gap-replay/);
  assert.equal(JSON.parse(render(res, 'json')).schema, 'sigproof.report.v1');
});

test('scenarioLabel：完整请求序列、signedTs、alg 与空签名', () => {
  const sig = '0123456789abcdef0123456789abcdef';
  const label = scenarioLabel({
    steps: [
      { actor: 'sender', now: T0, request: { id: 'evt_1', amount: 100, nonce: 'n_1', ts: T0 - 400000, signedTs: T0 - 400000, alg: 'hmac-sha256', signature: sig } },
      { actor: 'attacker', now: T0 + 1, request: { id: 'evt_2', amount: 5, nonce: 'n_2', ts: T0, signature: '' } },
    ],
  });
  assert.equal(label,
    `[sender@t=${T0} id=evt_1 amount=100 nonce=n_1 ts=${T0 - 400000} signedTs=${T0 - 400000} alg=hmac-sha256 sig=01234567…] → `
    + `[attacker@t=${T0 + 1} id=evt_2 amount=5 nonce=n_2 ts=${T0} sig=（空）]`);
  // 无 signedTs / 无 alg 时不出现对应片段
  const plain = scenarioLabel({ steps: [{ actor: 'client', now: T0, request: { id: 'a', amount: 1, nonce: 'n', ts: T0, signature: sig } }] });
  assert.equal(plain, `[client@t=${T0} id=a amount=1 nonce=n ts=${T0} sig=01234567…]`);
  assert.equal(plain.includes('signedTs='), false);
  assert.equal(plain.includes('alg='), false);
});

test('eventLabel：各阶段与各 decision 分支的逐字文案', () => {
  // signature
  assert.equal(eventLabel({ step: 'signature', at: T0, decision: 'accepted-alg-none' }), `t=${T0} 验签被跳过：请求头声明算法 none，空签名被接受`);
  assert.equal(eventLabel({ step: 'signature', at: T0, decision: 'rejected-unknown-algorithm', algorithm: 'rsa-md5' }), `t=${T0} 验签被拒：请求头声明的算法 rsa-md5 不在支持列表（unknown-algorithm）`);
  assert.equal(eventLabel({ step: 'signature', at: T0, ok: true, algorithm: 'hmac-sha256', comparedChars: 64, expectedChars: 64, secretBytes: 32 }), `t=${T0} 验签通过（hmac-sha256，比较 64/64 字符，密钥 32 字节）`);
  assert.equal(eventLabel({ step: 'signature', at: T0, ok: false, algorithm: 'hmac-sha256', comparedChars: 3, expectedChars: 64, secretBytes: 32 }), `t=${T0} 验签失败（hmac-sha256，比较 3/64 字符后判定不等）`);
  // timestamp
  assert.equal(eventLabel({ step: 'timestamp', at: T0, decision: 'skipped-unchecked', ageMs: 999 }), `t=${T0} 时间戳未校验（age=999ms）`);
  assert.equal(eventLabel({ step: 'timestamp', at: T0, decision: 'rejected-out-of-window', mode: 'absolute', ageMs: -300001, toleranceMs: 300000 }), `t=${T0} 时间戳超窗被拒（|age|=300001ms > 300000ms）`);
  assert.equal(eventLabel({ step: 'timestamp', at: T0, decision: 'rejected-out-of-window', mode: 'upper-bound-only', ageMs: 300001, toleranceMs: 300000 }), `t=${T0} 时间戳超窗被拒（age=300001ms > 300000ms）`);
  assert.equal(eventLabel({ step: 'timestamp', at: T0, decision: 'accepted-future', ageMs: -86400000, toleranceMs: 300000 }), `t=${T0} 未来时间戳被接受（age=-86400000ms，仅设上界 300000ms）`);
  assert.equal(eventLabel({ step: 'timestamp', at: T0, decision: 'accepted-within-window', ageMs: 5, toleranceMs: 300000 }), `t=${T0} 时间戳在窗口内（age=5ms ≤ 300000ms）`);
  // replay
  assert.equal(eventLabel({ step: 'replay', at: T0, decision: 'skipped-no-cache', nonce: 'n_1' }), `t=${T0} 未启用 nonce 缓存（nonce=n_1）`);
  assert.equal(eventLabel({ step: 'replay', at: T0, decision: 'recorded-nonce', nonce: 'n_1', expiresAt: T0 + 600000 }), `t=${T0} nonce=n_1 记入缓存（到期 ${T0 + 600000}）`);
  assert.equal(eventLabel({ step: 'replay', at: T0, decision: 'rejected-replayed-nonce', nonce: 'n_1', expiresAt: T0 + 5000 }), `t=${T0} nonce=n_1 已在缓存中（到期 ${T0 + 5000}），重放被拒`);
  // decision
  assert.equal(eventLabel({ step: 'decision', at: T0, accepted: true, reason: 'accepted' }), `t=${T0} 请求被接受`);
  assert.equal(eventLabel({ step: 'decision', at: T0, accepted: false, reason: 'replayed-nonce' }), `t=${T0} 请求被拒绝（replayed-nonce）`);
  // 未知事件退回 JSON
  assert.equal(eventLabel({ step: 'mystery', x: 1 }), JSON.stringify({ step: 'mystery', x: 1 }));
});

test('traceLine / severityTag / layerShort / VERDICT_MARK / EXIT_CODES', () => {
  assert.equal(traceLine([
    { step: 'decision', at: T0, accepted: true },
    { step: 'decision', at: T0 + 1, accepted: false, reason: 'bad-signature' },
  ]), `t=${T0} 请求被接受 → t=${T0 + 1} 请求被拒绝（bad-signature）`);
  assert.equal(traceLine([]), '');
  assert.equal(severityTag('critical'), '严重');
  assert.equal(severityTag('error'), '错误');
  assert.equal(severityTag('warning'), '提示');
  assert.equal(severityTag('unproven'), '未决');
  assert.equal(severityTag('other'), 'other');
  assert.equal(layerShort('scheme'), '方案层');
  assert.equal(layerShort('payload'), '载荷层');
  assert.equal(layerShort('timestamp'), '时间戳层');
  assert.equal(layerShort('replay'), '重放层');
  assert.equal(layerShort('secret'), '密钥层');
  assert.equal(layerShort('meta'), '元层');
  assert.equal(layerShort('unknown'), 'unknown');
  assert.deepEqual(VERDICT_MARK, { sound: '✔', bypassable: '✘', unproven: '？' });
  assert.deepEqual(EXIT_CODES, { SOUND: 0, BYPASSABLE: 1, USAGE: 2, UNPROVEN: 3 });
  assert.deepEqual(EC, EXIT_CODES);
  assert.deepEqual(Object.values(VERDICTS), ['sound', 'bypassable', 'unproven']);
  // 渲染器只读 result 的公开字段：一份手写 result 也能渲染（字段名契约）
  const fake = {
    policy: 'hand', proof: { status: 'sound', obligations: [] }, witnesses: [], findings: [], opaqueDials: [], verdict: 'sound',
  };
  assert.equal(renderText(fake), '策略：hand\n结论：✔ sound（结构证明 sound｜见证 0 条｜发现 0 条）\n\n未发现任何会改变结论的发现。\n结构证明的每条义务都成立，见证搜索也未能复现伪造、改写或超出窗口的重放被接受。\n退出码：0');
  const p = makePolicy({ payload: { scope: 'partial' } });
  assert.equal(auditPolicy(p).verdict, 'bypassable');
  assert.equal(fixturePolicy('minimal.json').name, 'minimal');
});
