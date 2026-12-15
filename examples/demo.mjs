// 演示：一条命令看完 sigproof 能回答的三十一个问题。node examples/demo.mjs
//   1. minimal.json                    —— 默认严格口径（policy-fixed / hmac-sha256 / constant-time / full / signed / enforced / absolute；窗口 300000ms、nonce TTL 600000ms、密钥 32 字节）→ sound
//   2. sound-strict.json               —— 显式写全的严格口径 → sound
//   3. sound-hmac-sha512.json          —— 摘要 HMAC-SHA512、密钥 64 字节 → sound
//   4. sound-nonce-cache.json          —— 启用 nonce 缓存且 TTL 600000ms ≥ 窗口 300000ms → sound
//   5. sound-nonce-cache-equal.json    —— TTL 恰好等于窗口（600000 = 600000），不留空档 → sound
//   6. sound-window-min.json           —— 窗口取下界 1000ms → sound
//   7. sound-window-max.json           —— 窗口取上界 86400000ms（24 小时）→ sound
//   8. sp101-alg-none.json             —— 算法由请求头声明：alg=none + 空签名被接受 → bypassable（SP101）
//   9. sp102-weak-digest.json          —— 摘要 HMAC-SHA1：只是提示（SP102），不改变结论 → sound
//  10. sp103-early-exit.json           —— 逐字符短路比较：只是提示（SP103），不改变结论 → sound
//  11. sp104-partial-scope.json        —— 签名只覆盖 id：篡改 amount / nonce 后原签名仍通过 → bypassable（SP104）
//  12. sp105-unsigned-ts.json          —— 时间戳不在签名覆盖范围内：改写时间戳原签名仍有效 → bypassable（SP105）
//  13. sp106-no-freshness.json         —— 不校验时间戳：陈旧请求原样重放被接受 → bypassable（SP106）
//  14. sp106-window-upper-unchecked.json —— 不校验时间戳且窗口只设上界 → bypassable（SP106）
//  15. sp107-future-window.json        —— 窗口只设上界：24 小时后的时间戳当下即被接受 → bypassable（SP107）
//  16. sp108-nonce-gap.json            —— nonce TTL 100000ms 短于窗口 300000ms：空档里重放被接受 → bypassable（SP108，归因 replay.nonceTtlMs）
//  17. sp108-window-too-wide.json      —— 窗口加宽到 1000000ms：归因 timestamp.toleranceMs → bypassable（SP108）
//  18. sp108-both-deviant.json         —— 窗口 1000000ms 且 TTL 400000ms：复位窗口即消，归因 timestamp.toleranceMs → bypassable（SP108）
//  19. sp108-masked-short-ttl.json     —— 窗口 1000000ms 且 TTL 100000ms：单侧复位都消不掉，隔离后归因 replay.nonceTtlMs（masked）→ bypassable（SP108）
//  20. sp108-closure-unchecked.json    —— 不校验时间戳时窗口/缓存缺口不再成立，只命中 SP106 → bypassable（SP106）
//  21. sp109-nonce-rewrite.json        —— partial scope + nonce 缓存：改写 nonce 绕过缓存重放 → bypassable（SP104 + SP109）
//  22. sp110-short-secret.json         —— 密钥 16 字节：只是提示（SP110），不改变结论 → sound
//  23. sound-hints-all.json            —— 三条提示叠加（SP102 / SP103 / SP110）仍不改结论 → sound
//  24. mixed-hints-and-breach.json     —— 提示 + 一处真缺陷：结论由 SP104 决定，三条提示不冲淡它 → bypassable
//  25. multi-unsafe.json               —— 三处叠加：SP101 / SP105 / SP106 → bypassable
//  26. opaque-algorithm.json           —— 摘要算法声明为 opaque → unproven（SP111）
//  27. opaque-check.json               —— 是否校验时间戳声明为 opaque → unproven（SP111）
//  28. opaque-payload-scope.json       —— 签名覆盖范围声明为 opaque → unproven（SP111）
//  29. opaque-replay-mode.json         —— 重放模式声明为 opaque → unproven（SP111）
//  30. opaque-multi.json               —— 三处声明为 opaque → unproven（SP111）
//  31. unsafe-plus-opaque.json         —— bypassable 与 opaque 并存：已证实的绕过优先（SP104 + SP111）→ bypassable
//
// 每个场景都断言「结论 + 退出码 + 规则码集合」，对不上就以退出码 1 结束 —— 演示本身也是一次端到端校验。

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { auditPolicy, validatePolicy, render, exitCodeForVerdict, EXIT_CODES } from '../src/index.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const FIX = (name) => JSON.parse(readFileSync(join(HERE, 'fixtures', name), 'utf8'));

const SCENARIOS = [
  { file: 'minimal.json', verdict: 'sound', exit: EXIT_CODES.SOUND, codes: [], note: '默认严格口径' },
  { file: 'sound-strict.json', verdict: 'sound', exit: EXIT_CODES.SOUND, codes: [], note: '显式写全的严格口径' },
  { file: 'sound-hmac-sha512.json', verdict: 'sound', exit: EXIT_CODES.SOUND, codes: [], note: 'HMAC-SHA512 + 密钥 64 字节' },
  { file: 'sound-nonce-cache.json', verdict: 'sound', exit: EXIT_CODES.SOUND, codes: [], note: '启用 nonce 缓存且 TTL ≥ 窗口' },
  { file: 'sound-nonce-cache-equal.json', verdict: 'sound', exit: EXIT_CODES.SOUND, codes: [], note: 'TTL 恰好等于窗口（600000 = 600000）' },
  { file: 'sound-window-min.json', verdict: 'sound', exit: EXIT_CODES.SOUND, codes: [], note: '窗口取下界 1000ms' },
  { file: 'sound-window-max.json', verdict: 'sound', exit: EXIT_CODES.SOUND, codes: [], note: '窗口取上界 86400000ms' },
  { file: 'sp101-alg-none.json', verdict: 'bypassable', exit: EXIT_CODES.BYPASSABLE, codes: ['SP101'], note: '算法由请求头声明：alg=none + 空签名被接受' },
  { file: 'sp102-weak-digest.json', verdict: 'sound', exit: EXIT_CODES.SOUND, codes: ['SP102'], note: 'HMAC-SHA1：提示 SP102，不改变结论' },
  { file: 'sp103-early-exit.json', verdict: 'sound', exit: EXIT_CODES.SOUND, codes: ['SP103'], note: '逐字符短路比较：提示 SP103，不改变结论' },
  { file: 'sp104-partial-scope.json', verdict: 'bypassable', exit: EXIT_CODES.BYPASSABLE, codes: ['SP104'], note: '签名只覆盖 id：篡改 amount / nonce 仍通过' },
  { file: 'sp105-unsigned-ts.json', verdict: 'bypassable', exit: EXIT_CODES.BYPASSABLE, codes: ['SP105'], note: '时间戳不在签名覆盖范围内' },
  { file: 'sp106-no-freshness.json', verdict: 'bypassable', exit: EXIT_CODES.BYPASSABLE, codes: ['SP106'], note: '不校验时间戳：陈旧请求原样重放被接受' },
  { file: 'sp106-window-upper-unchecked.json', verdict: 'bypassable', exit: EXIT_CODES.BYPASSABLE, codes: ['SP106'], note: '不校验时间戳且窗口只设上界' },
  { file: 'sp107-future-window.json', verdict: 'bypassable', exit: EXIT_CODES.BYPASSABLE, codes: ['SP107'], note: '窗口只设上界：未来 24 小时的时间戳当下即被接受' },
  { file: 'sp108-nonce-gap.json', verdict: 'bypassable', exit: EXIT_CODES.BYPASSABLE, codes: ['SP108'], note: 'TTL 100000ms 短于窗口 300000ms：归因 replay.nonceTtlMs' },
  { file: 'sp108-window-too-wide.json', verdict: 'bypassable', exit: EXIT_CODES.BYPASSABLE, codes: ['SP108'], note: '窗口加宽到 1000000ms：归因 timestamp.toleranceMs' },
  { file: 'sp108-both-deviant.json', verdict: 'bypassable', exit: EXIT_CODES.BYPASSABLE, codes: ['SP108'], note: '窗口 1000000ms 且 TTL 400000ms：归因 timestamp.toleranceMs' },
  { file: 'sp108-masked-short-ttl.json', verdict: 'bypassable', exit: EXIT_CODES.BYPASSABLE, codes: ['SP108'], note: '窗口 1000000ms 且 TTL 100000ms：masked 归因 replay.nonceTtlMs' },
  { file: 'sp108-closure-unchecked.json', verdict: 'bypassable', exit: EXIT_CODES.BYPASSABLE, codes: ['SP106'], note: '不校验时间戳时缺口不再成立，只命中 SP106' },
  { file: 'sp109-nonce-rewrite.json', verdict: 'bypassable', exit: EXIT_CODES.BYPASSABLE, codes: ['SP104', 'SP109'], note: 'partial scope + nonce 缓存：改写 nonce 绕过缓存重放' },
  { file: 'sp110-short-secret.json', verdict: 'sound', exit: EXIT_CODES.SOUND, codes: ['SP110'], note: '密钥 16 字节：提示 SP110，不改变结论' },
  { file: 'sound-hints-all.json', verdict: 'sound', exit: EXIT_CODES.SOUND, codes: ['SP102', 'SP103', 'SP110'], note: '三条提示叠加仍不改结论' },
  { file: 'mixed-hints-and-breach.json', verdict: 'bypassable', exit: EXIT_CODES.BYPASSABLE, codes: ['SP102', 'SP103', 'SP104', 'SP110'], note: '提示 + 一处真缺陷：结论由 SP104 决定' },
  { file: 'multi-unsafe.json', verdict: 'bypassable', exit: EXIT_CODES.BYPASSABLE, codes: ['SP101', 'SP105', 'SP106'], note: '三处叠加：SP101 / SP105 / SP106' },
  { file: 'opaque-algorithm.json', verdict: 'unproven', exit: EXIT_CODES.UNPROVEN, codes: ['SP111'], note: '摘要算法声明为 opaque' },
  { file: 'opaque-check.json', verdict: 'unproven', exit: EXIT_CODES.UNPROVEN, codes: ['SP111'], note: '是否校验时间戳声明为 opaque' },
  { file: 'opaque-payload-scope.json', verdict: 'unproven', exit: EXIT_CODES.UNPROVEN, codes: ['SP111'], note: '签名覆盖范围声明为 opaque' },
  { file: 'opaque-replay-mode.json', verdict: 'unproven', exit: EXIT_CODES.UNPROVEN, codes: ['SP111'], note: '重放模式声明为 opaque' },
  { file: 'opaque-multi.json', verdict: 'unproven', exit: EXIT_CODES.UNPROVEN, codes: ['SP111'], note: '三处声明为 opaque' },
  { file: 'unsafe-plus-opaque.json', verdict: 'bypassable', exit: EXIT_CODES.BYPASSABLE, codes: ['SP104', 'SP111'], note: 'bypassable 与 opaque 并存：已证实的绕过优先' },
];

const out = [];
const rows = [];
let failures = 0;

for (const sc of SCENARIOS) {
  const result = auditPolicy(validatePolicy(FIX(sc.file)));
  const code = exitCodeForVerdict(result.verdict);
  const codes = result.findings.map((f) => f.code);
  const ok = result.verdict === sc.verdict && code === sc.exit && JSON.stringify(codes) === JSON.stringify(sc.codes);
  if (!ok) failures += 1;
  rows.push({ file: sc.file, verdict: result.verdict, exit: code, codes, expectVerdict: sc.verdict, expectExit: sc.exit, expectCodes: sc.codes, ok, note: sc.note });
  out.push(render(result, 'text'));
}

const lines = [];
lines.push('sigproof 演示：三十一份 Webhook 签名验证策略，三种结论（全部离线，零网络）');
lines.push('');
lines.push(out.join('\n\n'));
lines.push('');
lines.push('── 场景小结 ──────────────────────────────────────────');
for (const r of rows) {
  const mark = r.ok ? '✔' : '✘';
  const expect = r.ok ? '' : `（期望 ${r.expectVerdict} / 退出码 ${r.expectExit} / 规则码 ${r.expectCodes.join('+') || '无'}）`;
  lines.push(`  ${mark} ${r.file.padEnd(34)} ${r.verdict.padEnd(10)} 退出码 ${r.exit}  ${r.note}${expect}`);
}
lines.push(failures === 0 ? `${SCENARIOS.length} 个场景全过` : `${failures} 个场景不符（共 ${SCENARIOS.length} 个）`);
lines.push(`退出码 ${failures === 0 ? 0 : 1}`);

process.stdout.write(`${lines.join('\n')}\n`);
process.exitCode = failures === 0 ? 0 : 1;
