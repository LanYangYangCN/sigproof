import test from 'node:test';
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import {
  parseArgs, loadPolicy, run, renderRules, renderExplain, USAGE,
  UsageError, PolicyError, RULES, VERSION, SCHEMA,
} from '../src/index.mjs';
import { ROOT, FIX_DIR, fixturePolicy } from './helpers.mjs';

const fix = (name) => join(FIX_DIR, name);

test('parseArgs：默认值与子命令 / 位置参数', () => {
  assert.deepEqual(parseArgs([]), {
    command: null, file: null, format: 'text', verbose: false, quiet: false, code: null, help: false, version: false,
  });
  const a = parseArgs(['audit', 'p.json']);
  assert.equal(a.command, 'audit');
  assert.equal(a.file, 'p.json');
  assert.equal(a.code, null);
  assert.equal(a.format, 'text');
  const b = parseArgs(['explain', 'SP101']);
  assert.equal(b.command, 'explain');
  assert.equal(b.code, 'SP101');
  assert.equal(b.file, null);
  const c = parseArgs(['rules']);
  assert.equal(c.command, 'rules');
  assert.equal(c.file, null);
  assert.equal(c.code, null);
  // 子命令之后的额外位置参数不覆盖 file / code
  assert.equal(parseArgs(['audit', 'a.json', 'extra']).file, 'a.json');
  assert.equal(parseArgs(['explain', 'SP101', 'extra']).code, 'SP101');
});

test('parseArgs：--format 的两种写法与非法值 / 缺值', () => {
  assert.equal(parseArgs(['audit', 'p.json', '--format', 'json']).format, 'json');
  assert.equal(parseArgs(['--format=json', 'audit', 'p.json']).format, 'json');
  assert.equal(parseArgs(['rules', '--format', 'markdown']).format, 'markdown');
  assert.equal(parseArgs(['rules', '--format=md']).format, 'md');
  assert.equal(parseArgs(['rules', '--format', 'text']).format, 'text');
  assert.throws(() => parseArgs(['rules', '--format', 'xml']), (e) => e instanceof UsageError && e.code === 'ERR_USAGE' && e.message === '--format 不支持 "xml"');
  assert.throws(() => parseArgs(['rules', '--format=xml']), (e) => e instanceof UsageError && e.message === '--format 不支持 "xml"');
  assert.throws(() => parseArgs(['rules', '--format=']), (e) => e instanceof UsageError && e.message === '--format 不支持 ""');
  assert.throws(() => parseArgs(['rules', '--format']), (e) => e instanceof UsageError && e.message === '--format 需要一个值（text / json / markdown）');
});

test('parseArgs：--verbose / --quiet / -q / --help / -h / --version / 未知选项', () => {
  const v = parseArgs(['audit', 'p.json', '--verbose', '--quiet']);
  assert.equal(v.verbose, true);
  assert.equal(v.quiet, true);
  assert.equal(parseArgs(['-q', 'audit', 'p.json']).quiet, true);
  assert.equal(parseArgs(['--help']).help, true);
  assert.equal(parseArgs(['-h']).help, true);
  assert.equal(parseArgs(['audit', 'p.json', '--help']).help, true);
  assert.equal(parseArgs(['--version']).version, true);
  assert.equal(parseArgs(['--version']).help, false);
  assert.throws(() => parseArgs(['--bogus']), (e) => e instanceof UsageError && e.message === '不认识的选项：--bogus');
  assert.throws(() => parseArgs(['audit', 'p.json', '-x']), (e) => e instanceof UsageError && e.message === '不认识的选项：-x');
  assert.throws(() => parseArgs(['-v']), (e) => e instanceof UsageError && e.message === '不认识的选项：-v');
});

test('loadPolicy：缺路径 / 读不到 → UsageError；非 JSON / 结构非法 → PolicyError', () => {
  assert.throws(() => loadPolicy(null), (e) => e instanceof UsageError && e.message === '缺少策略文件路径：sigproof audit <policy.json>');
  assert.throws(() => loadPolicy(''), (e) => e instanceof UsageError && e.message === '缺少策略文件路径：sigproof audit <policy.json>');
  const missing = join(ROOT, 'examples', 'fixtures', 'no-such-file.json');
  assert.throws(() => loadPolicy(missing), (e) => e instanceof UsageError && e.code === 'ERR_USAGE' && e.message.startsWith(`读不到策略文件 ${missing}：`));
  assert.throws(() => loadPolicy(fix('invalid-json.json')), (e) => e instanceof PolicyError && e.code === 'ERR_POLICY' && e.message.startsWith('策略文件不是合法 JSON：'));
  assert.throws(() => loadPolicy(fix('invalid-enum.json')), (e) => e instanceof PolicyError && e.message.includes('scheme.algorithm 必须是'));
  assert.throws(() => loadPolicy(fix('invalid-missing-schema.json')), (e) => e instanceof PolicyError && e.message.includes(`schema 必须是 "${SCHEMA}"`));
  const p = loadPolicy(fix('minimal.json'));
  assert.deepEqual(p, fixturePolicy('minimal.json'));
  assert.equal(p.name, 'minimal');
  assert.equal(p.schema, SCHEMA);
});

test('run：--version / --help / -h / 无子命令', () => {
  assert.deepEqual(run(['--version']), { stdout: `sigproof ${VERSION}`, exitCode: 0 });
  assert.equal(VERSION, '0.1.0');
  assert.deepEqual(run(['--help']), { stdout: USAGE, exitCode: 0 });
  assert.deepEqual(run(['-h']), { stdout: USAGE, exitCode: 0 });
  assert.deepEqual(run([]), { stdout: USAGE, exitCode: 2 });
  assert.match(USAGE, /^sigproof — 审一份「Webhook 签名验证策略」/);
  assert.match(USAGE, /sigproof audit <policy\.json> \[--format text\|json\|markdown\] \[--verbose\] \[--quiet\]/);
  assert.match(USAGE, /3  未决（unproven）     存在 opaque dial 或两层证据矛盾/);
  // --version 优先于 --help 与子命令
  assert.equal(run(['audit', fix('minimal.json'), '--version']).stdout, 'sigproof 0.1.0');
  assert.equal(run(['--help', '--version']).stdout, 'sigproof 0.1.0');
});

test('run：audit 三种结论的退出码（sound→0 / bypassable→1 / unproven→3）与末行', () => {
  const cases = [
    ['minimal.json', 'sound', 0],
    ['sp101-alg-none.json', 'bypassable', 1],
    ['sp108-masked-short-ttl.json', 'bypassable', 1],
    ['opaque-check.json', 'unproven', 3],
    ['unsafe-plus-opaque.json', 'bypassable', 1],
    ['sp102-weak-digest.json', 'sound', 0],
  ];
  for (const [file, verdict, code] of cases) {
    const r = run(['audit', fix(file)]);
    assert.equal(r.exitCode, code, `${file} 退出码`);
    assert.equal(r.stdout.split('\n').at(-1), `退出码：${code}`, `${file} 末行`);
    assert.match(r.stdout.split('\n')[1], new RegExp(`^结论：.* ${verdict}（`), `${file} 结论行`);
  }
});

test('run：audit --quiet / -q 只输出两行且不折叠退出码；--format 各写法与 --verbose', () => {
  const q = run(['audit', fix('sp104-partial-scope.json'), '--quiet']);
  assert.equal(q.stdout, '结论：bypassable\n退出码：1');
  assert.equal(q.exitCode, 1);
  const q2 = run(['-q', 'audit', fix('opaque-check.json')]);
  assert.equal(q2.stdout, '结论：unproven\n退出码：3');
  assert.equal(q2.exitCode, 3);
  const q3 = run(['audit', fix('minimal.json'), '--quiet']);
  assert.equal(q3.stdout, '结论：sound\n退出码：0');
  assert.equal(q3.exitCode, 0);
  // --quiet 与 --format 同用时仍只输出两行（折叠优先）
  assert.equal(run(['audit', fix('sp104-partial-scope.json'), '--quiet', '--format', 'json']).stdout, '结论：bypassable\n退出码：1');

  const j = run(['audit', fix('sp104-partial-scope.json'), '--format', 'json']);
  assert.equal(j.exitCode, 1);
  const obj = JSON.parse(j.stdout);
  assert.equal(obj.schema, 'sigproof.report.v1');
  assert.equal(obj.verdict, 'bypassable');
  assert.equal(obj.findings[0].code, 'SP104');
  const j2 = run(['audit', fix('sp104-partial-scope.json'), '--format=json']);
  assert.equal(j2.stdout, j.stdout);

  const md = run(['audit', fix('sp104-partial-scope.json'), '--format', 'markdown']);
  assert.match(md.stdout, /^# Webhook 签名验证策略审计 — sp104-partial-scope/);
  assert.equal(run(['audit', fix('sp104-partial-scope.json'), '--format=md']).stdout, md.stdout);

  const v = run(['audit', fix('sp108-nonce-gap.json'), '--verbose']);
  assert.match(v.stdout, /见证类型：nonce-gap-replay/);
  assert.match(v.stdout, /根因 dial：replay\.nonceTtlMs/);
  assert.equal(run(['audit', fix('sp108-nonce-gap.json')]).stdout.includes('见证类型：'), false);
});

test('run：audit 失败路径抛 UsageError / PolicyError，不静默回落', () => {
  assert.throws(() => run(['audit']), (e) => e instanceof UsageError && e.message === '缺少策略文件路径：sigproof audit <policy.json>');
  assert.throws(() => run(['audit', join(ROOT, 'nope.json')]), (e) => e instanceof UsageError && e.message.startsWith('读不到策略文件 '));
  assert.throws(() => run(['audit', fix('invalid-json.json')]), (e) => e instanceof PolicyError && e.message.startsWith('策略文件不是合法 JSON：'));
  assert.throws(() => run(['audit', fix('invalid-range.json')]), (e) => e instanceof PolicyError && e.message.includes('timestamp.toleranceMs 必须在 [1000, 86400000] 内'));
  assert.throws(() => run(['audit', fix('invalid-array.json')]), (e) => e instanceof PolicyError && e.message === '策略必须是 JSON 对象');
  assert.throws(() => run(['audit', fix('minimal.json'), '--bogus']), (e) => e instanceof UsageError && e.message === '不认识的选项：--bogus');
  assert.throws(() => run(['audit', fix('minimal.json'), '--format', 'yaml']), (e) => e instanceof UsageError);
});

test('run：rules 三种格式与 12 条规则码', () => {
  const t = run(['rules']);
  assert.equal(t.exitCode, 0);
  assert.match(t.stdout, /^规则码总表（按层级）\n/);
  assert.match(t.stdout, /\n共 12 条规则码。$/);
  for (const code of ['SP101', 'SP104', 'SP108', 'SP111', 'SP112']) {
    assert.ok(t.stdout.includes(`  ${code} [`), `rules 输出缺 ${code}`);
  }
  const j = run(['rules', '--format', 'json']);
  assert.equal(j.exitCode, 0);
  const arr = JSON.parse(j.stdout);
  assert.equal(arr.length, 12);
  assert.deepEqual(Object.keys(arr[0]), ['code', 'layer', 'severity', 'title', 'summary', 'breach', 'witnessKind']);
  assert.equal(arr[0].code, 'SP101');
  assert.equal(arr[0].witnessKind, 'alg-none');
  assert.equal(arr[11].code, 'SP112');
  assert.equal(arr[11].witnessKind, null);
  assert.equal(run(['rules', '--format=json']).stdout, j.stdout);
  assert.equal(run(['rules', '--format', 'markdown']).stdout, j.stdout);
  assert.equal(run(['rules', '--format', 'md']).stdout, j.stdout);
  assert.equal(run(['rules', '--format', 'text']).stdout, t.stdout);
});

test('run：explain 大小写不敏感，未知码 / 缺码 / 未知子命令抛 UsageError', () => {
  const up = run(['explain', 'SP108']);
  assert.equal(up.exitCode, 0);
  assert.match(up.stdout, /^SP108 — nonce-ttl-shorter-than-window\n/);
  assert.equal(run(['explain', 'sp108']).stdout, up.stdout);
  assert.equal(run(['explain', 'Sp108']).stdout, up.stdout);
  assert.match(run(['explain', 'sp111']).stdout, /^SP111 — opaque-dial\n/);
  assert.throws(() => run(['explain']), (e) => e instanceof UsageError && e.message === '缺少规则码：sigproof explain SP101');
  assert.throws(() => run(['explain', 'SP999']), (e) => e instanceof UsageError && e.message === '未登记的规则码：SP999（可用 sigproof rules 查看全部）');
  assert.throws(() => run(['explain', 'FP108']), (e) => e instanceof UsageError && e.message.startsWith('未登记的规则码：FP108'));
  assert.throws(() => run(['audit-all', fix('minimal.json')]), (e) => e instanceof UsageError && e.message === '不认识的子命令：audit-all');
  assert.throws(() => run(['--verbose', 'nope']), (e) => e instanceof UsageError && e.message === '不认识的子命令：nope');
});

test('renderRules / renderExplain：分组顺序、warning 附注与判据句', () => {
  const text = renderRules(RULES, 'text');
  const order = ['scheme', 'payload', 'timestamp', 'replay', 'secret', 'meta'].map((l) => text.indexOf(`── ${l} ──`));
  assert.equal(order.every((i) => i >= 0), true, '六个层级都要出现');
  assert.deepEqual(order, [...order].sort((a, b) => a - b), '层级分组按 LAYERS 顺序');
  assert.equal((text.match(/^── /gm) || []).length, 6);
  assert.match(text, /  SP108 \[error\] nonce-ttl-shorter-than-window\n      nonce 缓存保留时长短于时间戳窗口/);
  assert.match(text, /  SP112 \[unproven\] proof-witness-contradiction\n/);
  // 子集也能渲染：条数与分组随输入变化
  const sub = renderRules(RULES.slice(0, 2), 'text');
  assert.match(sub, /\n共 2 条规则码。$/);
  assert.equal(sub.includes('── payload ──'), false);
  assert.equal(renderRules(RULES, 'json'), renderRules(RULES, 'markdown'));

  const warn = renderExplain(RULES.find((r) => r.code === 'SP102'));
  assert.match(warn, /^SP102 — weak-digest\n\n层级：scheme\n严重度：warning（提示，不改变结论）\n是否说明「安全性质被破坏」：否\n/);
  assert.match(warn, /\n判据：\n  必须构造出 weak-digest 形态的见证（一个具体请求序列真跑验签求值器），且「只把根因 dial 改回默认值」后该见证消失（受控实验归因）。$/);
  const crit = renderExplain(RULES.find((r) => r.code === 'SP104'));
  assert.match(crit, /严重度：critical\n是否说明「安全性质被破坏」：是\n/);
  assert.equal(crit.includes('（提示，不改变结论）'), false);
  assert.match(crit, /必须构造出 tampered-field 形态的见证/);
  const meta = renderExplain(RULES.find((r) => r.code === 'SP111'));
  assert.match(meta, /严重度：unproven\n是否说明「安全性质被破坏」：否\n/);
  assert.match(meta, /\n判据：\n  该规则码由结构证明与见证搜索的交叉核对触发，不需要单独的可复现场景。$/);
});

test('bin：真实进程退出码与输出（sound=0 / bypassable=1 / unproven=3 / 非法策略=2 且 stderr 含退出码行）', () => {
  const BIN = join(ROOT, 'bin', 'sigproof.mjs');
  const spawn = (args) => spawnSync(process.execPath, [BIN, ...args], { cwd: ROOT, encoding: 'utf8' });
  const sound = spawn(['audit', fix('minimal.json')]);
  assert.equal(sound.status, 0);
  assert.equal(sound.stderr, '');
  assert.match(sound.stdout, /\n结论：✔ sound（/);
  assert.match(sound.stdout, /\n退出码：0\n$/);
  const bad = spawn(['audit', fix('sp104-partial-scope.json')]);
  assert.equal(bad.status, 1);
  assert.equal(bad.stderr, '');
  assert.match(bad.stdout, /\n结论：✘ bypassable（/);
  assert.match(bad.stdout, /\n退出码：1\n$/);
  const unproven = spawn(['audit', fix('opaque-check.json')]);
  assert.equal(unproven.status, 3);
  assert.equal(unproven.stderr, '');
  assert.match(unproven.stdout, /\n结论：？ unproven（/);
  assert.match(unproven.stdout, /\n退出码：3\n$/);
  // 策略结构非法（PolicyError）→ 退出码 2，错误写 stderr，带退出码行
  const invalid = spawn(['audit', fix('invalid-schema.json')]);
  assert.equal(invalid.status, 2);
  assert.equal(invalid.stdout, '');
  assert.match(invalid.stderr, /^错误：schema 必须是 "sigproof\.policy\.v1"/);
  assert.match(invalid.stderr, /\n退出码：2\n$/);
  // 用法错误（UsageError）→ 同样退出码 2
  const usage = spawn(['explain']);
  assert.equal(usage.status, 2);
  assert.equal(usage.stdout, '');
  assert.equal(usage.stderr, '错误：缺少规则码：sigproof explain SP101\n退出码：2\n');
  // --version 走真实进程也正常
  const ver = spawn(['--version']);
  assert.equal(ver.status, 0);
  assert.equal(ver.stdout, `sigproof ${VERSION}\n`);
  assert.equal(ver.stderr, '');
});
