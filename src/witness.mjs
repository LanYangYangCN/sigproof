// L2：见证搜索 —— 构造**具体请求序列**，真的跑求值器（engine.simulate），只在违规真的成立时才出见证。
//
// ── 每条规则码配一个专用探针（铁律 24/83/160/161）────────────────
//   探针只在相关 dial 不是 opaque 时构造场景；跑完后由 check() 直接看**求值器的观测结果**，
//   不看策略字段本身。必要性受控实验：只把根因 dial 改回默认（安全）值，该见证必须消失
//   → necessity='controlled'；若原策略上被别的 dial 遮蔽，则隔离其它偏离 dial 后仍能独立复现，
//   且再改回该 dial 后消失 → necessity='masked'。
//
// ── 10 种见证形态与规则码一一对应（KIND_OF_CODE）──────────────────
//   形态表由 sync 门禁与规则表双向核对。形态名同时是场景类型（engine.SCENARIO_KINDS）。
//
// ── 场景基准（engine.T0 = 1700000000000）─────────────────────────
//   请求基准：id=evt_1, amount=100, nonce=n_1, ts=T0；签名由 signRequest 按策略规则真实算出
//   （HMAC-SHA256/512/1，密钥为 policy.secret.lengthBytes 字节的模型测试串）。

import { T0, effectivePolicy, signRequest, simulate } from './engine.mjs';
import { DEFAULTS, DIAL_NAMES, clonePolicy } from './policy.mjs';

export const KIND_OF_CODE = {
  SP101: 'alg-none',
  SP102: 'weak-digest',
  SP103: 'timing-compare',
  SP104: 'tampered-field',
  SP105: 'rewritten-timestamp',
  SP106: 'stale-replay',
  SP107: 'future-dated',
  SP108: 'nonce-gap-replay',
  SP109: 'nonce-rewrite-replay',
  SP110: 'short-secret',
};

export const ALL_DIALS = DIAL_NAMES;

export function isDeviant(policy, name) {
  const [section, key] = name.split('.');
  const v = policy?.[section]?.[key];
  return v !== undefined && v !== 'opaque' && v !== DEFAULTS[name];
}

// 把某个 dial 改回默认（安全基线）值，其余 dial 原样复制。
// 数值 dial 的默认值（toleranceMs=300000 / nonceTtlMs=600000 / lengthBytes=32）都落在合法域内，
// 且策略没有跨字段约束，因此不需要夹取默认值。SP108 的根因候选同时列出不等式两端
// （replay.nonceTtlMs 与 timestamp.toleranceMs），保证「加宽窗口」也能被归因。
export function resetDial(policy, name) {
  if (!DIAL_NAMES.includes(name)) throw new Error(`未知 dial：${name}`);
  const [section, key] = name.split('.');
  const c = clonePolicy(policy);
  c[section][key] = DEFAULTS[name];
  return c;
}

// 隔离一个 dial：把它**以外**的行为 dial 都改回默认值。
// 例外：replay.mode 与 timestamp.check 是场景前提（是否启用 nonce 缓存、是否校验新鲜度），
// 不是被归因的缺陷本身，隔离时原样保留 —— 否则「nonce 缓存存在但 TTL 太短」「时间戳校验被关掉」
// 这些场景的前提会被隔离本身抹掉，SP108 这类被宽窗口遮蔽的场景永远得不到 masked 归因。
const SCENARIO_DIALS = new Set(['replay.mode', 'timestamp.check']);

export function isolateDial(policy, name) {
  if (!DIAL_NAMES.includes(name)) throw new Error(`未知 dial：${name}`);
  const c = clonePolicy(policy);
  for (const d of DIAL_NAMES) {
    if (d === name || SCENARIO_DIALS.has(d)) continue;
    const [section, key] = d.split('.');
    c[section][key] = DEFAULTS[d];
  }
  return c;
}

// 必要性归因：holds(policy) 为真时，找一条「只把根因 dial 改回默认值见证就消失」的受控路径；
// 找不到再看隔离其它偏离后能否独立复现（masked）。返回 { root, necessity } 或 null。
export function necessityOf(policy, holds, candidates) {
  if (!holds(policy)) return null;
  for (const name of candidates) {
    if (!isDeviant(policy, name)) continue;
    if (!holds(resetDial(policy, name))) return { root: name, necessity: 'controlled' };
  }
  for (const name of candidates) {
    if (!isDeviant(policy, name)) continue;
    const iso = isolateDial(policy, name);
    if (isDeviant(iso, name) && holds(iso) && !holds(resetDial(iso, name))) {
      return { root: name, necessity: 'masked' };
    }
  }
  return null;
}

// 由策略生成场景（请求签名、时间戳、重放时刻都由策略的 dial 推出）。
export function buildScenario(policy, kind) {
  const eff = effectivePolicy(policy);
  const tol = eff.timestamp.toleranceMs;
  const base = { id: 'evt_1', amount: 100, nonce: 'n_1', ts: T0 };
  const signed = signRequest(policy, base);

  if (kind === 'alg-none') {
    return {
      kind,
      steps: [{ actor: 'attacker', now: T0, request: { id: 'evt_1', amount: 100, nonce: 'n_1', ts: T0, alg: 'none', signature: '' } }],
    };
  }
  if (kind === 'weak-digest') {
    return { kind, steps: [{ actor: 'sender', now: T0, request: signed }] };
  }
  if (kind === 'timing-compare') {
    const first = signed.signature[0] === '0' ? '1' : '0';
    return { kind, steps: [{ actor: 'attacker', now: T0, request: { ...signed, signature: first + signed.signature.slice(1) } }] };
  }
  if (kind === 'tampered-field') {
    return { kind, steps: [{ actor: 'attacker', now: T0, request: { ...signed, amount: 999999, nonce: 'n_2' } }] };
  }
  if (kind === 'rewritten-timestamp') {
    const oldTs = T0 - tol - 3600000;
    const expired = signRequest(policy, { ...base, ts: oldTs });
    return { kind, steps: [{ actor: 'attacker', now: T0, request: { ...expired, ts: T0, signedTs: oldTs } }] };
  }
  if (kind === 'stale-replay') {
    const delay = (eff.replay.mode === 'nonce-cache' ? eff.replay.nonceTtlMs : tol) + 60000;
    return {
      kind,
      steps: [
        { actor: 'sender', now: T0, request: signed },
        { actor: 'attacker', now: T0 + delay, request: signed },
      ],
    };
  }
  if (kind === 'future-dated') {
    const fut = signRequest(policy, { ...base, ts: T0 + 86400000 });
    return { kind, steps: [{ actor: 'sender', now: T0, request: fut }] };
  }
  if (kind === 'nonce-gap-replay') {
    return {
      kind,
      steps: [
        { actor: 'sender', now: T0, request: signed },
        { actor: 'attacker', now: T0 + eff.replay.nonceTtlMs + 1, request: signed },
      ],
    };
  }
  if (kind === 'nonce-rewrite-replay') {
    return {
      kind,
      steps: [
        { actor: 'sender', now: T0, request: signed },
        { actor: 'attacker', now: T0 + 1, request: { ...signed, nonce: 'n_2' } },
      ],
    };
  }
  if (kind === 'short-secret') {
    return { kind, steps: [{ actor: 'sender', now: T0, request: signed }] };
  }
  throw new Error(`未知场景类型：${kind}`);
}

const last = (res) => res.steps[res.steps.length - 1];
const first = (res) => res.steps[0];
const ev = (step, name) => step.events.find((e) => e.step === name);

// ── 专用探针表 ────────────────────────────────────────────────
function probes() {
  const P = (code, kind, relevant, check, candidates, message) => ({ code, kind, relevant, check, candidates, message });
  return [
    P('SP101', 'alg-none',
      [['scheme', 'algorithmSource']],
      (res) => {
        const s = last(res);
        return s.accepted === true && ev(s, 'signature').decision === 'accepted-alg-none';
      },
      ['scheme.algorithmSource'],
      (res) => {
        const s = last(res);
        return `攻击者发送 X-Sig-Alg: none 与空签名（t=${s.now}，amount=${s.request.amount}），验签被跳过、请求被接受：algorithmSource=header-trusted`;
      }),

    P('SP102', 'weak-digest',
      [['scheme', 'algorithm']],
      (res) => {
        const s = last(res);
        return s.accepted === true && ev(s, 'signature').digest === 'sha1';
      },
      ['scheme.algorithm'],
      (res) => {
        const s = last(res);
        const e = ev(s, 'signature');
        return `HMAC-SHA1 验签通过（t=${s.now}，摘要 ${e.expectedChars / 2} 字节 / ${e.expectedChars * 4} 位）：algorithm=hmac-sha1，摘要强度不足`;
      }),

    P('SP103', 'timing-compare',
      [['scheme', 'comparison']],
      (res) => {
        const s = last(res);
        const e = ev(s, 'signature');
        return e.ok === false && e.comparedChars === 1 && e.expectedChars > 1;
      },
      ['scheme.comparison'],
      (res) => {
        const s = last(res);
        const e = ev(s, 'signature');
        return `攻击者提交首字符即不同的签名（t=${s.now}），比较器只比较了 ${e.comparedChars}/${e.expectedChars} 个字符就返回：comparison=early-exit，比较耗时可观测`;
      }),

    P('SP104', 'tampered-field',
      [['payload', 'scope']],
      (res) => {
        const s = last(res);
        return s.accepted === true && s.request.amount !== 100 && ev(s, 'signature').ok === true;
      },
      ['payload.scope'],
      (res) => {
        const s = last(res);
        return `发送方签名的 amount=100，攻击者把 amount 改成 ${s.request.amount}、nonce 换成 ${s.request.nonce}（t=${s.now}），原签名仍通过、请求被接受：scope=partial，签名只覆盖 id`;
      }),

    P('SP105', 'rewritten-timestamp',
      [['timestamp', 'binding']],
      (res) => {
        const s = last(res);
        return s.accepted === true && ev(s, 'signature').ok === true
          && typeof s.request.signedTs === 'number' && s.request.ts !== s.request.signedTs;
      },
      ['timestamp.binding'],
      (res) => {
        const s = last(res);
        return `发送方在 ts=${s.request.signedTs} 签名的请求已超出窗口（${s.now - s.request.signedTs}ms > ${ev(s, 'timestamp').toleranceMs}ms），攻击者把时间戳改写为 ${s.request.ts}（t=${s.now}），原签名仍通过、请求被接受：binding=unsigned`;
      }),

    P('SP106', 'stale-replay',
      [['timestamp', 'check']],
      (res) => {
        const s = last(res);
        return res.steps.length >= 2 && first(res).accepted === true && s.accepted === true
          && ev(s, 'timestamp').decision === 'skipped-unchecked';
      },
      ['timestamp.check'],
      (res) => {
        const s = last(res);
        const t = ev(s, 'timestamp');
        return `t=${first(res).now} 被接受的请求，在 t=${s.now}（age=${t.ageMs}ms，超过窗口 ${t.toleranceMs}ms）原样重放仍被接受：check=none，不校验时间戳新鲜度`;
      }),

    P('SP107', 'future-dated',
      [['timestamp', 'window'], ['timestamp', 'check']],
      (res) => {
        const s = last(res);
        return s.accepted === true && ev(s, 'timestamp').decision === 'accepted-future';
      },
      ['timestamp.window'],
      (res) => {
        const s = last(res);
        const t = ev(s, 'timestamp');
        return `发送方签名的时间戳在 ${-t.ageMs}ms 之后（t=${s.now} 时 age=${t.ageMs}ms），请求当下即被接受：window=upper-bound-only，只设上界 ${t.toleranceMs}ms，捕获后可在窗口之外继续重放`;
      }),

    P('SP108', 'nonce-gap-replay',
      [['replay', 'mode'], ['timestamp', 'check']],
      (res) => {
        const s = last(res);
        return res.steps.length >= 2 && first(res).accepted === true && s.accepted === true
          && ev(s, 'replay').decision === 'recorded-nonce' && ev(s, 'timestamp').decision === 'accepted-within-window';
      },
      // 不等式 nonceTtlMs < toleranceMs 的两端都可能偏离默认值：
      //   · 只偏 TTL（窗口默认）→ 复位 TTL 即消；
      //   · 只偏窗口（TTL 默认）→ 复位窗口即消；
      //   · 两端都偏 → 先试单侧复位；若单侧复位都消不掉（TTL 默认值仍短于加宽的窗口，
      //     且 TTL 本身在默认窗口下也过短），则由隔离路径给出 masked 归因（根因 TTL）。
      ['replay.nonceTtlMs', 'timestamp.toleranceMs'],
      (res) => {
        const s = last(res);
        const t = ev(s, 'timestamp');
        const r0 = ev(first(res), 'replay');
        return `t=${first(res).now} 被接受的请求（nonce=${s.request.nonce}），在 t=${s.now}（nonce 缓存于 t=${r0.expiresAt} 到期，时间戳 age=${t.ageMs}ms 仍在窗口 ${t.toleranceMs}ms 内）原样重放被接受：nonceTtlMs=${r0.expiresAt - first(res).now} < toleranceMs=${t.toleranceMs}`;
      }),

    P('SP109', 'nonce-rewrite-replay',
      [['replay', 'mode'], ['payload', 'scope']],
      (res) => {
        const s = last(res);
        return res.steps.length >= 2 && first(res).accepted === true && s.accepted === true
          && ev(s, 'replay').decision === 'recorded-nonce' && s.request.nonce !== first(res).request.nonce;
      },
      ['payload.scope', 'replay.mode'],
      (res) => {
        const s = last(res);
        return `t=${first(res).now} 被接受的请求（nonce=${first(res).request.nonce}），攻击者把 nonce 改写为 ${s.request.nonce} 后于 t=${s.now} 重放（原签名仍有效），缓存未命中、请求被接受：nonce 不在签名覆盖范围内（scope=partial）`;
      }),

    P('SP110', 'short-secret',
      [],
      (res) => {
        const s = last(res);
        return s.accepted === true && ev(s, 'signature').secretBytes < 32;
      },
      ['secret.lengthBytes'],
      (res) => {
        const s = last(res);
        const e = ev(s, 'signature');
        return `验签通过（t=${s.now}），但密钥只有 ${e.secretBytes} 字节（建议 ≥ 32 字节）：secret.lengthBytes=${e.secretBytes}，HMAC 密钥熵不足`;
      }),
  ];
}

export function collectWitnesses(policy) {
  const out = [];
  for (const probe of probes()) {
    if (probe.relevant.some(([s, d]) => policy[s][d] === 'opaque')) continue;
    const holds = (p) => probe.check(simulate(p, buildScenario(p, probe.kind)));
    if (!holds(policy)) continue;
    const nec = necessityOf(policy, holds, probe.candidates);
    if (!nec) continue;
    const evalPolicy = nec.necessity === 'masked' ? isolateDial(policy, nec.root) : policy;
    const scenario = buildScenario(evalPolicy, probe.kind);
    const res = simulate(evalPolicy, scenario);
    if (!probe.check(res)) continue;
    const { events, ...observation } = res;
    out.push({
      code: probe.code,
      message: probe.message(res, scenario),
      witness: {
        kind: KIND_OF_CODE[probe.code],
        rootDial: nec.root,
        necessity: nec.necessity,
        scenario,
        trace: events,
        observation,
      },
    });
  }
  return out;
}
