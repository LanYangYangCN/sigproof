// L1：策略校验与归一 —— 把「一份被声明的 Webhook 签名验证策略」变成带默认值的规范对象。
// 结构不合法一律 PolicyError（CLI 退出 2），不静默回落到默认值。
import { PolicyError } from './errors.mjs';

export const SCHEMA = 'sigproof.policy.v1';

export const SECTIONS = ['scheme', 'payload', 'timestamp', 'replay', 'secret'];

export const ENUMS = {
  scheme: {
    algorithm: ['hmac-sha256', 'hmac-sha512', 'hmac-sha1', 'opaque'],
    algorithmSource: ['policy-fixed', 'header-trusted', 'opaque'],
    comparison: ['constant-time', 'early-exit', 'opaque'],
  },
  payload: {
    scope: ['full', 'partial', 'opaque'],
  },
  timestamp: {
    binding: ['signed', 'unsigned', 'opaque'],
    check: ['enforced', 'none', 'opaque'],
    window: ['absolute', 'upper-bound-only', 'opaque'],
  },
  replay: {
    mode: ['none', 'nonce-cache', 'opaque'],
  },
};

// 数值 dial 的取值域（闭区间、整数）。默认值是一份严格策略下的安全基线。
export const NUMERIC = {
  timestamp: {
    toleranceMs: { min: 1000, max: 86400000, default: 300000 },
  },
  replay: {
    nonceTtlMs: { min: 1000, max: 604800000, default: 600000 },
  },
  secret: {
    lengthBytes: { min: 16, max: 128, default: 32 },
  },
};

export const DEFAULTS = {
  'scheme.algorithm': 'hmac-sha256',
  'scheme.algorithmSource': 'policy-fixed',
  'scheme.comparison': 'constant-time',
  'payload.scope': 'full',
  'timestamp.binding': 'signed',
  'timestamp.check': 'enforced',
  'timestamp.window': 'absolute',
  'timestamp.toleranceMs': 300000,
  'replay.mode': 'none',
  'replay.nonceTtlMs': 600000,
  'secret.lengthBytes': 32,
};

// 全部 dial 的登记表（顺序固定：先枚举 dial，再数值 dial，各按 section 登记顺序）。
export const DIAL_SPECS = [
  { name: 'scheme.algorithm', section: 'scheme', key: 'algorithm', type: 'enum', values: ENUMS.scheme.algorithm },
  { name: 'scheme.algorithmSource', section: 'scheme', key: 'algorithmSource', type: 'enum', values: ENUMS.scheme.algorithmSource },
  { name: 'scheme.comparison', section: 'scheme', key: 'comparison', type: 'enum', values: ENUMS.scheme.comparison },
  { name: 'payload.scope', section: 'payload', key: 'scope', type: 'enum', values: ENUMS.payload.scope },
  { name: 'timestamp.binding', section: 'timestamp', key: 'binding', type: 'enum', values: ENUMS.timestamp.binding },
  { name: 'timestamp.check', section: 'timestamp', key: 'check', type: 'enum', values: ENUMS.timestamp.check },
  { name: 'timestamp.window', section: 'timestamp', key: 'window', type: 'enum', values: ENUMS.timestamp.window },
  { name: 'timestamp.toleranceMs', section: 'timestamp', key: 'toleranceMs', type: 'int', ...NUMERIC.timestamp.toleranceMs },
  { name: 'replay.mode', section: 'replay', key: 'mode', type: 'enum', values: ENUMS.replay.mode },
  { name: 'replay.nonceTtlMs', section: 'replay', key: 'nonceTtlMs', type: 'int', ...NUMERIC.replay.nonceTtlMs },
  { name: 'secret.lengthBytes', section: 'secret', key: 'lengthBytes', type: 'int', ...NUMERIC.secret.lengthBytes },
];

export const DIAL_NAMES = DIAL_SPECS.map((d) => d.name);
export const ENUM_DIAL_NAMES = DIAL_SPECS.filter((d) => d.type === 'enum').map((d) => d.name);

const TOP_KEYS = ['schema', 'name', ...SECTIONS];

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function pickEnum(value, name, allowed, fallback) {
  if (value === undefined) return fallback;
  if (typeof value !== 'string' || !allowed.includes(value)) {
    throw new PolicyError(`${name} 必须是 ${allowed.join(' / ')} 之一（收到 ${JSON.stringify(value)}）`);
  }
  return value;
}

function pickInt(value, name, spec) {
  if (value === undefined) return spec.default;
  if (typeof value !== 'number' || !Number.isInteger(value)) {
    throw new PolicyError(`${name} 必须是整数（收到 ${JSON.stringify(value)}）`);
  }
  if (value < spec.min || value > spec.max) {
    throw new PolicyError(`${name} 必须在 [${spec.min}, ${spec.max}] 内（收到 ${value}）`);
  }
  return value;
}

export function validatePolicy(raw) {
  if (!isPlainObject(raw)) throw new PolicyError('策略必须是 JSON 对象');
  for (const k of Object.keys(raw)) {
    if (!TOP_KEYS.includes(k)) throw new PolicyError(`策略里不认识的字段：${k}`);
  }
  if (raw.schema !== SCHEMA) {
    throw new PolicyError(`schema 必须是 "${SCHEMA}"（收到 ${JSON.stringify(raw.schema)}）`);
  }
  const name = raw.name === undefined ? 'unnamed' : raw.name;
  if (typeof name !== 'string' || name.length === 0) throw new PolicyError('name 必须是非空字符串');

  const out = { schema: SCHEMA, name };

  for (const section of SECTIONS) {
    const rawSection = raw[section];
    if (rawSection === undefined) {
      out[section] = {};
    } else if (!isPlainObject(rawSection)) {
      throw new PolicyError(`${section} 必须是 JSON 对象`);
    } else {
      out[section] = { ...rawSection };
    }
  }

  for (const section of SECTIONS) {
    const allowed = DIAL_SPECS.filter((s) => s.section === section).map((s) => s.key);
    for (const k of Object.keys(out[section])) {
      if (!allowed.includes(k)) throw new PolicyError(`${section} 里不认识的字段：${k}`);
    }
  }

  for (const spec of DIAL_SPECS) {
    const rawValue = out[spec.section][spec.key];
    if (spec.type === 'enum') {
      out[spec.section][spec.key] = pickEnum(rawValue, spec.name, spec.values, DEFAULTS[spec.name]);
    } else {
      out[spec.section][spec.key] = pickInt(rawValue, spec.name, spec);
    }
  }

  return {
    schema: SCHEMA,
    name,
    scheme: {
      algorithm: out.scheme.algorithm,
      algorithmSource: out.scheme.algorithmSource,
      comparison: out.scheme.comparison,
    },
    payload: {
      scope: out.payload.scope,
    },
    timestamp: {
      binding: out.timestamp.binding,
      check: out.timestamp.check,
      window: out.timestamp.window,
      toleranceMs: out.timestamp.toleranceMs,
    },
    replay: {
      mode: out.replay.mode,
      nonceTtlMs: out.replay.nonceTtlMs,
    },
    secret: {
      lengthBytes: out.secret.lengthBytes,
    },
  };
}

// 哪些 dial 被声明为 opaque —— 顺序固定（按 DIAL_SPECS 的枚举 dial 登记顺序），
// 供 SP111 与结构证明的义务使用。元素形如 "timestamp.check"。
export function opaqueDials(policy) {
  const out = [];
  for (const spec of DIAL_SPECS) {
    if (spec.type !== 'enum') continue;
    if (policy[spec.section]?.[spec.key] === 'opaque') out.push(spec.name);
  }
  return out;
}

export function getDial(policy, name) {
  const [section, key] = name.split('.');
  return policy?.[section]?.[key];
}

export function setDial(policy, name, value) {
  const [section, key] = name.split('.');
  if (!SECTIONS.includes(section) || !DIAL_NAMES.includes(name)) throw new Error(`未知 dial：${name}`);
  return {
    ...policy,
    [section]: { ...policy[section], [key]: value },
  };
}

export function clonePolicy(policy) {
  return {
    ...policy,
    scheme: { ...policy.scheme },
    payload: { ...policy.payload },
    timestamp: { ...policy.timestamp },
    replay: { ...policy.replay },
    secret: { ...policy.secret },
  };
}
