// 纯叶子模块：结论、退出码、严重度 → 结论的映射。零内部 import。

export const VERDICTS = {
  SOUND: 'sound',
  BYPASSABLE: 'bypassable',
  UNPROVEN: 'unproven',
};

export const EXIT_CODES = {
  SOUND: 0,
  BYPASSABLE: 1,
  USAGE: 2,
  UNPROVEN: 3,
};

export const VERDICT_LABELS = {
  sound: '策略健全：结构证明的每条义务都成立，见证搜索也未复现伪造、改写或超出新鲜度窗口的重放被接受',
  bypassable: '至少存在一条可复现场景：攻击者能构造出被接受的请求（伪造、改写字段/时间戳，或超出新鲜度窗口的重放）',
  unproven: '存在声明为 opaque 的 dial，或结构证明与见证搜索互相矛盾；不冒充 sound',
};

// 严重度 → 结论的映射。只有会改变结论的档位参与：
//   critical / error → bypassable；unproven → unproven；warning → null（只进报告，不改结论）。
export function effectOfSeverity(severity) {
  if (severity === 'critical' || severity === 'error') return VERDICTS.BYPASSABLE;
  if (severity === 'unproven') return VERDICTS.UNPROVEN;
  return null;
}

// 优先级：bypassable > unproven > sound。一条已证实的绕过不能被「还有没查清的部分」冲淡。
export function verdictFromFindings(findings) {
  let violated = false;
  let unproven = false;
  for (const f of findings) {
    const eff = effectOfSeverity(f.severity);
    if (eff === VERDICTS.BYPASSABLE) violated = true;
    else if (eff === VERDICTS.UNPROVEN) unproven = true;
  }
  if (violated) return VERDICTS.BYPASSABLE;
  if (unproven) return VERDICTS.UNPROVEN;
  return VERDICTS.SOUND;
}

export function exitCodeForVerdict(verdict) {
  if (verdict === VERDICTS.SOUND) return EXIT_CODES.SOUND;
  if (verdict === VERDICTS.BYPASSABLE) return EXIT_CODES.BYPASSABLE;
  if (verdict === VERDICTS.UNPROVEN) return EXIT_CODES.UNPROVEN;
  return EXIT_CODES.USAGE;
}

// 结构证明各义务状态合成：unsound > unproven > sound；warning 不影响证明状态。
export function combineProofStatuses(statuses) {
  if (statuses.includes('unsound')) return 'unsound';
  if (statuses.includes('unproven')) return 'unproven';
  return 'sound';
}
