import test from 'node:test';
import assert from 'node:assert/strict';
import {
  VERDICTS, EXIT_CODES, VERDICT_LABELS, effectOfSeverity, verdictFromFindings,
  exitCodeForVerdict, combineProofStatuses,
} from '../src/index.mjs';

test('effectOfSeverity：critical/error → bypassable，unproven → unproven，warning → null', () => {
  assert.equal(effectOfSeverity('critical'), VERDICTS.BYPASSABLE);
  assert.equal(effectOfSeverity('error'), VERDICTS.BYPASSABLE);
  assert.equal(effectOfSeverity('unproven'), VERDICTS.UNPROVEN);
  assert.equal(effectOfSeverity('warning'), null);
  assert.equal(effectOfSeverity('info'), null);
});

test('verdictFromFindings：优先级 bypassable > unproven > sound，warning 不改变结论', () => {
  assert.equal(verdictFromFindings([]), 'sound');
  assert.equal(verdictFromFindings([{ severity: 'warning' }]), 'sound');
  assert.equal(verdictFromFindings([{ severity: 'warning' }, { severity: 'unproven' }]), 'unproven');
  assert.equal(verdictFromFindings([{ severity: 'unproven' }, { severity: 'error' }]), 'bypassable');
  assert.equal(verdictFromFindings([{ severity: 'critical' }, { severity: 'unproven' }]), 'bypassable');
  assert.equal(verdictFromFindings([{ severity: 'warning' }, { severity: 'critical' }]), 'bypassable');
});

test('exitCodeForVerdict：sound=0 / bypassable=1 / unproven=3 / 未知=2', () => {
  assert.equal(exitCodeForVerdict('sound'), 0);
  assert.equal(exitCodeForVerdict('bypassable'), 1);
  assert.equal(exitCodeForVerdict('unproven'), 3);
  assert.equal(exitCodeForVerdict('mystery'), 2);
  assert.equal(exitCodeForVerdict(undefined), 2);
});

test('combineProofStatuses：unsound > unproven > sound，warning 不影响证明状态', () => {
  assert.equal(combineProofStatuses([]), 'sound');
  assert.equal(combineProofStatuses(['sound', 'warning']), 'sound');
  assert.equal(combineProofStatuses(['sound', 'unproven']), 'unproven');
  assert.equal(combineProofStatuses(['unproven', 'unsound']), 'unsound');
  assert.equal(combineProofStatuses(['warning', 'sound', 'warning']), 'sound');
});

test('VERDICT_LABELS：三种结论都有中文说明', () => {
  assert.deepEqual(Object.keys(VERDICT_LABELS).sort(), ['bypassable', 'sound', 'unproven']);
  assert.match(VERDICT_LABELS.sound, /健全/);
  assert.match(VERDICT_LABELS.bypassable, /被接受的请求/);
  assert.match(VERDICT_LABELS.unproven, /不冒充 sound/);
});

test('EXIT_CODES：四个退出码互不相同且与文档一致', () => {
  assert.deepEqual(EXIT_CODES, { SOUND: 0, BYPASSABLE: 1, USAGE: 2, UNPROVEN: 3 });
  assert.equal(new Set(Object.values(EXIT_CODES)).size, 4);
});
