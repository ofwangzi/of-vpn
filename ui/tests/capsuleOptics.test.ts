import test from 'node:test';
import assert from 'node:assert/strict';
import {
  computeCapsuleMetrics,
  computeIconInset,
  computeTextInset,
  capsuleVars,
} from '../src/ui/capsuleOptics.ts';

test('纯文字胶囊两端采用对称圆弧推离补偿且随高度动态缩放', () => {
  const msPill = computeCapsuleMetrics({ height: 20, layout: 'text-only' });
  assert.equal(msPill.padStart, msPill.padEnd);
  assert.equal(msPill.padStart, 9);
  assert.equal(msPill.textShiftY, -0.5);
  assert.equal(msPill.fixedWidth, null);

  const chip = computeCapsuleMetrics({ height: 28, layout: 'text-only' });
  assert.equal(chip.padStart, chip.padEnd);
  assert.equal(chip.padStart, 12.5);
  assert.ok(chip.padStart > msPill.padStart);

  const cta = computeCapsuleMetrics({ height: 36, layout: 'text-only' });
  assert.equal(cta.padStart, 16);
  assert.equal(cta.padEnd, 16);
});

test('左图标胶囊（icon-start）图标侧严格小于文字侧以平衡圆弧视觉重心', () => {
  // 行内测速胶囊 RowSpinner: 高 22px，左侧 11px 旋转图标
  const spinner = computeCapsuleMetrics({ height: 22, layout: 'icon-start', iconSize: 11 });
  assert.equal(spinner.padStart, 5);
  assert.equal(spinner.padEnd, 9.5);
  assert.ok(spinner.padEnd - spinner.padStart >= 3, '文字侧应比图标侧多 3px 以上');
  assert.equal(spinner.gap, 4);

  // 带图标的 28px 筛选芯片
  const chipWithIcon = computeCapsuleMetrics({ height: 28, layout: 'icon-start', iconSize: 14 });
  assert.ok(chipWithIcon.padStart < chipWithIcon.padEnd);
  assert.equal(chipWithIcon.padStart, 6);
  assert.equal(chipWithIcon.padEnd, 12.5);

  // Stepper 返回按钮（高 38px，16px 箭头）
  const backBtn = computeCapsuleMetrics({ height: 38, layout: 'icon-start', iconSize: 16 });
  assert.equal(backBtn.padStart, 9.5);
  assert.equal(backBtn.padEnd, 16.5);
});

test('右图标胶囊（icon-end）与左图标胶囊保持严格镜像对称', () => {
  const left = computeCapsuleMetrics({ height: 38, layout: 'icon-start', iconSize: 16 });
  const right = computeCapsuleMetrics({ height: 38, layout: 'icon-end', iconSize: 16 });
  assert.equal(right.padStart, left.padEnd);
  assert.equal(right.padEnd, left.padStart);
  assert.equal(right.gap, left.gap);
});

test('首页 Hero 大胶囊左侧 50px 满圆光球满足灵动岛三边严格同心', () => {
  const hero = computeCapsuleMetrics({
    height: 74,
    outerRadius: 20,
    layout: 'icon-both',
    iconSize: 50,
    iconKind: 'circle',
    trailingIconSize: 36,
    trailingIconKind: 'pill',
  });
  // (74 - 50) / 2 = 12px，上/左/下三边严格等距 12px
  assert.equal(hero.padStart, 12);
  // 内圆角 R_inner = 20 - 12 = 8px
  assert.equal(hero.startInnerRadius, 8);
  // 右侧 36px 胶囊按钮取协调边距 16px，避免偏紧或发空
  assert.equal(hero.padEnd, 16);
  assert.equal(hero.endInnerRadius, 4);
});

test('纯图标胶囊锁定为正圆且无冗余水平内边距', () => {
  const iconOnly = computeCapsuleMetrics({ height: 32, layout: 'icon-only', iconSize: 16 });
  assert.equal(iconOnly.fixedWidth, 32);
  assert.equal(iconOnly.padStart, 0);
  assert.equal(iconOnly.padEnd, 0);
  assert.equal(iconOnly.gap, 0);
  assert.equal(iconOnly.startInnerRadius, 8);
});

test('辅助函数与边界值行为稳定', () => {
  assert.equal(computeTextInset(14), 7);
  assert.equal(computeIconInset(20, 18, 'circle'), 2);
  assert.deepEqual(capsuleVars(28, 14), { '--cap-h': '28px', '--cap-icon': '14px' });
  assert.deepEqual(capsuleVars(20), { '--cap-h': '20px' });
});
