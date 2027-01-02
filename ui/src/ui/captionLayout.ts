/** All distances are logical pixels. Keep the native Snap Layouts target at the top edge. */
export function captionLayout(win11: boolean) {
  const top = win11 ? 0 : 6;
  const right = win11 ? 0 : 10;
  const height = win11 ? 32 : 30;
  const buttonWidth = win11 ? 46 : 32;
  const buttonHeight = win11 ? height : 24;
  const inset = win11 ? 0 : 3;
  const bottom = top + height;
  return {
    top, right, height, buttonWidth, buttonHeight, inset,
    controlGap: 12,
    dragHeight: win11 ? height : 40,
    dragRight: right + buttonWidth * 3 + inset * 2 + (win11 ? 0 : 8),
    contentTop: bottom + 16,
  };
}
