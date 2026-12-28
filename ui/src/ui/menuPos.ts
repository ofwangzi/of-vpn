export interface ClampedMenuPos {
  left: number;
  top: number;
  flipX: boolean;
  flipY: boolean;
}

/** Clamp a floating context menu inside the viewport so narrow/short windows never produce negative coordinates. */
export function clampContextMenuPos(
  x: number,
  y: number,
  viewportW: number,
  viewportH: number,
  menuW = 180,
  menuH = 48,
  pad = 8,
): ClampedMenuPos {
  const maxLeft = Math.max(pad, viewportW - menuW);
  const maxTop = Math.max(pad, viewportH - menuH);
  return {
    left: Math.max(pad, Math.min(x, maxLeft)),
    top: Math.max(pad, Math.min(y, maxTop)),
    flipX: x > viewportW - menuW,
    flipY: y > viewportH - menuH,
  };
}
