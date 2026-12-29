/**
 * Pure TypeScript Bruls–Huizing–van Wijk Squarified Treemap layout algorithm.
 * Zero third-party chart dependencies (Spec 03 §四.2).
 */

export interface LayoutRect {
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface SquarifiedTile<T> extends LayoutRect {
  item: T;
  weight: number;
}

interface WeightedNode<T> {
  item: T;
  weight: number;
  area: number;
}

/**
 * Computes the worst (maximum) aspect ratio among items packed into a strip of side `shortSide`.
 */
function worstAspectRatio<T>(row: readonly WeightedNode<T>[], shortSide: number): number {
  if (row.length === 0 || shortSide <= 0) {
    return Number.POSITIVE_INFINITY;
  }
  let sum = 0;
  let minArea = Number.POSITIVE_INFINITY;
  let maxArea = 0;
  for (const node of row) {
    sum += node.area;
    if (node.area < minArea) minArea = node.area;
    if (node.area > maxArea) maxArea = node.area;
  }
  if (sum <= 0 || minArea <= 0) {
    return Number.POSITIVE_INFINITY;
  }
  const s2 = shortSide * shortSide;
  const sum2 = sum * sum;
  return Math.max((s2 * maxArea) / sum2, sum2 / (s2 * minArea));
}

/**
 * Computes non-overlapping Squarified Treemap rectangles covering `bounds` proportionally to
 * each item's positive weight. Items with weight <= 0 are ignored.
 */
export function computeSquarifiedLayout<T>(
  items: readonly T[],
  bounds: LayoutRect,
  getWeight: (item: T) => number,
): SquarifiedTile<T>[] {
  if (
    items.length === 0 ||
    !Number.isFinite(bounds.width) ||
    !Number.isFinite(bounds.height) ||
    bounds.width <= 0 ||
    bounds.height <= 0
  ) {
    return [];
  }

  const positive: { item: T; weight: number }[] = [];
  let totalWeight = 0;
  for (const item of items) {
    const w = getWeight(item);
    if (Number.isFinite(w) && w > 0) {
      positive.push({ item, weight: w });
      totalWeight += w;
    }
  }
  if (positive.length === 0 || totalWeight <= 0) {
    return [];
  }

  // Sort descending by weight for optimal square aspect ratios.
  positive.sort((a, b) => b.weight - a.weight);

  const totalArea = bounds.width * bounds.height;
  const scale = totalArea / totalWeight;
  const remaining: WeightedNode<T>[] = positive.map((entry) => ({
    item: entry.item,
    weight: entry.weight,
    area: entry.weight * scale,
  }));

  const out: SquarifiedTile<T>[] = [];
  let rx = bounds.x;
  let ry = bounds.y;
  let rw = bounds.width;
  let rh = bounds.height;

  const placeStrip = (strip: readonly WeightedNode<T>[]) => {
    if (strip.length === 0 || rw <= 0 || rh <= 0) return;
    let stripArea = 0;
    for (const node of strip) {
      stripArea += node.area;
    }
    if (stripArea <= 0) return;

    const layoutVertically = rw >= rh;
    if (layoutVertically) {
      // Lay out a vertical column on the left edge of height `rh`.
      const colWidth = Math.min(rw, stripArea / rh);
      let cursorY = ry;
      for (let idx = 0; idx < strip.length; idx += 1) {
        const node = strip[idx];
        if (!node) continue;
        const isLast = idx === strip.length - 1;
        const tileH = isLast
          ? Math.max(0, ry + rh - cursorY)
          : colWidth > 0
            ? node.area / colWidth
            : 0;
        out.push({
          item: node.item,
          weight: node.weight,
          x: rx,
          y: cursorY,
          width: colWidth,
          height: tileH,
        });
        cursorY += tileH;
      }
      rx += colWidth;
      rw = Math.max(0, rw - colWidth);
    } else {
      // Lay out a horizontal row on the top edge of width `rw`.
      const rowHeight = Math.min(rh, stripArea / rw);
      let cursorX = rx;
      for (let idx = 0; idx < strip.length; idx += 1) {
        const node = strip[idx];
        if (!node) continue;
        const isLast = idx === strip.length - 1;
        const tileW = isLast
          ? Math.max(0, rx + rw - cursorX)
          : rowHeight > 0
            ? node.area / rowHeight
            : 0;
        out.push({
          item: node.item,
          weight: node.weight,
          x: cursorX,
          y: ry,
          width: tileW,
          height: rowHeight,
        });
        cursorX += tileW;
      }
      ry += rowHeight;
      rh = Math.max(0, rh - rowHeight);
    }
  };

  let cursor = 0;
  while (cursor < remaining.length) {
    const shortSide = Math.min(rw, rh);
    if (shortSide <= 0) break;

    const first = remaining[cursor];
    if (!first) break;
    const strip: WeightedNode<T>[] = [first];
    cursor += 1;

    while (cursor < remaining.length) {
      const candidate = remaining[cursor];
      if (!candidate) break;
      const currentWorst = worstAspectRatio(strip, shortSide);
      const nextWorst = worstAspectRatio([...strip, candidate], shortSide);
      if (nextWorst <= currentWorst) {
        strip.push(candidate);
        cursor += 1;
      } else {
        break;
      }
    }

    placeStrip(strip);
  }

  return out;
}
