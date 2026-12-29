import { describe, expect, it } from "vitest";
import { computeSquarifiedLayout } from "../services/squarify";

describe("computeSquarifiedLayout", () => {
  it("conserves total area, keeps all tiles within bounds, and produces no overlaps", () => {
    const items = [
      { id: "a", bytes: 600 },
      { id: "b", bytes: 300 },
      { id: "c", bytes: 200 },
      { id: "d", bytes: 150 },
      { id: "e", bytes: 90 },
      { id: "f", bytes: 45 },
      { id: "g", bytes: 15 },
    ];
    const bounds = { x: 0, y: 0, width: 800, height: 240 };
    const tiles = computeSquarifiedLayout(items, bounds, (it) => it.bytes);

    expect(tiles).toHaveLength(items.length);

    const expectedTotalArea = bounds.width * bounds.height;
    const actualArea = tiles.reduce((sum, t) => sum + t.width * t.height, 0);
    expect(actualArea).toBeCloseTo(expectedTotalArea, 4);

    // Every tile stays inside bounds and proportional to its weight
    const totalWeight = items.reduce((sum, i) => sum + i.bytes, 0);
    for (const tile of tiles) {
      expect(tile.x).toBeGreaterThanOrEqual(bounds.x - 1e-6);
      expect(tile.y).toBeGreaterThanOrEqual(bounds.y - 1e-6);
      expect(tile.x + tile.width).toBeLessThanOrEqual(bounds.width + 1e-6);
      expect(tile.y + tile.height).toBeLessThanOrEqual(bounds.height + 1e-6);
      expect(tile.width).toBeGreaterThan(0);
      expect(tile.height).toBeGreaterThan(0);

      const expectedTileArea = (tile.weight / totalWeight) * expectedTotalArea;
      expect(tile.width * tile.height).toBeCloseTo(expectedTileArea, 2);
    }

    // Verify pairwise non-overlap
    for (let i = 0; i < tiles.length; i += 1) {
      for (let j = i + 1; j < tiles.length; j += 1) {
        const a = tiles[i]!;
        const b = tiles[j]!;
        const overlapX =
          Math.min(a.x + a.width, b.x + b.width) - Math.max(a.x, b.x);
        const overlapY =
          Math.min(a.y + a.height, b.y + b.height) - Math.max(a.y, b.y);
        expect(overlapX <= 1e-4 || overlapY <= 1e-4).toBe(true);
      }
    }
  });

  it("ignores non-positive weights and handles empty or zero-size bounds safely", () => {
    expect(
      computeSquarifiedLayout(
        [{ id: "zero", bytes: 0 }, { id: "neg", bytes: -5 }],
        { x: 0, y: 0, width: 400, height: 200 },
        (i) => i.bytes,
      ),
    ).toEqual([]);

    expect(
      computeSquarifiedLayout(
        [{ id: "one", bytes: 100 }],
        { x: 0, y: 0, width: 0, height: 200 },
        (i) => i.bytes,
      ),
    ).toEqual([]);

    const single = computeSquarifiedLayout(
      [{ id: "only", bytes: 42 }],
      { x: 10, y: 20, width: 300, height: 150 },
      (i) => i.bytes,
    );
    expect(single).toHaveLength(1);
    expect(single[0]?.x).toBe(10);
    expect(single[0]?.y).toBe(20);
    expect(single[0]?.width).toBeCloseTo(300, 4);
    expect(single[0]?.height).toBeCloseTo(150, 4);
  });
});
