/**
 * The recorder's PNG decoder, cropper and encoder (P2-04b).
 */
import { describe, expect, it } from "bun:test";
import { deflateSync } from "node:zlib";

import {
  boxAround,
  cropRaster,
  decodePng,
  encodePng,
  estimateDecodedBytes,
  PngError,
  type Raster,
  SCREEN_PNG_LIMITS,
} from "../png.js";
import { solidPng } from "./helpers.js";

/** A raster whose every pixel encodes its own position. */
function gradient(width: number, height: number): Raster {
  const rgb = new Uint8Array(width * height * 3);
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const at = (y * width + x) * 3;
      rgb[at] = x & 0xff;
      rgb[at + 1] = y & 0xff;
      rgb[at + 2] = (x + y) & 0xff;
    }
  }
  return { width, height, rgb };
}

/** A PNG with the given header fields and raw (filtered) rows. */
function pngWith(
  header: {
    width: number;
    height: number;
    depth: number;
    colorType: number;
    interlace?: number;
  },
  raw: Uint8Array,
  extra: Array<[string, Uint8Array]> = [],
): Uint8Array {
  const ihdr = new Uint8Array(13);
  const view = new DataView(ihdr.buffer);
  view.setUint32(0, header.width);
  view.setUint32(4, header.height);
  ihdr.set([header.depth, header.colorType, 0, 0, header.interlace ?? 0], 8);
  const chunk = (type: string, data: Uint8Array) => {
    const out = new Uint8Array(12 + data.length);
    const v = new DataView(out.buffer);
    v.setUint32(0, data.length);
    out.set(new TextEncoder().encode(type), 4);
    out.set(data, 8);
    return out; // the decoder does not check CRCs
  };
  const parts = [
    new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("IHDR", ihdr),
    ...extra.map(([type, data]) => chunk(type, data)),
    chunk("IDAT", new Uint8Array(deflateSync(raw))),
    chunk("IEND", new Uint8Array()),
  ];
  return new Uint8Array(Buffer.concat(parts));
}

describe("PNG round trip", () => {
  it("encodes RGB and decodes the same pixels", () => {
    const image = gradient(37, 23);
    const decoded = decodePng(encodePng(image), SCREEN_PNG_LIMITS);
    expect(decoded.width).toBe(37);
    expect(decoded.height).toBe(23);
    expect(Buffer.from(decoded.rgb).equals(Buffer.from(image.rgb))).toBe(true);
    const fastDecoded = decodePng(
      encodePng(image, { level: 1 }),
      SCREEN_PNG_LIMITS,
    );
    expect(Buffer.from(fastDecoded.rgb).equals(Buffer.from(image.rgb))).toBe(
      true,
    );
  });

  it("enforces maxBytes and maxDecodedBytes budgets before allocating", () => {
    const png = encodePng(gradient(16, 16));
    expect(() =>
      decodePng(png, { ...SCREEN_PNG_LIMITS, maxBytes: png.byteLength - 1 }),
    ).toThrow("too large");
    const budget = estimateDecodedBytes(16, 16, 2, 8);
    expect(budget).toBeGreaterThan(16 * 16 * 3);
    expect(() =>
      decodePng(png, { ...SCREEN_PNG_LIMITS, maxDecodedBytes: budget - 1 }),
    ).toThrow("memory budget");
    expect(
      decodePng(png, { ...SCREEN_PNG_LIMITS, maxDecodedBytes: budget }).width,
    ).toBe(16);
  });

  it("enforces strict PNG structure, CRCs, chunk caps, and bounded encode output", () => {
    const valid = encodePng(gradient(8, 8));
    expect(
      decodePng(valid, { ...SCREEN_PNG_LIMITS, strict: true, maxChunks: 10 })
        .width,
    ).toBe(8);
    expect(() =>
      decodePng(valid, { ...SCREEN_PNG_LIMITS, maxChunks: 2 }),
    ).toThrow("too many chunks");

    // Corrupt a CRC byte in the IHDR chunk -> rejected under strict mode.
    const badCrc = valid.slice();
    badCrc[32] = (badCrc[32]! ^ 0xff) & 0xff;
    expect(() =>
      decodePng(badCrc, { ...SCREEN_PNG_LIMITS, strict: true }),
    ).toThrow("checksum");

    // Trailing data after IEND -> rejected under strict mode.
    const trailing = new Uint8Array(
      Buffer.concat([valid, Buffer.from("JUNK")]),
    );
    expect(() =>
      decodePng(trailing, { ...SCREEN_PNG_LIMITS, strict: true }),
    ).toThrow("trailing data");

    // Missing IEND terminator -> rejected under strict mode.
    const truncated = valid.subarray(0, valid.length - 12);
    expect(() =>
      decodePng(truncated, { ...SCREEN_PNG_LIMITS, strict: true }),
    ).toThrow("IEND");

    // Bounded encode output refuses when compressed output exceeds maxOutputLength.
    expect(() =>
      encodePng(gradient(32, 32), { level: 1, maxOutputLength: 8 }),
    ).toThrow("size budget");

    // Non-zero IHDR compression/filter method and unknown critical chunks are
    // refused under strict mode.
    const badMethod = valid.slice();
    badMethod[26] = 1; // compression method byte inside IHDR
    expect(() =>
      decodePng(badMethod, { ...SCREEN_PNG_LIMITS, strict: false }),
    ).not.toThrow();
    // Recompute valid IHDR CRC so we specifically hit the compression-method check.
    const ihdrBad = new Uint8Array(13);
    const ihdrView = new DataView(ihdrBad.buffer);
    ihdrView.setUint32(0, 1);
    ihdrView.setUint32(4, 1);
    ihdrBad.set([8, 2, 1, 0, 0], 8);
    const crcTable = Array.from({ length: 256 }, (_, n) => {
      let c = n;
      for (let k = 0; k < 8; k += 1)
        c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      return c >>> 0;
    });
    const crcOf = (bytes: Uint8Array) => {
      let c = 0xffffffff;
      for (const b of bytes) c = crcTable[(c ^ b) & 0xff]! ^ (c >>> 8);
      return (c ^ 0xffffffff) >>> 0;
    };
    const mk = (type: string, data: Uint8Array) => {
      const out = new Uint8Array(12 + data.length);
      const v = new DataView(out.buffer);
      v.setUint32(0, data.length);
      out.set(new TextEncoder().encode(type), 4);
      out.set(data, 8);
      v.setUint32(8 + data.length, crcOf(out.subarray(4, 8 + data.length)));
      return out;
    };
    const withBadMethod = new Uint8Array(
      Buffer.concat([
        new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
        mk("IHDR", ihdrBad),
        mk("IDAT", new Uint8Array(deflateSync(Uint8Array.from([0, 1, 2, 3])))),
        mk("IEND", new Uint8Array()),
      ]),
    );
    expect(() =>
      decodePng(withBadMethod, { ...SCREEN_PNG_LIMITS, strict: true }),
    ).toThrow("compression or filter");

    const ihdrOk = ihdrBad.slice();
    ihdrOk[10] = 0;
    const withUnknownCritical = new Uint8Array(
      Buffer.concat([
        new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
        mk("IHDR", ihdrOk),
        mk("CRIT", Uint8Array.from([1, 2, 3])),
        mk("IDAT", new Uint8Array(deflateSync(Uint8Array.from([0, 1, 2, 3])))),
        mk("IEND", new Uint8Array()),
      ]),
    );
    expect(() =>
      decodePng(withUnknownCritical, { ...SCREEN_PNG_LIMITS, strict: true }),
    ).toThrow("unknown critical");
  });

  it("decodes greyscale as RGB", () => {
    const decoded = decodePng(solidPng(4, 3, 200), SCREEN_PNG_LIMITS);
    expect(decoded.rgb.length).toBe(4 * 3 * 3);
    expect([...decoded.rgb].every((b) => b === 200)).toBe(true);
  });

  it("undoes every row filter", () => {
    // Two RGB pixels per row, one row per filter type (sub, up, average, paeth).
    const rows = [
      [1, 10, 20, 30, 5, 5, 5],
      [2, 1, 1, 1, 2, 2, 2],
      [3, 4, 4, 4, 9, 9, 9],
      [4, 1, 2, 3, 4, 5, 6],
    ];
    const png = pngWith(
      { width: 2, height: 4, depth: 8, colorType: 2 },
      Uint8Array.from(rows.flat()),
    );
    const { rgb } = decodePng(png, SCREEN_PNG_LIMITS);
    expect([...rgb.subarray(0, 6)]).toEqual([10, 20, 30, 15, 25, 35]);
    expect([...rgb.subarray(6, 12)]).toEqual([11, 21, 31, 17, 27, 37]);
  });

  it("reads palette, grey-alpha, RGBA, 16-bit and low-bit images", () => {
    const palette = pngWith(
      { width: 2, height: 1, depth: 8, colorType: 3 },
      Uint8Array.from([0, 0, 1]),
      [["PLTE", Uint8Array.from([1, 2, 3, 4, 5, 6])]],
    );
    expect([...decodePng(palette, SCREEN_PNG_LIMITS).rgb]).toEqual([
      1, 2, 3, 4, 5, 6,
    ]);
    const greyAlpha = pngWith(
      { width: 1, height: 1, depth: 8, colorType: 4 },
      Uint8Array.from([0, 77, 255]),
    );
    expect([...decodePng(greyAlpha, SCREEN_PNG_LIMITS).rgb]).toEqual([
      77, 77, 77,
    ]);
    const rgba = pngWith(
      { width: 1, height: 1, depth: 8, colorType: 6 },
      Uint8Array.from([0, 9, 8, 7, 255]),
    );
    expect([...decodePng(rgba, SCREEN_PNG_LIMITS).rgb]).toEqual([9, 8, 7]);
    const deep = pngWith(
      { width: 1, height: 1, depth: 16, colorType: 2 },
      Uint8Array.from([0, 1, 0, 2, 0, 3, 0]),
    );
    expect([...decodePng(deep, SCREEN_PNG_LIMITS).rgb]).toEqual([1, 2, 3]);
    const bits = pngWith(
      { width: 8, height: 1, depth: 1, colorType: 0 },
      Uint8Array.from([0, 0b10000001]),
    );
    const one = decodePng(bits, SCREEN_PNG_LIMITS).rgb;
    expect(one[0]).toBe(255);
    expect(one[3]).toBe(0);
    expect(one[21]).toBe(255);
  });

  it("refuses what is not a usable PNG", () => {
    const limits = SCREEN_PNG_LIMITS;
    expect(() => decodePng(new Uint8Array([1, 2, 3]), limits)).toThrow(
      PngError,
    );
    const interlaced = pngWith(
      { width: 1, height: 1, depth: 8, colorType: 2, interlace: 1 },
      Uint8Array.from([0, 1, 2, 3]),
    );
    expect(() => decodePng(interlaced, limits)).toThrow("interlaced");
    const badDepth = pngWith(
      { width: 1, height: 1, depth: 3, colorType: 2 },
      Uint8Array.from([0, 1, 2, 3]),
    );
    expect(() => decodePng(badDepth, limits)).toThrow("bit depth");
    const huge = pngWith(
      { width: 100, height: 100, depth: 8, colorType: 2 },
      new Uint8Array(1),
    );
    expect(() =>
      decodePng(huge, { maxWidth: 10, maxHeight: 10, maxPixels: 100 }),
    ).toThrow("too large");
    const short = pngWith(
      { width: 4, height: 4, depth: 8, colorType: 2 },
      new Uint8Array(3),
    );
    expect(() => decodePng(short, limits)).toThrow("cut off");
    const filter = pngWith(
      { width: 1, height: 1, depth: 8, colorType: 2 },
      Uint8Array.from([9, 1, 2, 3]),
    );
    expect(() => decodePng(filter, limits)).toThrow("row filter");
    const noPalette = pngWith(
      { width: 1, height: 1, depth: 8, colorType: 3 },
      Uint8Array.from([0, 0]),
    );
    expect(() => decodePng(noPalette, limits)).toThrow("palette is missing");
    const outOfRange = pngWith(
      { width: 1, height: 1, depth: 8, colorType: 3 },
      Uint8Array.from([0, 5]),
      [["PLTE", Uint8Array.from([1, 2, 3])]],
    );
    expect(() => decodePng(outOfRange, limits)).toThrow("out of range");
    expect(() =>
      encodePng({ width: 2, height: 2, rgb: new Uint8Array(3) }),
    ).toThrow("does not match");
  });
});

describe("crops", () => {
  it("keeps a box of at most the size inside the image", () => {
    expect(
      boxAround({ width: 800, height: 600 }, { x: 400, y: 300 }, 64),
    ).toEqual({ x: 368, y: 268, w: 64, h: 64 });
    expect(
      boxAround({ width: 800, height: 600 }, { x: 2, y: 598 }, 64),
    ).toEqual({ x: 0, y: 536, w: 64, h: 64 });
    expect(boxAround({ width: 30, height: 20 }, { x: 10, y: 10 }, 64)).toEqual({
      x: 0,
      y: 0,
      w: 30,
      h: 20,
    });
    expect(
      boxAround({ width: 30, height: 20 }, { x: 31, y: 10 }, 64),
    ).toBeNull();
    expect(
      boxAround({ width: 30, height: 20 }, { x: -1, y: 10 }, 64),
    ).toBeNull();
  });

  it("cuts exactly the pixels of the box", () => {
    const image = gradient(100, 80);
    const crop = cropRaster(image, { x: 10, y: 20, w: 3, h: 2 });
    expect(crop.width).toBe(3);
    expect([...crop.rgb.subarray(0, 3)]).toEqual([10, 20, 30]);
    expect([...crop.rgb.subarray(15, 18)]).toEqual([12, 21, 33]);
    expect(() => cropRaster(image, { x: 99, y: 0, w: 2, h: 1 })).toThrow(
      "outside",
    );
    expect(() => cropRaster(image, { x: 0, y: 0, w: 0, h: 1 })).toThrow(
      "outside",
    );
  });
});
