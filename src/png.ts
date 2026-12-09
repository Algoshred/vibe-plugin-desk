/**
 * A small PNG decoder, cropper and encoder for the recorder's element crops
 * (P2-04b, desk contract v3 section 13: image crops of at most 64 by 64
 * pixels).
 *
 * The decoder is the one `vibe-plugin-desk-vision` uses for screenshots
 * (`src/png.ts`, BOFF-19237). The size in the header is checked against the
 * caller's limit before anything is decompressed, and decompression stops at
 * the exact size that header implies. Interlaced files are refused: no
 * screenshot tool writes them.
 *
 * `Bun.Image` can resize and re-encode but cannot cut a rectangle out of an
 * image, so the crop is done here on the decoded pixels and written back as
 * an 8-bit RGB PNG.
 */
import { deflateSync, inflateSync } from "node:zlib";

/** An 8-bit RGB image, row by row, without padding. */
export interface Raster {
  readonly width: number;
  readonly height: number;
  readonly rgb: Uint8Array;
}

export interface PngLimits {
  maxWidth: number;
  maxHeight: number;
  maxPixels: number;
  /** Maximum compressed PNG input size in bytes. */
  maxBytes?: number;
  /** Maximum number of PNG chunks permitted (guards against chunk-flood DoS). */
  maxChunks?: number;
  /**
   * Maximum decoded working-memory bytes across inflate, unfilter, and RGB
   * buffers (accounting for channel count and bit depth), checked from IHDR
   * before allocating any pixel buffer.
   */
  maxDecodedBytes?: number;
  /**
   * Strict PNG structure validation: verify every chunk CRC-32, require a
   * terminal IEND with no trailing bytes, require at most one PLTE before
   * IDAT, and require contiguous IDAT chunks.
   */
  strict?: boolean;
}

/**
 * Screens up to 16,384 pixels on a side and 32 Mi pixels in all (four 4K
 * monitors), so one decode holds at most 96 MiB of pixels.
 */
export const SCREEN_PNG_LIMITS: PngLimits = {
  maxWidth: 16_384,
  maxHeight: 16_384,
  maxPixels: 32 * 1024 * 1024,
};

export class PngError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PngError";
  }
}

const SIGNATURE = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] as const;

/** Samples per pixel of each PNG colour type. */
const CHANNELS: Readonly<Record<number, number>> = {
  0: 1,
  2: 3,
  3: 1,
  4: 2,
  6: 4,
};

/** The bit depths PNG allows for each colour type. */
const DEPTHS: Readonly<Record<number, readonly number[]>> = {
  0: [1, 2, 4, 8, 16],
  2: [8, 16],
  3: [1, 2, 4, 8],
  4: [8, 16],
  6: [8, 16],
};

interface Header {
  width: number;
  height: number;
  depth: number;
  colorType: number;
}

interface Parsed extends Header {
  palette: Uint8Array | null;
  data: Uint8Array;
}

/**
 * Estimate the peak working-memory bytes required to decode a PNG with the
 * given IHDR dimensions, color type, and bit depth (covering sample footprint
 * `width * height * channels * bytesPerChannel` and the combined inflate,
 * unfilter, and RGB output buffers).
 */
export function estimateDecodedBytes(
  width: number,
  height: number,
  colorType: number,
  depth: number,
): number {
  const channels = CHANNELS[colorType]!;
  const bytesPerChannel = Math.max(1, Math.ceil(depth / 8));
  const rowBytes = Math.ceil((width * channels * depth) / 8);
  const rawBytes = (rowBytes + 1) * height;
  const unfilteredBytes = rowBytes * height;
  const rgbBytes = colorType === 2 && depth === 8 ? 0 : width * height * 3;
  const sampleBytes = width * height * channels * bytesPerChannel;
  return Math.max(sampleBytes, rawBytes + unfilteredBytes + rgbBytes);
}

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(bytes: Uint8Array): number {
  let c = 0xffffffff;
  for (const byte of bytes) c = CRC_TABLE[(c ^ byte) & 0xff]! ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function parseChunks(png: Uint8Array, limits: PngLimits): Parsed {
  if (limits.maxBytes !== undefined && png.byteLength > limits.maxBytes) {
    throw new PngError("the PNG file is too large");
  }
  if (png.length < 8 || SIGNATURE.some((byte, index) => png[index] !== byte)) {
    throw new PngError("not a PNG file");
  }
  const view = new DataView(png.buffer, png.byteOffset, png.byteLength);
  let header: Header | null = null;
  let palette: Uint8Array | null = null;
  const parts: Uint8Array[] = [];
  let sawIend = false;
  let idatEnded = false;
  let chunkCount = 0;
  let offset = 8;
  while (offset + 12 <= png.length) {
    chunkCount += 1;
    if (limits.maxChunks !== undefined && chunkCount > limits.maxChunks) {
      throw new PngError("the PNG file has too many chunks");
    }
    const length = view.getUint32(offset);
    const type = view.getUint32(offset + 4);
    const start = offset + 8;
    if (length > png.length - start - 4) {
      throw new PngError("a chunk is cut off");
    }
    if (limits.strict) {
      const expectedCrc = view.getUint32(start + length);
      const actualCrc = crc32(png.subarray(offset + 4, start + length));
      if (actualCrc !== expectedCrc) {
        throw new PngError("a PNG chunk failed checksum verification");
      }
    }
    if (header === null && type !== 0x49484452) {
      throw new PngError("the header is missing");
    }
    if (limits.strict && parts.length > 0 && type !== 0x49444154) {
      idatEnded = true;
    }
    switch (type) {
      case 0x49484452: {
        // IHDR
        if (header !== null || length !== 13) throw new PngError("bad header");
        header = {
          width: view.getUint32(start),
          height: view.getUint32(start + 4),
          depth: view.getUint8(start + 8),
          colorType: view.getUint8(start + 9),
        };
        if (
          limits.strict &&
          (view.getUint8(start + 10) !== 0 || view.getUint8(start + 11) !== 0)
        ) {
          throw new PngError("unsupported PNG compression or filter method");
        }
        if (view.getUint8(start + 12) !== 0) {
          throw new PngError("interlaced PNG files are not supported");
        }
        if (!DEPTHS[header.colorType]?.includes(header.depth)) {
          throw new PngError("unknown colour type or bit depth");
        }
        if (
          header.width < 1 ||
          header.height < 1 ||
          header.width > limits.maxWidth ||
          header.height > limits.maxHeight ||
          header.width * header.height > limits.maxPixels
        ) {
          throw new PngError("the image is empty or too large");
        }
        if (
          limits.maxDecodedBytes !== undefined &&
          estimateDecodedBytes(
            header.width,
            header.height,
            header.colorType,
            header.depth,
          ) > limits.maxDecodedBytes
        ) {
          throw new PngError("the decoded image exceeds the memory budget");
        }
        break;
      }
      case 0x504c5445: // PLTE
        if (limits.strict && (palette !== null || parts.length > 0)) {
          throw new PngError("invalid palette chunk order");
        }
        if (limits.strict && (length === 0 || length % 3 !== 0)) {
          throw new PngError("invalid palette chunk length");
        }
        palette = png.subarray(start, start + length);
        break;
      case 0x49444154: // IDAT
        if (limits.strict && idatEnded) {
          throw new PngError("non-contiguous image data chunks");
        }
        parts.push(png.subarray(start, start + length));
        break;
      case 0x49454e44: // IEND
        if (limits.strict && length !== 0) {
          throw new PngError("invalid IEND chunk");
        }
        sawIend = true;
        offset = start + length + 4;
        if (limits.strict && offset !== png.length) {
          throw new PngError("trailing data after IEND chunk");
        }
        offset = png.length;
        continue;
      default:
        // Bit 5 of the first type byte is 0 for critical chunks (W3C PNG spec §5.4).
        if (limits.strict && ((type >>> 24) & 0x20) === 0) {
          throw new PngError("unknown critical PNG chunk");
        }
        break;
    }
    offset = start + length + 4;
  }
  if (limits.strict && (!sawIend || offset !== png.length)) {
    throw new PngError("the PNG file is missing a valid IEND terminator");
  }
  if (header === null || parts.length === 0) {
    throw new PngError("the image has no data");
  }
  if (header.colorType === 3 && palette === null) {
    throw new PngError("the palette is missing");
  }
  return { ...header, palette, data: Buffer.concat(parts) };
}

/** Undo the row filters. `raw` holds one filter byte before each row. */
function unfilter(
  raw: Uint8Array,
  rowBytes: number,
  height: number,
  step: number,
): Uint8Array {
  const out = new Uint8Array(rowBytes * height);
  for (let y = 0; y < height; y++) {
    const from = y * (rowBytes + 1);
    const to = y * rowBytes;
    const up = to - rowBytes;
    const filter = raw[from]!;
    if (filter > 4) throw new PngError("unknown row filter");
    if (filter === 0) {
      out.set(raw.subarray(from + 1, from + 1 + rowBytes), to);
      continue;
    }
    for (let i = 0; i < rowBytes; i++) {
      const value = raw[from + 1 + i]!;
      const left = i >= step ? out[to + i - step]! : 0;
      const above = y > 0 ? out[up + i]! : 0;
      let predicted: number;
      if (filter === 1) predicted = left;
      else if (filter === 2) predicted = above;
      else if (filter === 3) predicted = (left + above) >> 1;
      else {
        const corner = y > 0 && i >= step ? out[up + i - step]! : 0;
        const p = left + above - corner;
        const pl = Math.abs(p - left);
        const pa = Math.abs(p - above);
        const pc = Math.abs(p - corner);
        predicted = pl <= pa && pl <= pc ? left : pa <= pc ? above : corner;
      }
      out[to + i] = value + predicted;
    }
  }
  return out;
}

/** Decode a PNG to RGB. Transparency is dropped. Throws {@link PngError}. */
export function decodePng(png: Uint8Array, limits: PngLimits): Raster {
  const { width, height, depth, colorType, palette, data } = parseChunks(
    png,
    limits,
  );
  const channels = CHANNELS[colorType]!;
  const rowBytes = Math.ceil((width * channels * depth) / 8);
  const expected = (rowBytes + 1) * height;
  let raw: Uint8Array;
  try {
    raw = inflateSync(data, { maxOutputLength: expected });
  } catch {
    throw new PngError("the image data is damaged");
  }
  if (raw.length !== expected) throw new PngError("the image data is cut off");
  const pixels = unfilter(
    raw,
    rowBytes,
    height,
    Math.max(1, (channels * depth) >> 3),
  );
  if (colorType === 2 && depth === 8) return { width, height, rgb: pixels };

  const rgb = new Uint8Array(width * height * 3);
  const max = (1 << Math.min(depth, 8)) - 1;
  /** One sample: 8 bits or less as stored, 16 bits as the high byte. */
  const sample = (y: number, index: number): number => {
    const row = y * rowBytes;
    if (depth === 8) return pixels[row + index]!;
    if (depth === 16) return pixels[row + index * 2]!;
    const bit = index * depth;
    const shift = 8 - depth - (bit & 7);
    return (pixels[row + (bit >> 3)]! >> shift) & max;
  };
  let out = 0;
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const first = sample(y, x * channels);
      if (colorType === 3) {
        const entry = first * 3;
        if (palette === null || entry + 2 >= palette.length) {
          throw new PngError("a palette index is out of range");
        }
        rgb[out++] = palette[entry]!;
        rgb[out++] = palette[entry + 1]!;
        rgb[out++] = palette[entry + 2]!;
      } else if (channels >= 3) {
        rgb[out++] = first;
        rgb[out++] = sample(y, x * channels + 1);
        rgb[out++] = sample(y, x * channels + 2);
      } else {
        const gray = depth < 8 ? Math.round((first * 255) / max) : first;
        rgb[out++] = gray;
        rgb[out++] = gray;
        rgb[out++] = gray;
      }
    }
  }
  return { width, height, rgb };
}

function chunk(type: string, data: Uint8Array): Uint8Array {
  const out = new Uint8Array(12 + data.length);
  const view = new DataView(out.buffer);
  view.setUint32(0, data.length);
  for (let i = 0; i < 4; i++) out[4 + i] = type.charCodeAt(i);
  out.set(data, 8);
  view.setUint32(8 + data.length, crc32(out.subarray(4, 8 + data.length)));
  return out;
}

/** Encode an RGB raster as a canonical 8-bit RGB PNG, without filters. */
export function encodePng(
  raster: Raster,
  options?: { level?: number; maxOutputLength?: number },
): Uint8Array {
  const { width, height, rgb } = raster;
  if (width < 1 || height < 1 || rgb.length !== width * height * 3) {
    throw new PngError("the raster does not match its size");
  }
  const header = new Uint8Array(13);
  const view = new DataView(header.buffer);
  view.setUint32(0, width);
  view.setUint32(4, height);
  header.set([8, 2, 0, 0, 0], 8); // 8-bit RGB, no interlace
  const stride = width * 3;
  const raw = new Uint8Array(height * (stride + 1));
  for (let y = 0; y < height; y++) {
    raw[y * (stride + 1)] = 0; // filter: none
    raw.set(rgb.subarray(y * stride, (y + 1) * stride), y * (stride + 1) + 1);
  }
  const deflateOpts =
    options?.level !== undefined || options?.maxOutputLength !== undefined
      ? {
          ...(options.level !== undefined ? { level: options.level } : {}),
          ...(options.maxOutputLength !== undefined
            ? { maxOutputLength: options.maxOutputLength }
            : {}),
        }
      : undefined;
  let compressed: Uint8Array;
  try {
    compressed = new Uint8Array(
      deflateOpts ? deflateSync(raw, deflateOpts) : deflateSync(raw),
    );
  } catch {
    throw new PngError("the encoded PNG exceeds the size budget");
  }
  const parts = [
    Uint8Array.from(SIGNATURE),
    chunk("IHDR", header),
    chunk("IDAT", compressed),
    chunk("IEND", new Uint8Array()),
  ];
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

/** A rectangle in image pixels. */
export interface CropBox {
  x: number;
  y: number;
  w: number;
  h: number;
}

/**
 * The box of at most `size` by `size` pixels around a point, moved inside
 * the image; null when the image is empty or the point is outside it.
 */
export function boxAround(
  image: { width: number; height: number },
  center: { x: number; y: number },
  size: number,
): CropBox | null {
  const cx = Math.round(center.x);
  const cy = Math.round(center.y);
  if (cx < 0 || cy < 0 || cx >= image.width || cy >= image.height) return null;
  const w = Math.min(size, image.width);
  const h = Math.min(size, image.height);
  const x = Math.min(Math.max(0, cx - Math.floor(w / 2)), image.width - w);
  const y = Math.min(Math.max(0, cy - Math.floor(h / 2)), image.height - h);
  return { x, y, w, h };
}

/** Cut a box out of a raster. The box must lie inside it. */
export function cropRaster(raster: Raster, box: CropBox): Raster {
  if (
    box.w < 1 ||
    box.h < 1 ||
    box.x < 0 ||
    box.y < 0 ||
    box.x + box.w > raster.width ||
    box.y + box.h > raster.height
  ) {
    throw new PngError("the crop is outside the image");
  }
  const rgb = new Uint8Array(box.w * box.h * 3);
  for (let row = 0; row < box.h; row++) {
    const from = ((box.y + row) * raster.width + box.x) * 3;
    rgb.set(raster.rgb.subarray(from, from + box.w * 3), row * box.w * 3);
  }
  return { width: box.w, height: box.h, rgb };
}
