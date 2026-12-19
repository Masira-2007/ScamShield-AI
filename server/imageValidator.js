/** Pure-JS screenshot validation for single-frame JPG/JPEG, PNG, and WEBP images. */

import path from "node:path";
import { RequestValidationError } from "./validators.js";

export const MAX_SCREENSHOT_BYTES = 4_200_000;
const MAX_IMAGE_PIXELS = 20_000_000;

const SUPPORTED_IMAGES = new Map([
  [".jpg", { mimeType: "image/jpeg", format: "JPEG" }],
  [".jpeg", { mimeType: "image/jpeg", format: "JPEG" }],
  [".png", { mimeType: "image/png", format: "PNG" }],
  [".webp", { mimeType: "image/webp", format: "WEBP" }],
]);

function parsePng(buf) {
  if (
    buf.length < 24 ||
    buf[0] !== 0x89 ||
    buf[1] !== 0x50 ||
    buf[2] !== 0x4e ||
    buf[3] !== 0x47 ||
    buf[4] !== 0x0d ||
    buf[5] !== 0x0a ||
    buf[6] !== 0x1a ||
    buf[7] !== 0x0a
  ) {
    return null;
  }
  const chunkType = buf.subarray(12, 16).toString("ascii");
  if (chunkType !== "IHDR") return null;
  const width = buf.readUInt32BE(16);
  const height = buf.readUInt32BE(20);
  // Check for APNG acTL chunk (animated PNG)
  let offset = 8;
  let animated = false;
  while (offset + 8 <= buf.length) {
    const len = buf.readUInt32BE(offset);
    const type = buf.subarray(offset + 4, offset + 8).toString("ascii");
    if (type === "acTL") {
      animated = true;
      break;
    }
    if (type === "IDAT" || type === "IEND") break;
    offset += 12 + len;
  }
  return { format: "PNG", width, height, animated };
}

function parseJpeg(buf) {
  if (buf.length < 4 || buf[0] !== 0xff || buf[1] !== 0xd8) return null;
  let offset = 2;
  while (offset + 3 < buf.length) {
    if (buf[offset] !== 0xff) {
      offset += 1;
      continue;
    }
    const marker = buf[offset + 1];
    offset += 2;
    if (marker === 0xd8 || marker === 0xd9 || (marker >= 0xd0 && marker <= 0xd7) || marker === 0x01) {
      continue;
    }
    if (offset + 2 > buf.length) break;
    const length = buf.readUInt16BE(offset);
    if (length < 2 || offset + length > buf.length) break;
    if (
      marker === 0xc0 ||
      marker === 0xc1 ||
      marker === 0xc2 ||
      marker === 0xc3
    ) {
      if (length < 7) return null;
      const height = buf.readUInt16BE(offset + 3);
      const width = buf.readUInt16BE(offset + 5);
      return { format: "JPEG", width, height, animated: false };
    }
    offset += length;
  }
  return null;
}

function parseWebp(buf) {
  if (
    buf.length < 30 ||
    buf.subarray(0, 4).toString("ascii") !== "RIFF" ||
    buf.subarray(8, 12).toString("ascii") !== "WEBP"
  ) {
    return null;
  }
  const chunk = buf.subarray(12, 16).toString("ascii");
  if (chunk === "VP8X") {
    if (buf.length < 30) return null;
    const flags = buf[20];
    const animated = (flags & 0x02) !== 0;
    const width = 1 + (buf[24] | (buf[25] << 8) | (buf[26] << 16));
    const height = 1 + (buf[27] | (buf[28] << 8) | (buf[29] << 16));
    return { format: "WEBP", width, height, animated };
  }
  if (chunk === "VP8 ") {
    if (buf.length < 30) return null;
    if (buf[23] !== 0x9d || buf[24] !== 0x01 || buf[25] !== 0x2a) return null;
    const width = buf.readUInt16LE(26) & 0x3fff;
    const height = buf.readUInt16LE(28) & 0x3fff;
    return { format: "WEBP", width, height, animated: false };
  }
  if (chunk === "VP8L") {
    if (buf.length < 25 || buf[20] !== 0x2f) return null;
    const b0 = buf[21];
    const b1 = buf[22];
    const b2 = buf[23];
    const b3 = buf[24];
    const width = 1 + (((b1 & 0x3f) << 8) | b0);
    const height = 1 + (((b3 & 0x0f) << 10) | (b2 << 2) | ((b1 & 0xc0) >> 6));
    return { format: "WEBP", width, height, animated: false };
  }
  return null;
}

export function detectImageInfo(buf) {
  return parsePng(buf) || parseJpeg(buf) || parseWebp(buf);
}

export function validateScreenshotUpload(file, maxBytes = MAX_SCREENSHOT_BYTES) {
  if (!file || !file.originalname) {
    throw new RequestValidationError("empty_file_name", "Choose an image file.");
  }
  const extension = path.extname(file.originalname).toLowerCase();
  const expected = SUPPORTED_IMAGES.get(extension);
  if (!expected) {
    throw new RequestValidationError("unsupported_image", "Use a JPG, JPEG, PNG, or WEBP image.");
  }
  if (file.mimetype !== expected.mimeType) {
    throw new RequestValidationError(
      "invalid_image_type",
      "The filename and image content type must match."
    );
  }
  const buffer = file.buffer;
  if (!buffer || buffer.length === 0) {
    throw new RequestValidationError("empty_file", "The selected image is empty.");
  }
  if (buffer.length > maxBytes) {
    throw new RequestValidationError(
      "file_too_large",
      "The image exceeds the configured upload limit.",
      413
    );
  }

  const info = detectImageInfo(buffer);
  if (!info) {
    throw new RequestValidationError(
      "invalid_image",
      "The selected file is not a valid supported image."
    );
  }
  if (info.format !== expected.format) {
    throw new RequestValidationError(
      "image_content_mismatch",
      "The image data does not match its file extension."
    );
  }
  if (info.width < 1 || info.height < 1 || info.width * info.height > MAX_IMAGE_PIXELS) {
    throw new RequestValidationError(
      "image_dimensions_too_large",
      "Image dimensions exceed the safe processing limit.",
      413
    );
  }
  if (info.animated) {
    throw new RequestValidationError(
      "animated_image_not_supported",
      "Use a single-frame screenshot."
    );
  }

  return { imageBytes: buffer, mimeType: expected.mimeType };
}
