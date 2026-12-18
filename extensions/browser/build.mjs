// SPDX-License-Identifier: MIT

import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SRC_DIR = path.join(__dirname, "src");
const ICONS_DIR = path.join(SRC_DIR, "icons");
const DIST_DIR = path.join(__dirname, "dist");

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const typeBuf = Buffer.from(type, "ascii");
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcBuf = Buffer.alloc(4);
  const combined = Buffer.concat([typeBuf, data]);
  crcBuf.writeUInt32BE(crc32(combined), 0);
  return Buffer.concat([lenBuf, combined, crcBuf]);
}

/**
 * Render a dark-teal shield with a crisp white X glyph as an RGBA PNG buffer.
 * @param {number} size
 * @returns {Buffer}
 */
function renderShieldIconPng(size) {
  const stride = size * 4 + 1;
  const raw = Buffer.alloc(stride * size);

  for (let y = 0; y < size; y++) {
    const rowStart = y * stride;
    raw[rowStart] = 0; // filter: None
    const ny = (y + 0.5) / size; // 0..1

    for (let x = 0; x < size; x++) {
      const nx = (x + 0.5) / size; // 0..1
      const dx = Math.abs(nx - 0.5) * 2; // 0 at center, 1 at edge

      // Shield silhouette
      const topY = 0.08;
      const midY = 0.56;
      const botY = 0.94;
      let maxDx = 0;
      if (ny >= topY && ny <= midY) {
        maxDx = 0.82;
      } else if (ny > midY && ny <= botY) {
        const t = (ny - midY) / (botY - midY);
        maxDx = 0.82 * (1 - t * t);
      }

      const inShield = ny >= topY && ny <= botY && dx <= maxDx;
      const inBorder = inShield && (dx >= maxDx - 0.09 || ny <= topY + 0.07);

      // X glyph inside shield
      const gx = nx - 0.5;
      const gy = ny - 0.48;
      const inBounds = Math.abs(gx) <= 0.21 && Math.abs(gy) <= 0.21;
      const distDiag1 = Math.abs(gx - gy) / Math.SQRT2;
      const distDiag2 = Math.abs(gx + gy) / Math.SQRT2;
      const inX = inBounds && (distDiag1 <= 0.065 || distDiag2 <= 0.065);

      const px = rowStart + 1 + x * 4;
      if (!inShield) {
        raw[px] = 0;
        raw[px + 1] = 0;
        raw[px + 2] = 0;
        raw[px + 3] = 0;
      } else if (inX) {
        raw[px] = 248;
        raw[px + 1] = 250;
        raw[px + 2] = 252;
        raw[px + 3] = 255;
      } else if (inBorder) {
        raw[px] = 20;
        raw[px + 1] = 184;
        raw[px + 2] = 166;
        raw[px + 3] = 255;
      } else {
        raw[px] = 15;
        raw[px + 1] = 76;
        raw[px + 2] = 92;
        raw[px + 3] = 255;
      }
    }
  }

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0; // compression
  ihdr[11] = 0; // filter
  ihdr[12] = 0; // interlace

  const idat = zlib.deflateSync(raw, { level: 9 });
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  return Buffer.concat([
    sig,
    pngChunk("IHDR", ihdr),
    pngChunk("IDAT", idat),
    pngChunk("IEND", Buffer.alloc(0)),
  ]);
}

function ensureIcons() {
  fs.mkdirSync(ICONS_DIR, { recursive: true });
  for (const size of [16, 48, 128]) {
    const iconPath = path.join(ICONS_DIR, `icon-${size}.png`);
    if (fs.existsSync(iconPath)) continue;
    const png = renderShieldIconPng(size);
    fs.writeFileSync(iconPath, png);
  }
}

function readExpectedExtensionVersion() {
  const versionsPath = path.resolve(__dirname, "..", "..", "versions.toml");
  if (!fs.existsSync(versionsPath)) return null;
  const raw = fs.readFileSync(versionsPath, "utf8");
  const match = raw.match(/\[extension\]\r?\n\s*version\s*=\s*"([^"]+)"/);
  return match ? match[1] : null;
}

function validateManifest(manifestPath, expectedVersion) {
  const raw = fs.readFileSync(manifestPath, "utf8");
  const parsed = JSON.parse(raw);
  if (parsed.manifest_version !== 3) {
    throw new Error(`${manifestPath}: manifest_version must be 3`);
  }
  if (!parsed.name || !parsed.version || !parsed.action?.default_popup) {
    throw new Error(`${manifestPath}: missing required fields`);
  }
  if (expectedVersion && parsed.version !== expectedVersion) {
    throw new Error(
      `${manifestPath}: version "${parsed.version}" does not match versions.toml [extension] "${expectedVersion}"`
    );
  }
  return parsed;
}

function copyDirRecursive(src, dest) {
  fs.mkdirSync(dest, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    const srcPath = path.join(src, entry.name);
    const destPath = path.join(dest, entry.name);
    if (entry.isDirectory()) {
      copyDirRecursive(srcPath, destPath);
    } else {
      fs.copyFileSync(srcPath, destPath);
    }
  }
}

function buildTarget(targetName, manifestFile, expectedVersion) {
  const outDir = path.join(DIST_DIR, targetName);
  fs.rmSync(outDir, { recursive: true, force: true });
  copyDirRecursive(SRC_DIR, outDir);

  const manifestSrc = path.join(__dirname, manifestFile);
  const manifest = validateManifest(manifestSrc, expectedVersion);
  fs.writeFileSync(
    path.join(outDir, "manifest.json"),
    JSON.stringify(manifest, null, 2) + "\n",
    "utf8"
  );
  fs.copyFileSync(path.join(__dirname, "LICENSE"), path.join(outDir, "LICENSE"));
  return outDir;
}

ensureIcons();
const expectedVersion = readExpectedExtensionVersion();
const chromeOut = buildTarget("chrome", "manifest.chrome.json", expectedVersion);
const firefoxOut = buildTarget("firefox", "manifest.firefox.json", expectedVersion);
console.log(`Built Chrome/Edge package: ${chromeOut}`);
console.log(`Built Firefox package:     ${firefoxOut}`);
