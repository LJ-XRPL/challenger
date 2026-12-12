/**
 * Bespoke, zero-dependency ISO/IEC 18004 QR Code SVG generator (Byte mode, ECC Level H = 30% recovery, Versions 1–12).
 * Renders sleek rounded modules, framed finder eyes, and a centered user PFP geometric medallion.
 */

// [version, size, ecPerBlock, g1Blocks, g1Data, g2Blocks, g2Data, alignCenters] — ECC Level H (0b10)
const QR_VERSIONS_H = [
  null,
  [1, 21, 17, 1, 9, 0, 0, []],
  [2, 25, 28, 1, 16, 0, 0, [6, 18]],
  [3, 29, 22, 2, 13, 0, 0, [6, 22]],
  [4, 33, 16, 4, 9, 0, 0, [6, 26]],
  [5, 37, 22, 2, 11, 2, 12, [6, 30]],
  [6, 41, 28, 4, 15, 0, 0, [6, 34]],
  [7, 45, 26, 4, 13, 1, 14, [6, 22, 38]],
  [8, 49, 26, 4, 14, 2, 15, [6, 24, 42]],
  [9, 53, 24, 4, 12, 4, 13, [6, 26, 46]],
  [10, 57, 28, 6, 15, 2, 16, [6, 28, 50]],
  [11, 61, 24, 3, 12, 8, 13, [6, 30, 54]],
  [12, 65, 28, 7, 14, 4, 15, [6, 32, 58]],
];

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
})();

function gfMul(a, b) {
  return a === 0 || b === 0 ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(degree) {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function rsComputeEcc(data, ecLen) {
  const gen = rsGeneratorPoly(ecLen);
  const rem = new Uint8Array(ecLen);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i] ^ rem[0];
    for (let j = 0; j < ecLen - 1; j++) rem[j] = rem[j + 1];
    rem[ecLen - 1] = 0;
    for (let j = 0; j < ecLen; j++) {
      rem[j] ^= gfMul(gen[j + 1], factor);
    }
  }
  return rem;
}

function bchFormatInfo(eccBits, mask) {
  const data = (eccBits << 3) | mask;
  let rem = data;
  for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
  return ((data << 10) | rem) ^ 0x5412;
}

function bchVersionInfo(ver) {
  let rem = ver;
  for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
  return (ver << 12) | rem;
}

function encodeQrMatrix(text) {
  const bytes = new TextEncoder().encode(String(text || ""));
  let spec = null;
  for (let v = 1; v < QR_VERSIONS_H.length; v++) {
    const s = QR_VERSIONS_H[v];
    const capBytes = s[3] * s[4] + s[5] * s[6];
    const headerBits = 4 + (v < 10 ? 8 : 16);
    if (headerBits + bytes.length * 8 <= capBytes * 8) {
      spec = s;
      break;
    }
  }
  if (!spec) throw new Error("QR payload too long");

  const [ver, size, ecLen, g1B, g1D, g2B, g2D, align] = spec;
  const totalDataBytes = g1B * g1D + g2B * g2D;

  const bits = [];
  const pushBits = (val, len) => {
    for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
  };
  pushBits(0b0100, 4); // Byte mode
  pushBits(bytes.length, ver < 10 ? 8 : 16);
  for (const b of bytes) pushBits(b, 8);
  const maxBits = totalDataBytes * 8;
  pushBits(0, Math.min(4, maxBits - bits.length));
  while (bits.length % 8 !== 0) bits.push(0);
  const dataBytes = new Uint8Array(totalDataBytes);
  for (let i = 0; i < bits.length / 8; i++) {
    let v = 0;
    for (let b = 0; b < 8; b++) v = (v << 1) | bits[i * 8 + b];
    dataBytes[i] = v;
  }
  let padIdx = bits.length / 8;
  let padToggle = 0;
  while (padIdx < totalDataBytes) {
    dataBytes[padIdx++] = padToggle++ % 2 === 0 ? 0xec : 0x11;
  }

  const dataBlocks = [];
  const ecBlocks = [];
  let offset = 0;
  for (let i = 0; i < g1B; i++) {
    const blk = dataBytes.subarray(offset, offset + g1D);
    offset += g1D;
    dataBlocks.push(blk);
    ecBlocks.push(rsComputeEcc(blk, ecLen));
  }
  for (let i = 0; i < g2B; i++) {
    const blk = dataBytes.subarray(offset, offset + g2D);
    offset += g2D;
    dataBlocks.push(blk);
    ecBlocks.push(rsComputeEcc(blk, ecLen));
  }

  const codewords = [];
  const maxDataLen = Math.max(g1D, g2D);
  for (let i = 0; i < maxDataLen; i++) {
    for (const blk of dataBlocks) if (i < blk.length) codewords.push(blk[i]);
  }
  for (let i = 0; i < ecLen; i++) {
    for (const blk of ecBlocks) codewords.push(blk[i]);
  }

  const mat = Array.from({ length: size }, () => new Uint8Array(size));
  const isFunc = Array.from({ length: size }, () => new Uint8Array(size));
  const setFunc = (r, c, dark) => {
    if (r < 0 || r >= size || c < 0 || c >= size) return;
    mat[r][c] = dark ? 1 : 0;
    isFunc[r][c] = 1;
  };

  const drawFinder = (tr, tc) => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const r = tr + dr, c = tc + dc;
        if (r < 0 || r >= size || c < 0 || c >= size) continue;
        const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        const onBorder = dr === 0 || dr === 6 || dc === 0 || dc === 6;
        const inCore = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
        setFunc(r, c, inOuter && (onBorder || inCore));
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  for (let i = 8; i < size - 8; i++) {
    setFunc(6, i, i % 2 === 0);
    setFunc(i, 6, i % 2 === 0);
  }

  for (const r of align) {
    for (const c of align) {
      if ((r === 6 && c === 6) || (r === 6 && c === size - 7) || (r === size - 7 && c === 6)) continue;
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dist = Math.max(Math.abs(dr), Math.abs(dc));
          setFunc(r + dr, c + dc, dist !== 1);
        }
      }
    }
  }

  setFunc(size - 8, 8, true);
  for (let i = 0; i < 9; i++) {
    if (i !== 6) {
      setFunc(8, i, false);
      setFunc(i, 8, false);
    }
  }
  for (let i = 0; i < 8; i++) {
    setFunc(8, size - 1 - i, false);
    if (i < 7) setFunc(size - 1 - i, 8, false);
  }

  if (ver >= 7) {
    const vbits = bchVersionInfo(ver);
    for (let i = 0; i < 18; i++) {
      const dark = ((vbits >>> i) & 1) === 1;
      const a = Math.floor(i / 3);
      const b = size - 11 + (i % 3);
      setFunc(a, b, dark);
      setFunc(b, a, dark);
    }
  }

  let bitIdx = 0;
  const totalBits = codewords.length * 8;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    const upward = ((right + 1) & 2) === 0;
    for (let vert = 0; vert < size; vert++) {
      const r = upward ? size - 1 - vert : vert;
      for (let j = 0; j < 2; j++) {
        const c = right - j;
        if (isFunc[r][c]) continue;
        let bit = 0;
        if (bitIdx < totalBits) {
          bit = (codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1;
          bitIdx++;
        }
        mat[r][c] = bit;
      }
    }
  }

  // Mask 0 ((r + c) % 2 === 0) + ECC Level H format info (0b10)
  const mask = 0;
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (!isFunc[r][c] && ((r + c) & 1) === 0) {
        mat[r][c] ^= 1;
      }
    }
  }
  const fmt = bchFormatInfo(0b10, mask);
  for (let i = 0; i <= 5; i++) setFunc(8, i, ((fmt >>> (14 - i)) & 1) === 1);
  setFunc(8, 7, ((fmt >>> 8) & 1) === 1);
  setFunc(8, 8, ((fmt >>> 7) & 1) === 1);
  setFunc(7, 8, ((fmt >>> 6) & 1) === 1);
  for (let i = 0; i <= 5; i++) setFunc(5 - i, 8, ((fmt >>> (5 - i)) & 1) === 1);
  for (let i = 0; i <= 6; i++) setFunc(size - 1 - i, 8, ((fmt >>> (14 - i)) & 1) === 1);
  for (let i = 0; i <= 7; i++) setFunc(8, size - 8 + i, ((fmt >>> (7 - i)) & 1) === 1);

  return mat;
}

function buildPfpMedallionSvg(seed, cx, cy, badgeR) {
  const s = String(seed || "challenger");
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  const accents = ["#2EE898", "#FFB23E", "#38BDF8", "#F472B6", "#A78BFA"];
  const accent = accents[Math.abs(h) % accents.length];

  // 5x5 symmetric geometric identicon inside the dark medallion
  const grid = 5;
  const inner = badgeR * 1.18;
  const cell = inner / grid;
  const startX = cx - inner / 2;
  const startY = cy - inner / 2;
  let cells = "";
  let bits = h >>> 0;
  for (let r = 0; r < grid; r++) {
    for (let c = 0; c < 3; c++) {
      bits = Math.imul(bits ^ (r * 31 + c * 17 + 0x9e3779b9), 2654435761) >>> 0;
      const on = (bits & 3) !== 0 || (r === 2 && c === 2);
      if (!on) continue;
      const fill = (bits & 4) ? accent : "#F3EFE6";
      const x1 = (startX + c * cell).toFixed(2);
      const y = (startY + r * cell).toFixed(2);
      const w = (cell * 0.86).toFixed(2);
      const rx = (cell * 0.18).toFixed(2);
      cells += `<rect x="${x1}" y="${y}" width="${w}" height="${w}" rx="${rx}" fill="${fill}"/>`;
      if (c < 2) {
        const x2 = (startX + (grid - 1 - c) * cell).toFixed(2);
        cells += `<rect x="${x2}" y="${y}" width="${w}" height="${w}" rx="${rx}" fill="${fill}"/>`;
      }
    }
  }

  const haloR = (badgeR * 1.18).toFixed(2);
  const br = badgeR.toFixed(2);
  const ringR = (badgeR * 0.94).toFixed(2);
  return `
    <rect x="${(cx - haloR).toFixed(2)}" y="${(cy - haloR).toFixed(2)}" width="${(haloR * 2).toFixed(2)}" height="${(haloR * 2).toFixed(2)}" rx="${(haloR * 0.42).toFixed(2)}" fill="#F3EFE6"/>
    <rect x="${(cx - br).toFixed(2)}" y="${(cy - br).toFixed(2)}" width="${(br * 2).toFixed(2)}" height="${(br * 2).toFixed(2)}" rx="${(br * 0.36).toFixed(2)}" fill="#0D0C0B" stroke="${accent}" stroke-opacity="0.55" stroke-width="0.35"/>
    <rect x="${(cx - ringR).toFixed(2)}" y="${(cy - ringR).toFixed(2)}" width="${(ringR * 2).toFixed(2)}" height="${(ringR * 2).toFixed(2)}" rx="${(ringR * 0.32).toFixed(2)}" fill="none" stroke="rgba(243,239,230,0.12)" stroke-width="0.22"/>
    ${cells}
  `;
}

export function renderQrSvg(text, px = 204, options = {}) {
  const mat = encodeQrMatrix(text);
  const size = mat.length;
  const quiet = 3.5;
  const dim = size + quiet * 2;
  const center = size / 2;
  const clearHalf = Math.max(2.6, size * 0.115);

  const isFinderCell = (r, c) =>
    (r < 7 && c < 7) ||
    (r < 7 && c >= size - 7) ||
    (r >= size - 7 && c < 7);

  // Render data/alignment/timing modules as crisp slightly-rounded tiles, skipping finder eyes & center medallion
  let modules = "";
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (!mat[r][c] || isFinderCell(r, c)) continue;
      if (Math.abs(r + 0.5 - center) < clearHalf && Math.abs(c + 0.5 - center) < clearHalf) continue;
      modules += `<rect x="${(c + quiet + 0.06).toFixed(2)}" y="${(r + quiet + 0.06).toFixed(2)}" width="0.88" height="0.88" rx="0.24" fill="#0D0C0B"/>`;
    }
  }

  // Render sleek rounded finder eyes
  const drawEye = (tr, tc) => {
    const x = tc + quiet;
    const y = tr + quiet;
    return `
      <rect x="${x + 0.5}" y="${y + 0.5}" width="6" height="6" rx="1.45" fill="none" stroke="#0D0C0B" stroke-width="1"/>
      <rect x="${x + 2}" y="${y + 2}" width="3" height="3" rx="0.72" fill="#0D0C0B"/>
    `;
  };
  const eyes = drawEye(0, 0) + drawEye(0, size - 7) + drawEye(size - 7, 0);

  // Center PFP medallion
  const pfpSeed = options.pfpSeed || text;
  const badgeR = Math.max(2.35, size * 0.105);
  const medallion = buildPfpMedallionSvg(pfpSeed, dim / 2, dim / 2, badgeR);

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${dim} ${dim}" width="${px}" height="${px}" role="img" aria-label="QR Code" style="display:block;border-radius:6px;background:#F3EFE6;">
    <rect width="${dim}" height="${dim}" rx="1.6" fill="#F3EFE6"/>
    ${eyes}
    ${modules}
    ${medallion}
  </svg>`;
}
