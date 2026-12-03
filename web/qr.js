(function (root) {
  "use strict";

  // Version tables for Error Correction Level L (Versions 1 to 6)
  const VERSIONS = [
    null,
    { size: 21, total: 26, dataPerBlock: 19, ecPerBlock: 7, blocks: 1, align: [] },
    { size: 25, total: 44, dataPerBlock: 34, ecPerBlock: 10, blocks: 1, align: [6, 18] },
    { size: 29, total: 70, dataPerBlock: 55, ecPerBlock: 15, blocks: 1, align: [6, 22] },
    { size: 33, total: 100, dataPerBlock: 80, ecPerBlock: 20, blocks: 1, align: [6, 26] },
    { size: 37, total: 134, dataPerBlock: 108, ecPerBlock: 26, blocks: 1, align: [6, 30] },
    { size: 41, total: 172, dataPerBlock: 68, ecPerBlock: 18, blocks: 2, align: [6, 34] },
  ];

  // GF(256) exp/log tables with primitive polynomial 0x11d
  const GF_EXP = new Uint8Array(512);
  const GF_LOG = new Uint8Array(256);
  (function initGF() {
    let x = 1;
    for (let i = 0; i < 255; i++) {
      GF_EXP[i] = x;
      GF_LOG[x] = i;
      x <<= 1;
      if (x & 0x100) x ^= 0x11d;
    }
    for (let i = 255; i < 512; i++) {
      GF_EXP[i] = GF_EXP[i - 255];
    }
  })();

  function gfMul(a, b) {
    if (a === 0 || b === 0) return 0;
    return GF_EXP[GF_LOG[a] + GF_LOG[b]];
  }

  function rsGeneratorPoly(degree) {
    let poly = [1];
    for (let i = 0; i < degree; i++) {
      const next = new Array(poly.length + 1).fill(0);
      const factor = GF_EXP[i];
      for (let j = 0; j < poly.length; j++) {
        next[j] ^= poly[j];
        next[j + 1] ^= gfMul(poly[j], factor);
      }
      poly = next;
    }
    return poly;
  }

  function rsComputeEC(data, ecCount) {
    const gen = rsGeneratorPoly(ecCount);
    const buf = new Uint8Array(data.length + ecCount);
    buf.set(data);
    for (let i = 0; i < data.length; i++) {
      const coef = buf[i];
      if (coef !== 0) {
        for (let j = 0; j < gen.length; j++) {
          buf[i + j] ^= gfMul(gen[j], coef);
        }
      }
    }
    return buf.slice(data.length);
  }

  function utf8Bytes(str) {
    if (typeof TextEncoder !== "undefined") {
      return Array.from(new TextEncoder().encode(str));
    }
    const encoded = unescape(encodeURIComponent(str));
    const out = [];
    for (let i = 0; i < encoded.length; i++) {
      out.push(encoded.charCodeAt(i));
    }
    return out;
  }

  function pickVersion(byteLen) {
    for (let v = 1; v < VERSIONS.length; v++) {
      const info = VERSIONS[v];
      const totalDataBytes = info.dataPerBlock * info.blocks;
      // 4-bit mode + 8-bit count = 12 bits overhead
      const maxPayloadBytes = Math.floor((totalDataBytes * 8 - 12) / 8);
      if (byteLen <= maxPayloadBytes) return v;
    }
    throw new Error("URL too long for QR Version 6 (" + byteLen + " bytes)");
  }

  function buildCodewords(bytes, version) {
    const info = VERSIONS[version];
    const totalData = info.dataPerBlock * info.blocks;
    const bits = [];

    function pushBits(val, count) {
      for (let i = count - 1; i >= 0; i--) {
        bits.push((val >> i) & 1);
      }
    }

    pushBits(0b0100, 4); // Byte mode
    pushBits(bytes.length, 8);
    for (let i = 0; i < bytes.length; i++) {
      pushBits(bytes[i], 8);
    }

    const maxBits = totalData * 8;
    const termLen = Math.min(4, maxBits - bits.length);
    pushBits(0, termLen);
    while (bits.length % 8 !== 0) bits.push(0);

    const dataBytes = [];
    for (let i = 0; i < bits.length; i += 8) {
      let b = 0;
      for (let k = 0; k < 8; k++) b = (b << 1) | bits[i + k];
      dataBytes.push(b);
    }

    const pads = [0xec, 0x11];
    let pIdx = 0;
    while (dataBytes.length < totalData) {
      dataBytes.push(pads[pIdx % 2]);
      pIdx++;
    }

    // Split into blocks and compute EC codewords
    const dataBlocks = [];
    const ecBlocks = [];
    for (let b = 0; b < info.blocks; b++) {
      const slice = dataBytes.slice(b * info.dataPerBlock, (b + 1) * info.dataPerBlock);
      dataBlocks.push(slice);
      ecBlocks.push(rsComputeEC(slice, info.ecPerBlock));
    }

    // Interleave data then EC codewords
    const finalBytes = [];
    for (let i = 0; i < info.dataPerBlock; i++) {
      for (let b = 0; b < info.blocks; b++) {
        finalBytes.push(dataBlocks[b][i]);
      }
    }
    for (let i = 0; i < info.ecPerBlock; i++) {
      for (let b = 0; b < info.blocks; b++) {
        finalBytes.push(ecBlocks[b][i]);
      }
    }

    return finalBytes;
  }

  function makeBlankMatrix(size) {
    const modules = [];
    const isFunc = [];
    for (let r = 0; r < size; r++) {
      modules.push(new Uint8Array(size));
      isFunc.push(new Uint8Array(size));
    }
    return { size: size, modules: modules, isFunc: isFunc };
  }

  function setFunc(grid, r, c, val) {
    if (r >= 0 && r < grid.size && c >= 0 && c < grid.size) {
      grid.modules[r][c] = val ? 1 : 0;
      grid.isFunc[r][c] = 1;
    }
  }

  function placeFinder(grid, top, left) {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const r = top + dr;
        const c = left + dc;
        if (r < 0 || r >= grid.size || c < 0 || c >= grid.size) continue;
        const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        const onBorder = dr === 0 || dr === 6 || dc === 0 || dc === 6;
        const inCenter = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
        setFunc(grid, r, c, inOuter && (onBorder || inCenter) ? 1 : 0);
      }
    }
  }

  function placeAlignment(grid, centerR, centerC) {
    for (let dr = -2; dr <= 2; dr++) {
      for (let dc = -2; dc <= 2; dc++) {
        const onOuter = Math.abs(dr) === 2 || Math.abs(dc) === 2;
        const onCenter = dr === 0 && dc === 0;
        setFunc(grid, centerR + dr, centerC + dc, onOuter || onCenter ? 1 : 0);
      }
    }
  }

  function placeFunctionPatterns(grid, version) {
    const n = grid.size;
    placeFinder(grid, 0, 0);
    placeFinder(grid, 0, n - 7);
    placeFinder(grid, n - 7, 0);

    // Timing patterns
    for (let i = 8; i < n - 8; i++) {
      const bit = i % 2 === 0 ? 1 : 0;
      setFunc(grid, 6, i, bit);
      setFunc(grid, i, 6, bit);
    }

    // Alignment pattern (for V2-V6: single bottom-right center at align[1], align[1])
    const align = VERSIONS[version].align;
    if (align.length === 2) {
      placeAlignment(grid, align[1], align[1]);
    }

    // Dark module
    setFunc(grid, 4 * version + 9, 8, 1);

    // Reserve format info cells so data placement skips them
    for (let i = 0; i <= 8; i++) {
      if (i !== 6) {
        grid.isFunc[8][i] = 1;
        grid.isFunc[i][8] = 1;
      }
    }
    for (let i = 0; i < 8; i++) {
      grid.isFunc[8][n - 1 - i] = 1;
      if (i < 7) grid.isFunc[n - 1 - i][8] = 1;
    }
  }

  function placeData(grid, codewords) {
    const n = grid.size;
    let bitIndex = 0;
    const totalBits = codewords.length * 8;
    let upward = true;

    for (let right = n - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5;
      for (let step = 0; step < n; step++) {
        const r = upward ? n - 1 - step : step;
        for (let offset = 0; offset < 2; offset++) {
          const c = right - offset;
          if (!grid.isFunc[r][c]) {
            let bit = 0;
            if (bitIndex < totalBits) {
              const byteVal = codewords[bitIndex >> 3];
              bit = (byteVal >> (7 - (bitIndex & 7))) & 1;
              bitIndex++;
            }
            grid.modules[r][c] = bit;
          }
        }
      }
      upward = !upward;
    }
  }

  function maskCondition(maskId, r, c) {
    switch (maskId) {
      case 0: return (r + c) % 2 === 0;
      case 1: return r % 2 === 0;
      case 2: return c % 3 === 0;
      case 3: return (r + c) % 3 === 0;
      case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
      case 5: return ((r * c) % 2 + (r * c) % 3) === 0;
      case 6: return (((r * c) % 2 + (r * c) % 3) % 2) === 0;
      case 7: return (((r + c) % 2 + (r * c) % 3) % 2) === 0;
      default: return false;
    }
  }

  function computeFormatBits(maskId) {
    // EC Level L = 0b01
    const data = (0b01 << 3) | maskId;
    let rem = data << 10;
    for (let i = 14; i >= 10; i--) {
      if ((rem >> i) & 1) {
        rem ^= 0x537 << (i - 10);
      }
    }
    return ((data << 10) | rem) ^ 0x5412;
  }

  function writeFormatInfo(grid, maskId) {
    const n = grid.size;
    const fmt = computeFormatBits(maskId);

    for (let i = 0; i <= 5; i++) {
      const bit = (fmt >> (14 - i)) & 1;
      grid.modules[8][i] = bit;
    }
    grid.modules[8][7] = (fmt >> 8) & 1;
    grid.modules[8][8] = (fmt >> 7) & 1;
    grid.modules[7][8] = (fmt >> 6) & 1;
    for (let i = 0; i <= 5; i++) {
      grid.modules[5 - i][8] = (fmt >> (5 - i)) & 1;
    }

    for (let i = 0; i < 7; i++) {
      grid.modules[n - 1 - i][8] = (fmt >> (14 - i)) & 1;
    }
    for (let i = 0; i < 8; i++) {
      grid.modules[8][n - 8 + i] = (fmt >> (7 - i)) & 1;
    }
  }

  function applyMask(grid, maskId) {
    for (let r = 0; r < grid.size; r++) {
      for (let c = 0; c < grid.size; c++) {
        if (!grid.isFunc[r][c] && maskCondition(maskId, r, c)) {
          grid.modules[r][c] ^= 1;
        }
      }
    }
    writeFormatInfo(grid, maskId);
  }

  function penaltyScore(grid) {
    const n = grid.size;
    let score = 0;

    // Rule 1: runs of >= 5 same color in rows/cols
    for (let r = 0; r < n; r++) {
      let runRow = 1;
      let runCol = 1;
      for (let c = 1; c < n; c++) {
        if (grid.modules[r][c] === grid.modules[r][c - 1]) runRow++;
        else {
          if (runRow >= 5) score += 3 + (runRow - 5);
          runRow = 1;
        }
        if (grid.modules[c][r] === grid.modules[c - 1][r]) runCol++;
        else {
          if (runCol >= 5) score += 3 + (runCol - 5);
          runCol = 1;
        }
      }
      if (runRow >= 5) score += 3 + (runRow - 5);
      if (runCol >= 5) score += 3 + (runCol - 5);
    }

    // Rule 2: 2x2 blocks
    for (let r = 0; r < n - 1; r++) {
      for (let c = 0; c < n - 1; c++) {
        const v = grid.modules[r][c];
        if (
          grid.modules[r][c + 1] === v &&
          grid.modules[r + 1][c] === v &&
          grid.modules[r + 1][c + 1] === v
        ) {
          score += 3;
        }
      }
    }

    // Rule 4: dark ratio balance
    let dark = 0;
    for (let r = 0; r < n; r++) {
      for (let c = 0; c < n; c++) dark += grid.modules[r][c];
    }
    const pct = (dark * 100) / (n * n);
    score += Math.floor(Math.abs(pct - 50) / 5) * 10;

    return score;
  }

  function encodeMatrix(text) {
    const bytes = utf8Bytes(String(text || ""));
    const version = pickVersion(bytes.length);
    const codewords = buildCodewords(bytes, version);
    const size = VERSIONS[version].size;

    let bestGrid = null;
    let bestScore = Infinity;

    for (let mask = 0; mask < 8; mask++) {
      const grid = makeBlankMatrix(size);
      placeFunctionPatterns(grid, version);
      placeData(grid, codewords);
      applyMask(grid, mask);
      const sc = penaltyScore(grid);
      if (sc < bestScore) {
        bestScore = sc;
        bestGrid = grid;
      }
    }

    return bestGrid.modules.map(function (row) {
      return Array.from(row);
    });
  }

  function renderCanvas(canvas, text) {
    const matrix = encodeMatrix(text);
    const n = matrix.length;
    const quiet = 3;
    const total = n + quiet * 2;
    const scale = Math.max(4, Math.floor(220 / total));
    const px = total * scale;

    canvas.width = px;
    canvas.height = px;
    const ctx = canvas.getContext("2d");
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, px, px);
    ctx.fillStyle = "#09111f";

    for (let r = 0; r < n; r++) {
      for (let c = 0; c < n; c++) {
        if (matrix[r][c]) {
          ctx.fillRect((c + quiet) * scale, (r + quiet) * scale, scale, scale);
        }
      }
    }
    return matrix;
  }

  function renderSVG(text) {
    const matrix = encodeMatrix(text);
    const n = matrix.length;
    const quiet = 3;
    const total = n + quiet * 2;
    const rects = [];
    for (let r = 0; r < n; r++) {
      for (let c = 0; c < n; c++) {
        if (matrix[r][c]) {
          rects.push('<rect x="' + (c + quiet) + '" y="' + (r + quiet) + '" width="1" height="1"/>');
        }
      }
    }
    return (
      '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' +
      total +
      " " +
      total +
      '" shape-rendering="crispEdges">' +
      '<rect width="100%" height="100%" fill="#ffffff"/>' +
      '<g fill="#09111f">' +
      rects.join("") +
      "</g></svg>"
    );
  }

  root.LocalQR = {
    encodeMatrix: encodeMatrix,
    computeFormatBits: computeFormatBits,
    renderCanvas: renderCanvas,
    renderSVG: renderSVG,
  };
})(window);
