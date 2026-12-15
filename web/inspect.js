// Vault inspector: draws a P2MR vault's script tree from its three leaf scripts,
// recomputes every hash in the browser and checks the root against the chain.
// Used by the explorer (reference vault, tx pages) and the playground.
// Plain JS on purpose: the site is served over HTTP, where crypto.subtle is absent.

/* ---------- SHA-256 and the BIP 341 / BIP 360 tagged hashes ---------- */
const PQ_K = new Uint32Array([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
function sha256(msg) {
  const len = msg.length, padded = new Uint8Array(((len + 9 + 63) >> 6) << 6);
  padded.set(msg); padded[len] = 0x80;
  const dv = new DataView(padded.buffer); dv.setUint32(padded.length - 4, len * 8); dv.setUint32(padded.length - 8, Math.floor(len / 0x20000000));
  const H = new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]), W = new Uint32Array(64);
  const r = (x, n) => (x >>> n) | (x << (32 - n));
  for (let o = 0; o < padded.length; o += 64) {
    for (let i = 0; i < 16; i++) W[i] = dv.getUint32(o + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = r(W[i-15], 7) ^ r(W[i-15], 18) ^ (W[i-15] >>> 3), s1 = r(W[i-2], 17) ^ r(W[i-2], 19) ^ (W[i-2] >>> 10);
      W[i] = (W[i-16] + s0 + W[i-7] + s1) | 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const t1 = (h + (r(e, 6) ^ r(e, 11) ^ r(e, 25)) + ((e & f) ^ (~e & g)) + PQ_K[i] + W[i]) | 0;
      const t2 = ((r(a, 2) ^ r(a, 13) ^ r(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    H[0] += a; H[1] += b; H[2] += c; H[3] += d; H[4] += e; H[5] += f; H[6] += g; H[7] += h;
  }
  const out = new Uint8Array(32), ov = new DataView(out.buffer); H.forEach((v, i) => ov.setUint32(i * 4, v)); return out;
}
const pqHex = b => Array.from(b, x => x.toString(16).padStart(2, "0")).join("");
const pqBytes = h => new Uint8Array((h.match(/../g) || []).map(x => parseInt(x, 16)));
const pqCat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const pqTag = {};
function taggedHash(tag, data) { const t = pqTag[tag] ||= sha256(new TextEncoder().encode(tag)); return sha256(pqCat(t, t, data)); }
function compactSize(n) { return n < 0xfd ? new Uint8Array([n]) : new Uint8Array([0xfd, n & 0xff, n >> 8]); }
const leafHash = scriptHex => { const s = pqBytes(scriptHex); return pqHex(taggedHash("TapLeaf", pqCat(new Uint8Array([0xc0]), compactSize(s.length), s))); };
const branchHash = (a, b) => pqHex(taggedHash("TapBranch", a < b ? pqBytes(a + b) : pqBytes(b + a)));

/* ---------- the vault tree ---------- */
// Three leaves, paired left to right with the odd one carried up: ((repay, liq), exit).
// Every leaf needs a SHRINCS signature; repay and liq also need the TSN's classical key.
const PQ_LEAF = {
  repay: {title: "Repay", who: "the user's SHRINCS key + the TSN's {C} key + 3 of 4 TSN SHRINCS keys", when: "Any time the user and the TSN agree: repay, withdraw, borrow more.",
    plain: "The normal path. The user signs with a SHRINCS key. The TSN signs twice: once with its threshold {C} key (cb-mpc, the parties sign together) and once per party with each party's own SHRINCS key. Neither side moves the coins alone, and no path takes a classical signature on its own."},
  liq: {title: "Liquidate", who: "the TSN's {C} key + 3 of 4 TSN SHRINCS keys", when: "After the auction on Base settles.",
    plain: "The TSN alone, as today, but it needs both halves: its {C} threshold signature and 3 of its 4 parties' SHRINCS signatures. Someone who breaks the {C} key with a quantum computer still cannot sweep the vault: the SHRINCS half stops them."},
  exit: {title: "Exit", who: "the user's SHRINCS key", when: "Once the coin is old enough (relative timelock).",
    plain: "The user's way out if the TSN disappears. Post-quantum only. It sits one level from the root, so it has the shortest proof."},
};
const PQ_ORDER = ["repay", "liq", "exit"];
const PQ_CURVE = {64: "bk511", 66: "P-521", 32: "secp256k1"};
// The TSN's classical key in a leaf: its push length names the curve.
function pqCurveOf(hex) {
  const b = pqBytes(hex); let i = 0;
  while (i < b.length) { const op = b[i++]; if (op >= 1 && op <= 75) { if (PQ_CURVE[op] && b[i + op] === 0xad) return PQ_CURVE[op]; i += op; } }
  return null;
}
const pqWho = (who, curve) => who.replace(/\{C\}/g, curve || "classical");

function buildPQVault(scripts /* {name: hex} */) {
  const L = Object.fromEntries(PQ_ORDER.map(n => [n, leafHash(scripts[n])]));
  const loan = branchHash(L.repay, L.liq), root = branchHash(loan, L.exit);
  const hashes = {...L, loan, root};
  const parent = {repay: "loan", liq: "loan", loan: "root", exit: "root"};
  const sib = {repay: "liq", liq: "repay", loan: "exit", exit: "loan"};
  const path = n => { const p = []; for (let x = n; x !== "root"; x = parent[x]) p.push(sib[x]); return p; };
  return {scripts, hashes, path, parent, spk: "5220" + root, curve: pqCurveOf(scripts.liq)};
}

// Folds a revealed leaf and its control block up to a root (what the node does).
function rootFromControlBlock(scriptHex, cbHex) {
  let h = leafHash(scriptHex); const steps = [];
  for (let i = 2; i + 64 <= cbHex.length; i += 64) { const s = cbHex.slice(i, i + 64); steps.push({sibling: s, from: h}); h = branchHash(h, s); steps[steps.length - 1].to = h; }
  return {root: h, steps, leaf: leafHash(scriptHex)};
}

/* ---------- scripts, one opcode per line ---------- */
const PQ_OPS = {0x75:"OP_DROP",0x9c:"OP_NUMEQUAL",0x9d:"OP_NUMEQUALVERIFY",0xac:"OP_CHECKSIG",0xad:"OP_CHECKSIGVERIFY",0xb2:"OP_CHECKSEQUENCEVERIFY",
  0xd2:"OP_CHECKSHRINCS",0xd3:"OP_CHECKSHRINCSVERIFY",0xd4:"OP_CHECKSHRINCSADD"};
// Pushes, decoded: a 48-byte key is SHRINCS; 64 is bk511, 66 is P-521, 32 is secp256k1 when
// OP_CHECKSIG(VERIFY) follows. The first SHRINCS key in repay and exit is the user's; the
// four that follow a classical key are the TSN parties'.
function scriptLines(hex) {
  const b = pqBytes(hex), lines = []; let i = 0, party = 0, sawTsn = false;
  while (i < b.length) {
    const op = b[i++]; let n = -1;
    if (op >= 1 && op <= 75) n = op; else if (op === 0x4c) n = b[i++]; else if (op === 0x4d) { n = b[i] | b[i + 1] << 8; i += 2; }
    if (n >= 0) {
      const d = pqHex(b.slice(i, i + n)), next = b[i + n]; i += n;
      if (n === 48) lines.push({op: "OP_PUSHBYTES_48", c: "op-shr", data: d, role: sawTsn ? `TSN party ${++party}` : "user",
        note: sawTsn ? `SHRINCS key of TSN party ${party} (48 bytes, held by that party alone)` : "the user's SHRINCS key (48 bytes)"});
      else if (PQ_CURVE[n] && (next === 0xac || next === 0xad)) { sawTsn = true;
        lines.push({op: `OP_PUSHBYTES_${n}`, c: "op-sch", data: d, role: `TSN ${PQ_CURVE[n]}`, note: `TSN ${PQ_CURVE[n]} key (${n} bytes), one key held as shares by the cb-mpc parties`}); }
      else { const v = parseInt(d.match(/../g).reverse().join(""), 16); lines.push({op: `OP_PUSHBYTES_${n}`, c: "op-d", data: d, note: `${v.toLocaleString()} blocks`}); }
      continue;
    }
    if (op >= 0x51 && op <= 0x60) { lines.push({op: "OP_" + (op - 0x50), c: "op-d", note: null, num: op - 0x50}); continue; }
    const name = PQ_OPS[op] || "0x" + op.toString(16);
    const prev = lines[lines.length - 1], k = prev && prev.num;
    const note = {
      OP_CHECKSHRINCS: "verify a SHRINCS (hash-based) signature; an empty one counts 0",
      OP_CHECKSHRINCSADD: "verify the next SHRINCS signature and add it to the count",
      OP_CHECKSHRINCSVERIFY: "verify a SHRINCS (hash-based) signature, or the spend fails",
      OP_NUMEQUALVERIFY: `exactly ${k} valid signatures so far, or the spend fails`,
      OP_NUMEQUAL: `succeed only with exactly ${k} valid SHRINCS signatures`,
      OP_CHECKSIG: "verify a Schnorr signature; the key's length picks the curve",
      OP_CHECKSIGVERIFY: "verify the classical Schnorr signature (curve from the key's length), or the spend fails",
      OP_CHECKSEQUENCEVERIFY: "fail unless this coin is at least that many blocks old (BIP 68)",
      OP_DROP: "discard the block count",
    }[name] || null;
    if (name === "OP_CHECKSEQUENCEVERIFY" && prev && prev.num) prev.note = `${prev.num} blocks`;
    lines.push({op: name, c: op >= 0xd2 && op <= 0xd4 ? "op-shr" : "op-k", note});
  }
  return lines;
}
// The key each witness item answers. The script checks the top item first, and the top
// item is the last one in the witness, so the roles are the keys in reverse order.
function witnessRoles(hex) { return scriptLines(hex).filter(l => l.role).map(l => l.role).reverse(); }
// Which leaf a script is, from what it contains.
function leafKind(hex) {
  const ls = scriptLines(hex), shr = ls.filter(l => l.op === "OP_PUSHBYTES_48").length, tsn = ls.find(l => l.c === "op-sch");
  const csv = ls.some(l => l.op === "OP_CHECKSEQUENCEVERIFY"), curve = tsn ? tsn.role.slice(4) : null;
  if (csv && shr === 1 && !tsn) return ["exit", "Exit after the timelock", "the user's SHRINCS key"];
  if (tsn && shr === 5) return ["repay", "Repay", `the user's SHRINCS key + TSN ${curve} key + 3 of 4 TSN SHRINCS keys`];
  if (tsn && shr === 4) return ["liq", "Liquidate", `TSN ${curve} key + 3 of 4 TSN SHRINCS keys`];
  return ["", "Script path", `${shr} SHRINCS key${shr === 1 ? "" : "s"}${tsn ? ` + ${curve} key` : ""}`];
}
function scriptView(hex) {
  return `<div class="sv">` + scriptLines(hex).map(l => `<div class="sv-l"><span class="${l.c}">${l.op}</span>` +
    (l.data ? ` <span class="sv-d" title="${l.data}">${l.data.length > 24 ? l.data.slice(0, 12) + "…" + l.data.slice(-8) : l.data}</span>` : "") +
    (l.note ? `<span class="sv-n">// ${pqEsc(l.note)}</span>` : "") + `</div>`).join("") + `</div>`;
}
const pqEsc = s => String(s).replace(/[&<>"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"})[c]);
const pqShort = h => h.slice(0, 10) + "…" + h.slice(-6);

/* ---------- the inspector ---------- */
// opts: {address, onchainSpk, used (leaf the vault was spent through), title}
function mountInspector(el, vault, opts = {}) {
  const pos = {root: [300, 36], loan: [180, 130], exit: [430, 130], repay: [95, 230], liq: [265, 230]};
  const label = {root: "Address = Merkle root", loan: "Credit-line branch"};
  const edges = [["root", "loan"], ["root", "exit"], ["loan", "repay"], ["loan", "liq"]];
  const verified = opts.onchainSpk ? opts.onchainSpk === vault.spk : null, C = vault.curve;
  let sel = opts.used || "root";

  function svg() {
    const leafSel = PQ_LEAF[sel] ? sel : null, path = leafSel ? vault.path(leafSel) : [];
    const ancestors = new Set(); if (leafSel) for (let x = leafSel; x !== "root"; x = vault.parent[x]) ancestors.add(vault.parent[x]);
    const e = edges.map(([a, b]) => { const [x1, y1] = pos[a], [x2, y2] = pos[b], my = (y1 + y2) / 2, on = leafSel && ancestors.has(a) && (ancestors.has(b) || b === leafSel);
      return `<path d="M${x1},${y1 + 14} C${x1},${my} ${x2},${my} ${x2},${y2 - 14}" fill="none" stroke="${on ? "#fe7b17" : "#d9d3cc"}" stroke-width="${on ? 2.5 : 1.5}"/>`; }).join("");
    const n = Object.keys(pos).map(k => {
      const [x, y] = pos[k], leaf = PQ_LEAF[k], t = leaf ? leaf.title : label[k], w = Math.max(t.length * 6.6 + 24, 76);
      const fill = k === "root" ? "#141b34" : leaf ? (k === "exit" ? "#fe7b17" : "#c2541a") : "#4a5168";
      const dim = leafSel && k !== leafSel && !path.includes(k) && !ancestors.has(k), hashOnly = leafSel && path.includes(k);
      const used = opts.used === k ? `<text x="${x}" y="${y - 20}" text-anchor="middle" font-size="10" fill="#15803d" font-weight="600">spent through this leaf</text>` : "";
      return `<g data-k="${k}" style="cursor:pointer;opacity:${dim ? .28 : 1}">${used}
        <rect x="${x - w / 2}" y="${y - 14}" width="${w}" height="28" rx="14" fill="${hashOnly ? "#fff" : fill}" stroke="${sel === k ? "#141b34" : hashOnly ? fill : "none"}" stroke-width="2" ${hashOnly ? `stroke-dasharray="4 3"` : ""}/>
        <text x="${x}" y="${y + 4}" text-anchor="middle" font-size="12" font-weight="600" fill="${hashOnly ? fill : "#fff"}" style="pointer-events:none">${t}</text>
        ${k === "root" ? "" : `<text x="${x}" y="${y + 28}" text-anchor="middle" font-size="10" fill="#8a8a8a" style="pointer-events:none">${hashOnly ? "hash only" : vault.hashes[k].slice(0, 8) + "…"}</text>`}</g>`;
    }).join("");
    return `<svg viewBox="0 0 560 270" class="insp-svg">${e}${n}</svg>`;
  }

  function panel() {
    const k = sel, leaf = PQ_LEAF[k];
    if (k === "root") return `<p class="insp-cat">Output</p><h3>The address is the Merkle root</h3>
      <p>A P2MR output is <code>OP_2 &lt;32-byte root&gt;</code> and nothing else. There is no internal key and no tweak, so there is no key path and no curve point on chain while the coins sit there. The only way to spend is to reveal one leaf and prove it is under this root.</p>
      <table class="kv">${opts.address ? `<tr><td>Address</td><td class="mono"><a href="/mempool/signet/address/${pqEsc(opts.address)}">${pqEsc(opts.address)}</a></td></tr>` : ""}
      <tr><td>scriptPubKey</td><td class="mono">${vault.spk}</td></tr>
      ${C ? `<tr><td>Classical curve</td><td>${C}, for the TSN's threshold key</td></tr>` : ""}
      <tr><td>No hidden way out</td><td>${verified === null ? "checked once the vault is on chain" : verified ? `<span class="ok">Checked in your browser.</span> The vault address is built from exactly these ${PQ_ORDER.length} scripts, and it matches the coins on chain. There is no other way to spend them, so no backdoor and no classical-only path.` : `<span class="bad">The scripts shown do not match the vault on chain.</span>`}</td></tr></table>`;
    if (!leaf) return `<p class="insp-cat">Branch</p><h3>${label[k]}</h3><p>An inner node: the hash of its two children, smaller first (TapBranch). A spend through either side shows this node only as a hash.</p>
        <table class="kv"><tr><td>Hash</td><td class="mono">${vault.hashes[k]}</td></tr>${["repay", "liq"].map(c => `<tr><td>${PQ_LEAF[c].title}</td><td class="mono">${vault.hashes[c]}</td></tr>`).join("")}</table>`;
    const p = vault.path(k), cb = "c1" + p.map(s => vault.hashes[s]).join(""), bytes = vault.scripts[k].length / 2;
    return `<p class="insp-cat">Leaf · depth ${p.length}</p><h3>${leaf.title}</h3><p>${pqWho(leaf.plain, C)}</p>
      <table class="kv"><tr><td>Who signs</td><td>${pqWho(leaf.who, C)}</td></tr><tr><td>When</td><td>${leaf.when}</td></tr>
      <tr><td>Leaf hash</td><td class="mono">${vault.hashes[k]}</td></tr>
      <tr><td>Spend reveals</td><td>this ${bytes.toLocaleString()}-byte script + a ${1 + 32 * p.length}-byte control block: <span class="mono">c1</span> then the hashes of ${p.map(s => `<span title="${vault.hashes[s]}">${s in PQ_LEAF ? PQ_LEAF[s].title : label[s]}</span>`).join(", ")}</td></tr></table>
      <details style="margin-top:4px"><summary class="muted" style="cursor:pointer">Control block hex</summary><p class="mono" style="font-size:12px;word-break:break-all">${cb}</p></details>`;
  }

  el.innerHTML = `<div class="insp">
    <div class="insp-top"><div><h2 style="margin:0">${pqEsc(opts.title || "Inside the vault")}</h2><p class="muted" style="margin:4px 0 0;font-size:14px">Tap any node. Pick a leaf to see exactly what a spend through it puts on chain.</p></div>
      <div class="row" style="gap:10px;font-size:12px"><span><i class="kdot" style="background:#fe7b17"></i>SHRINCS only</span><span><i class="kdot" style="background:#c2541a"></i>SHRINCS + classical</span></div></div>
    <div class="insp-body"><div class="insp-tree"></div><div class="insp-panel"></div></div><div class="insp-script"></div>
    <details class="insp-cmp"><summary>How this differs from the Taproot vault on mainnet</summary>${compareHtml()}</details></div>`;
  const draw = () => { el.querySelector(".insp-tree").innerHTML = svg(); el.querySelector(".insp-panel").innerHTML = panel();
    el.querySelector(".insp-script").innerHTML = PQ_LEAF[sel] ? `<p class="insp-cat" style="margin:14px 0 6px">Leaf script, ${(vault.scripts[sel].length / 2).toLocaleString()} bytes, one opcode per line</p>${scriptView(vault.scripts[sel])}` : "";
    el.querySelectorAll("g[data-k]").forEach(g => g.onclick = () => { sel = g.dataset.k; draw(); }); };
  draw();
}

function compareHtml() {
  return `<div class="cmp"><div><h4>Taproot vault (P2TR, live today)</h4>
    <svg viewBox="0 0 300 150" class="cmp-svg"><rect x="90" y="6" width="120" height="26" rx="13" fill="#1d4ed8"/><text x="150" y="23" text-anchor="middle" fill="#fff" font-size="11" font-weight="600">Output key Q</text>
    <path d="M130 32 C130 50 70 50 70 66 M170 32 C170 50 230 50 230 66" stroke="#d9d3cc" stroke-width="1.5" fill="none"/>
    <rect x="20" y="66" width="100" height="26" rx="13" fill="#4a5168"/><text x="70" y="83" text-anchor="middle" fill="#fff" font-size="11">NUMS key</text>
    <rect x="180" y="66" width="100" height="26" rx="13" fill="#4a5168"/><text x="230" y="83" text-anchor="middle" fill="#fff" font-size="11">Merkle root</text>
    <text x="230" y="112" text-anchor="middle" font-size="10" fill="#8a8a8a">repay · liquidate · exit</text>
    <text x="150" y="140" text-anchor="middle" font-size="10" fill="#b42318">Q is a curve point, visible on chain</text></svg>
    <p>Q = NUMS + t·G. Nobody knows NUMS's private key, so the key path is closed today. A quantum computer that can take discrete logs would not need it: it computes Q's private key directly and spends by key path, skipping every script rule. The liquidation leaf is one secp256k1 key alone, so breaking that key would be enough too.</p></div>
    <div><h4>P2MR vault (this chain)</h4>
    <svg viewBox="0 0 300 150" class="cmp-svg"><rect x="80" y="6" width="140" height="26" rx="13" fill="#141b34"/><text x="150" y="23" text-anchor="middle" fill="#fff" font-size="11" font-weight="600">Merkle root = address</text>
    <path d="M150 32 L150 66" stroke="#d9d3cc" stroke-width="1.5"/>
    <rect x="30" y="66" width="240" height="26" rx="13" fill="#fe7b17"/><text x="150" y="83" text-anchor="middle" fill="#fff" font-size="11">3 leaves, SHRINCS on every one</text>
    <text x="150" y="140" text-anchor="middle" font-size="10" fill="#15803d">only hashes on chain, no key path</text></svg>
    <p>No output key to attack, and every leaf needs a SHRINCS signature. The TSN's classical key (bk511 or P-521) is required next to its SHRINCS keys, never instead of them, so breaking it gains nothing alone.</p></div></div>
    <table class="kv" style="margin-top:6px"><tr><td></td><td><b>P2TR today</b></td><td><b>P2MR here</b></td></tr>
    <tr><td>Witness version</td><td>v1, <span class="mono">bc1p</span></td><td>v2, <span class="mono">tb1z</span> (<span class="mono">bc1z</span> on mainnet)</td></tr>
    <tr><td>Key path</td><td>exists, closed by NUMS</td><td>does not exist</td></tr>
    <tr><td>Control block</td><td>33 + 32·depth bytes (carries the internal key)</td><td>1 + 32·depth bytes</td></tr>
    <tr><td>Leaf version, hashing</td><td colspan="2">same: 0xc0, TapLeaf and TapBranch tagged hashes, BIP 342 script rules</td></tr>
    <tr><td>Signature opcodes</td><td>OP_CHECKSIG, OP_CHECKSIGADD (secp256k1)</td><td>those, with bk511 and P-521 keys picked by length (draft), plus OP_CHECKSHRINCS / ADD / VERIFY (draft)</td></tr></table>`;
}
