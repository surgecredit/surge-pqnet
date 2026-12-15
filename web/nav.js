// Shared header and footer for every surge-pqnet page. Edit the links here once.
const SITE = {
  name: "Surge Quantum Vault",
  tag: "test chain",
  links: [
    ["/quantum.html", "How it works"],
    ["/vault.html", "Vault playground"],
    ["/mempool/signet/", "Block explorer"],
    ["/#/faucet", "Faucet"],
  ],
  footer: `Experiment on our own test chain, not Bitcoin mainnet or the public signet. P2MR (BIP 360), SHRINCS, the bk
    curves and Tripwire are draft proposals; P-521 in tapscript is our own encoding. Test coins have no value. Live Surge
    credit lines are not affected. Node: an rbitcoin fork.`,
};
(function () {
  const here = location.pathname + (location.hash.startsWith("#/faucet") ? "#/faucet" : "");
  const links = SITE.links.map(([href, label]) => {
    const on = href === here || (href === "/" && here === "/index.html") ? " on" : "";
    return `<a class="${on.trim()}" href="${href}">${label}</a>`;
  }).join("");
  document.body.insertAdjacentHTML("afterbegin", `<header class="top"><div class="top-in">
    <a class="brand" href="/"><span class="dot"></span>${SITE.name}</a><span class="tag">${SITE.tag}</span>
    <nav class="nav">${links}</nav>
    <form class="search" onsubmit="return navSearch(event)"><input id="navq" aria-label="Search" placeholder="Block, txid or address"></form>
    <span class="live" title="Latest block on the test chain"><i></i><span id="tipnow">…</span></span>
  </div></header>`);
  document.body.insertAdjacentHTML("beforeend", `<div class="foot">${SITE.footer}</div>`);
  async function tip() {
    try { const h = await (await fetch("/api/blocks/tip/height")).text(); document.getElementById("tipnow").textContent = "block " + Number(h).toLocaleString(); } catch (_) {}
  }
  tip(); setInterval(tip, 15000);
})();
function navSearch(e) {
  e.preventDefault(); const q = document.getElementById("navq").value.trim(); if (!q) return false;
  const to = /^\d+$/.test(q) ? "block/" + q : /^tb1/i.test(q) ? "address/" + q : /^0{6,}/.test(q) ? "block/" + q : "tx/" + q;
  location.href = "/#/" + to; return false;
}
