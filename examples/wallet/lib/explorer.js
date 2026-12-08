// Robinhood Chain's Blockscout: which tokens and NFTs a wallet holds, and its transactions. Balances shown in the app
// are read again from the chain; the explorer only says what to look for.
export const EXPLORER = "https://robinhoodchain.blockscout.com";
const api = async (path) => {
  const r = await fetch(EXPLORER + "/api/v2" + path);
  if (!r.ok) throw new Error("explorer " + r.status);
  return r.json();
};
const ipfs = (u) => (u && u.startsWith("ipfs://") ? "https://ipfs.io/ipfs/" + u.slice(7) : u);

export async function tokens(address) {
  const j = await api(`/addresses/${address}/tokens?type=ERC-20`);
  return (j.items || []).map((i) => ({ address: i.token.address_hash || i.token.address, symbol: i.token.symbol || "?",
    name: i.token.name || "", decimals: Number(i.token.decimals || 18), icon: i.token.icon_url || null }));
}
export async function nfts(address) {
  const j = await api(`/addresses/${address}/nft?type=ERC-721,ERC-1155`);
  return (j.items || []).map((i) => ({ collection: i.token.address_hash || i.token.address, name: i.token.name || "NFT",
    id: i.id, standard: i.token_type, amount: i.value || "1", image: ipfs(i.image_url || (i.metadata && i.metadata.image)) || null,
    title: (i.metadata && i.metadata.name) || null }));
}
export async function activity(address) {
  const j = await api(`/addresses/${address}/transactions`);
  return (j.items || []).slice(0, 25).map((t) => ({ hash: t.hash, method: t.method || (t.value !== "0" ? "transfer" : "call"),
    ok: t.status === "ok", time: t.timestamp, out: (t.from && t.from.hash || "").toLowerCase() === address.toLowerCase(),
    other: (t.to && (t.to.name || t.to.hash)) || "", value: t.value }));
}
export const txLink = (h) => `${EXPLORER}/tx/${h}`;
export const addressLink = (a) => `${EXPLORER}/address/${a}`;
