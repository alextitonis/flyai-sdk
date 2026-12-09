import "./globals.css";

export const metadata = {
  title: "fly.ai Quantum Account: Robinhood Chain",
  description: "A post-quantum wallet on Robinhood Chain: your own Quantum Account holds ETH, tokens and NFTs, and every transaction needs your key AND a one-time post-quantum signature. Built on flyai-agent-log.",
};

export default function RootLayout({ children }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
