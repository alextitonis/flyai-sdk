import "./globals.css";

export const metadata = {
  title: "fly.ai test wallet: Robinhood Chain",
  description: "A wallet in your browser for Robinhood Chain: holdings, NFTs, send, swap, and fly.ai's post-quantum Quantum Vault. Built on flyai-agent-log.",
};

export default function RootLayout({ children }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
