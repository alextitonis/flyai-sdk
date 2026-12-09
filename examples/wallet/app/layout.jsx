import "./globals.css";

export const metadata = {
  title: "fly.ai Quantum Vault wallet: Robinhood Chain",
  description: "A wallet that is a Quantum Vault: everything you hold on Robinhood Chain sits behind your key AND a post-quantum one-time signature. Built on flyai-agent-log.",
};

export default function RootLayout({ children }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
