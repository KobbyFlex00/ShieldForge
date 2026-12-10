import { Inter, JetBrains_Mono } from 'next/font/google';
import './globals.css';

// Doc 04: Inter for UI, JetBrains Mono for HTTP headers and code. Self-hosted by next/font at build time.
const inter = Inter({ subsets: ['latin'], variable: '--font-inter', display: 'swap' });
const mono = JetBrains_Mono({ subsets: ['latin'], variable: '--font-mono', display: 'swap' });

export const metadata = { title: 'ShieldForge', description: 'Unified web application security platform' };

export default function RootLayout({ children }) {
  return (
    <html lang="en" className={`${inter.variable} ${mono.variable}`}>
      <body className="font-sans">{children}</body>
    </html>
  );
}
