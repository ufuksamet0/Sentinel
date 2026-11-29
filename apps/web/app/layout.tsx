"use client";
export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (<html lang="en"><body style={{ fontFamily: 'Inter,system-ui', margin: 0, background: '#F8FAFC', color: '#0F172A' }}>
    <a href="#main">Skip to content</a>
    <nav aria-label="Primary" style={{ padding: 12, borderBottom: '1px solid #E2E8F0', display: 'flex', gap: 16 }}>
      <b>Sentinel</b><a href="/">Overview</a><a href="/events">Events</a><a href="/rules">Rules</a><a href="/incidents">Incidents</a><a href="/findings">Findings</a>
    </nav><div id="main" style={{ padding: 24, maxWidth: 960 }}>{children}</div>
  </body></html>);
}
