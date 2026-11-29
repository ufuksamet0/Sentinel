export default async function Page() {
  const base = process.env.NEXT_PUBLIC_API || 'http://localhost:8090';
  let health: any = null;
  try { const r = await fetch(`${base}/healthz`, { cache: 'no-store' }); health = await r.json(); } catch { health = { error: 'api offline — start services/api on :8090' }; }
  return (<main><h1>Sentinel — SOC overview</h1><p>Defensive ops for authorized assets. Alerts need approval before containment.</p><pre>{JSON.stringify(health, null, 2)}</pre></main>);
}
