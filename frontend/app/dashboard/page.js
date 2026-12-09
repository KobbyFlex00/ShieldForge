'use client';

import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { api, getUser, logout, restoreSession } from '../../lib/api';

const STATUS_STYLE = { VERIFIED: 'text-ok', LAB_MODE: 'text-low', UNVERIFIED: 'text-medium' };

export default function Dashboard() {
  const router = useRouter();
  const [user, setUser] = useState(null);
  const [projects, setProjects] = useState([]);
  const [error, setError] = useState('');

  useEffect(() => {
    (async () => {
      if (!(await restoreSession())) return router.replace('/login');
      setUser(getUser());
      try {
        const data = await api('/projects/');
        setProjects(data.results ?? data);
      } catch (err) {
        setError(err.message);
      }
    })();
  }, [router]);

  if (!user) return <main className="p-8 text-info">Loading…</main>;

  return (
    <main className="max-w-4xl mx-auto p-8 space-y-6">
      <header className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-semibold">ShieldForge</h1>
          <p className="text-sm text-info">{user.full_name} · {user.role}</p>
        </div>
        <button onClick={async () => { await logout(); router.replace('/login'); }}
          className="rounded border border-slate-600 px-3 py-1 text-sm">Sign out</button>
      </header>
      {error && <p role="alert" className="text-critical">{error}</p>}
      <section className="bg-surface rounded-xl p-6">
        <h2 className="font-medium mb-3">Projects</h2>
        {projects.length === 0 ? (
          <p className="text-sm text-info">No projects yet. Project registration and scans arrive in the next phase.</p>
        ) : (
          <ul className="divide-y divide-slate-700">
            {projects.map((p) => (
              <li key={p.id} className="py-2 flex justify-between text-sm">
                <span>{p.name} <span className="text-info">{p.target_url}</span></span>
                <span className={STATUS_STYLE[p.verification_status]}>{p.verification_status}</span>
              </li>
            ))}
          </ul>
        )}
      </section>
    </main>
  );
}
