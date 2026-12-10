'use client';

import Link from 'next/link';
import { useEffect, useState } from 'react';
import { useUser } from '../../../components/AppShell';
import ScanHistory from '../../../components/ScanHistory';
import ScoreTrend from '../../../components/ScoreTrend';
import { ButtonLink, Card, ErrorBox, Loading, ScoreBadge, SeverityCounts, formatDate } from '../../../components/ui';
import { api, canWrite } from '../../../lib/api';

// Screen 1: Executive Security Dashboard.
function posture(score) {
  if (score === null || score === undefined) return 'No score yet';
  return score >= 90 ? 'Strong' : score >= 70 ? 'Fair' : score >= 40 ? 'Weak' : 'Critical';
}

function Kpi({ label, value, sub, tone = 'text-slate-100' }) {
  return (
    <div className="rounded-xl border border-slate-700/60 bg-surface p-5">
      <p className="text-xs uppercase tracking-wide text-info">{label}</p>
      <p className={`mt-2 text-3xl font-semibold tabular-nums ${tone}`}>{value}</p>
      {sub && <p className="mt-1 text-xs text-info">{sub}</p>}
    </div>
  );
}

export default function Dashboard() {
  const user = useUser();
  const [d, setD] = useState(null);
  const [error, setError] = useState('');

  useEffect(() => { api('/dashboard/summary/').then(setD).catch((e) => setError(e.message)); }, []);

  // Scanned projects first, worst score first; never-scanned ones after, by name.
  const ranked = d ? [...d.projects].sort((a, b) => (a.score === null) - (b.score === null) || (a.score ?? 0) - (b.score ?? 0)) : [];

  const scoreTone = d?.security_score == null ? 'text-info' : d.security_score >= 90 ? 'text-ok'
    : d.security_score >= 70 ? 'text-low' : d.security_score >= 40 ? 'text-medium' : 'text-critical';

  return (
    <>
      <div className="flex items-end justify-between">
        <div>
          <h1 className="text-2xl font-semibold">Dashboard</h1>
          <p className="text-sm text-info">Welcome back, {user.full_name}.{user.role === 'DEVELOPER' && ' Showing your projects.'}</p>
        </div>
        {canWrite(user) && <ButtonLink href="/scans/new">New scan</ButtonLink>}
      </div>

      <ErrorBox error={error} />
      {!d && !error && <Loading />}
      {d && (
        <>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <Kpi label="Security score" value={d.security_score ?? '—'} tone={scoreTone}
              sub={`${posture(d.security_score)}${d.scanned_assets > 1 ? ` · average of ${d.scanned_assets} projects` : ''}`} />
            <Kpi label="Active critical flaws" value={d.active_critical} tone={d.active_critical ? 'text-critical' : 'text-ok'}
              sub={`${d.active_by_severity.HIGH} high · ${d.active_by_severity.MEDIUM} medium still open`} />
            <Kpi label="Verified fixes" value={d.verified_fixes} tone={d.verified_fixes ? 'text-ok' : 'text-slate-100'}
              sub="Confirmed by a re-scan" />
            <Kpi label="Scanned assets" value={d.scanned_assets} sub={`of ${d.total_projects} project${d.total_projects === 1 ? '' : 's'}`} />
          </div>

          <Card title="Security score per project, last 90 days">
            <ScoreTrend points={d.trend} projects={d.projects} />
          </Card>

          {d.projects.length > 0 && (
            <Card title="Projects, lowest score first" actions={<ButtonLink variant="secondary" href="/projects">All projects</ButtonLink>}>
              <table className="w-full text-sm">
                <thead className="text-left text-xs uppercase text-info">
                  <tr><th className="pb-2">Project</th><th className="pb-2">Score</th><th className="pb-2">Open issues</th><th className="pb-2">Last full scan</th></tr>
                </thead>
                <tbody className="divide-y divide-slate-700/60">
                  {ranked.slice(0, 8).map((p) => (
                    <tr key={p.id}>
                      <td className="py-2.5"><Link href={`/projects/${p.id}`} className="font-medium hover:text-accent">{p.name}</Link></td>
                      <td><ScoreBadge score={p.score} /></td>
                      <td>{p.scan_id ? <SeverityCounts counts={p.active} /> : <span className="text-info">—</span>}</td>
                      <td className="text-slate-300">{p.scan_id ? <Link href={`/scans/${p.scan_id}`} className="hover:text-accent">{formatDate(p.completed_at)}</Link> : 'Never'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {ranked.length > 8 && <p className="mt-3 text-xs text-info">Showing 8 of {ranked.length}. See all projects for the rest.</p>}
            </Card>
          )}
        </>
      )}

      <Card title="Recent scan activity" actions={<ButtonLink variant="secondary" href="/scans">All scans</ButtonLink>}>
        <ScanHistory limit={10} />
      </Card>
    </>
  );
}
