'use client';

import Link from 'next/link';
import { useEffect, useState } from 'react';
import { api, listOf } from '../lib/api';
import { Badge, ErrorBox, Loading, ScanStatusBadge, ScoreBadge, SeverityCounts, formatDate } from './ui';

const ACTIVE = ['QUEUED', 'RUNNING'];

// Screen 7: history table; refreshes every 5 s while any scan in it is still running.
export default function ScanHistory({ project, limit = 50, showProject = !project }) {
  const [scans, setScans] = useState(null);
  const [error, setError] = useState('');

  useEffect(() => {
    let timer, stopped = false;
    const load = async () => {
      try {
        const d = listOf(await api(`/scans/?page_size=${limit}${project ? `&project=${project}` : ''}`));
        if (stopped) return;
        setScans(d);
        if (d.some((s) => ACTIVE.includes(s.status))) timer = setTimeout(load, 5000);
      } catch (e) {
        if (!stopped) setError(e.message);
      }
    };
    load();
    return () => { stopped = true; clearTimeout(timer); };
  }, [project, limit]);

  if (error) return <ErrorBox error={error} />;
  if (scans === null) return <Loading />;
  if (!scans.length) return <p className="text-sm text-info">No scans yet.</p>;
  return (
    <table className="w-full text-sm">
      <thead className="text-left text-xs uppercase text-info">
        <tr><th className="pb-2">Started</th>{showProject && <th className="pb-2">Project</th>}<th className="pb-2">Type</th>
          <th className="pb-2">Status</th><th className="pb-2 text-right">Score</th><th className="pb-2 pl-6">Findings</th></tr>
      </thead>
      <tbody className="divide-y divide-slate-700/60">
        {scans.map((s) => (
          <tr key={s.id} className="hover:bg-slate-800/40">
            <td className="py-2.5"><Link href={`/scans/${s.id}`} className="text-accent hover:underline">{formatDate(s.created_at)}</Link></td>
            {showProject && <td className="py-2.5">{s.project_name}</td>}
            <td className="py-2.5 text-slate-300">{s.scan_kind === 'RESCAN' ? 'Re-scan' : 'Full'}
              {s.trigger === 'SCHEDULED' && <span className="ml-1.5"><Badge tone="accent">Scheduled</Badge></span>}
              <span className="ml-1 text-xs text-info">({s.scan_types.join(', ')})</span></td>
            <td className="py-2.5"><ScanStatusBadge status={s.status} /></td>
            <td className="py-2.5 text-right"><ScoreBadge score={s.security_score} /></td>
            <td className="py-2.5 pl-6"><SeverityCounts counts={s.finding_counts} /></td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
