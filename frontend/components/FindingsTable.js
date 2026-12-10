'use client';

import Link from 'next/link';
import { useEffect, useMemo, useState } from 'react';
import { api, listOf } from '../lib/api';
import { Badge, ErrorBox, FindingStatusBadge, Loading, SeverityBadge, findingLocation } from './ui';

const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
const STATUSES = [['ACTIVE', 'Active'], ['OPEN', 'Open'], ['FIX_CLAIMED', 'Fix claimed'], ['VERIFIED_FIXED', 'Verified fixed'], ['FALSE_POSITIVE', 'False positive'], ['ALL', 'All']];

export default function FindingsTable({ scanId }) {
  const [findings, setFindings] = useState(null);
  const [error, setError] = useState('');
  const [sev, setSev] = useState('');
  const [status, setStatus] = useState('ALL');

  useEffect(() => {
    api(`/scans/${scanId}/findings/?page_size=200`).then((d) => setFindings(listOf(d))).catch((e) => setError(e.message));
  }, [scanId]);

  const shown = useMemo(() => (findings || []).filter((f) => (!sev || f.severity === sev) && (
    status === 'ALL' || (status === 'ACTIVE' ? ['OPEN', 'FIX_CLAIMED'].includes(f.status) : f.status === status))), [findings, sev, status]);

  if (error) return <ErrorBox error={error} />;
  if (findings === null) return <Loading />;
  if (!findings.length) return <p className="text-sm text-info">No findings. Nothing was detected by the scanners that ran.</p>;
  const count = (s) => findings.filter((f) => f.severity === s).length;

  return (
    <>
      <div className="mb-4 flex flex-wrap items-center gap-2 text-xs">
        <button onClick={() => setSev('')} className={`rounded-full border px-2.5 py-1 ${!sev ? 'border-accent text-accent' : 'border-slate-700 text-slate-300'}`}>All {findings.length}</button>
        {SEVERITIES.filter(count).map((s) => (
          <button key={s} onClick={() => setSev(sev === s ? '' : s)}
            className={`rounded-full border px-2.5 py-1 ${sev === s ? 'border-accent text-accent' : 'border-slate-700 text-slate-300'}`}>
            {s.toLowerCase()} {count(s)}
          </button>
        ))}
        <select value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Filter by status"
          className="ml-auto rounded-md border border-slate-700 bg-bg px-2 py-1 text-xs">
          {STATUSES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
      </div>
      <table className="w-full text-sm">
        <thead className="text-left text-xs uppercase text-info">
          <tr><th className="pb-2">Severity</th><th className="pb-2">Finding</th><th className="pb-2">Location</th>
            <th className="pb-2">Found by</th><th className="pb-2">Status</th></tr>
        </thead>
        <tbody className="divide-y divide-slate-700/60">
          {shown.map((f) => (
            <tr key={f.id} className="hover:bg-slate-800/40">
              <td className="py-2.5 pr-3 align-top"><SeverityBadge severity={f.severity} /></td>
              <td className="py-2.5 pr-3 align-top">
                <Link href={`/findings/${f.id}`} className="font-medium text-slate-100 hover:text-accent">{f.title}</Link>
                <div className="mt-1 flex flex-wrap gap-1.5">
                  {f.cwe_id && <span className="text-xs text-info">{f.cwe_id}</span>}
                  {f.confidence === 'VERIFIED_CORRELATED' && <Badge tone="accent" title="Confirmed by both the attack scan and the code scan">Correlated</Badge>}
                  {f.remediation_patch && <Badge tone="ok" title="An auto-generated secure fix is available">Patch</Badge>}
                </div>
              </td>
              <td className="max-w-xs break-all py-2.5 pr-3 align-top font-mono text-xs text-slate-300">{findingLocation(f) || '—'}</td>
              <td className="py-2.5 pr-3 align-top text-xs text-slate-300">{f.source_tools.join(' + ')}</td>
              <td className="py-2.5 align-top"><FindingStatusBadge status={f.status} /></td>
            </tr>
          ))}
        </tbody>
      </table>
      {!shown.length && <p className="mt-3 text-sm text-info">No findings match these filters.</p>}
    </>
  );
}
