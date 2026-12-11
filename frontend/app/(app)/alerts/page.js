'use client';

import Link from 'next/link';
import { useCallback, useEffect, useState } from 'react';
import { ALERTS_CHANGED } from '../../../components/AlertBell';
import { Badge, Button, Card, ErrorBox, Loading, SeverityBadge, formatDate } from '../../../components/ui';
import { api, listOf } from '../../../lib/api';

const KIND = {
  NEW_FINDINGS: 'New high-risk findings',
  REGRESSION: 'Fix regressed',
  SCORE_DROP: 'Score dropped',
  SCAN_BLOCKED: 'Scan blocked',
  SCAN_FAILED: 'Scan failed',
};

// Continuous monitoring: alerts raised after scans (new critical/high findings, regressed fixes, score
// drops) and when a scheduled scan is blocked or fails. Each user sees only their own alerts.
export default function AlertsPage() {
  const [alerts, setAlerts] = useState(null);
  const [unreadOnly, setUnreadOnly] = useState(false);
  const [error, setError] = useState('');

  const load = useCallback(() => api(`/alerts/?page_size=100${unreadOnly ? '&unread=true' : ''}`)
    .then((d) => setAlerts(listOf(d))).catch((e) => setError(e.message)), [unreadOnly]);
  useEffect(() => { load(); }, [load]);

  const changed = () => { window.dispatchEvent(new Event(ALERTS_CHANGED)); return load(); };
  const markRead = (id) => api(`/alerts/${id}/read/`, { method: 'POST' }).then(changed).catch((e) => setError(e.message));
  const markAll = () => api('/alerts/read-all/', { method: 'POST' }).then(changed).catch((e) => setError(e.message));
  const unread = (alerts || []).filter((a) => !a.read_at).length;

  return (
    <>
      <div className="flex items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold">Alerts</h1>
          <p className="mt-1 text-sm text-info">Raised when a scan finds new critical or high-risk issues, a verified fix comes back,
            the Security Score drops, or a scheduled scan cannot run. Also sent by email.</p>
        </div>
        <Button variant="secondary" disabled={!unread} onClick={markAll}>Mark all read</Button>
      </div>
      <ErrorBox error={error} />
      <Card title={unreadOnly ? 'Unread alerts' : 'All alerts'} actions={
        <label className="flex items-center gap-2 text-sm text-slate-300">
          <input type="checkbox" checked={unreadOnly} onChange={(e) => setUnreadOnly(e.target.checked)} /> Unread only
        </label>}>
        {alerts === null ? <Loading /> : !alerts.length ? (
          <p className="text-sm text-info">No alerts{unreadOnly ? ' to read' : ' yet'}. Turn on a scan schedule on a project page to keep watching it.</p>
        ) : (
          <ul className="divide-y divide-slate-700/60">
            {alerts.map((a) => (
              <li key={a.id} className={`flex gap-4 py-4 ${a.read_at ? 'opacity-70' : ''}`}>
                <span className={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${a.read_at ? 'bg-transparent' : 'bg-accent'}`} aria-hidden="true" />
                <div className="min-w-0 flex-1 space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={a.severity} />
                    <Badge tone="muted">{KIND[a.kind] || a.kind}</Badge>
                    <span className="font-medium">{a.title}</span>
                  </div>
                  <p className="text-xs text-info">
                    <Link href={`/projects/${a.project}`} className="text-accent hover:underline">{a.project_name}</Link>
                    {' · '}{formatDate(a.created_at)}{a.emailed_at && ' · emailed'}
                  </p>
                  {a.message && <p className="whitespace-pre-line text-sm text-slate-300">{a.message}</p>}
                </div>
                <div className="flex shrink-0 flex-col items-end gap-2">
                  {a.scan && <Link href={`/scans/${a.scan}`} onClick={() => !a.read_at && markRead(a.id)}
                    className="text-sm text-accent hover:underline">Open scan</Link>}
                  {!a.read_at && <button onClick={() => markRead(a.id)} className="text-xs text-info hover:text-slate-200">Mark read</button>}
                </div>
              </li>
            ))}
          </ul>
        )}
      </Card>
    </>
  );
}
