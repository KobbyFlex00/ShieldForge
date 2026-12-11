'use client';

import Link from 'next/link';
import { useParams } from 'next/navigation';
import { useEffect, useState } from 'react';
import ExportButtons from '../../../../components/ExportButtons';
import FindingsTable from '../../../../components/FindingsTable';
import { ButtonLink, Card, ErrorBox, Loading, Notice, ScanStatusBadge, ScoreBadge, duration, formatDate } from '../../../../components/ui';
import { api } from '../../../../lib/api';

const ACTIVE = ['QUEUED', 'RUNNING'];
const TOOL = {
  ZAP: ['OWASP ZAP', 'Dynamic attack scan'], SEMGREP: ['Semgrep', 'Source code scan'],
  HEADERS: ['Headers', 'Header & cookie audit'], NMAP: ['Nmap', 'Network services'],
};
const TOOL_ORDER = ['ZAP', 'SEMGREP', 'HEADERS', 'NMAP'];  // fixed card order, whatever order the API returns
const RUN = {
  QUEUED: ['border-slate-700', 'text-info', 'Queued'], RUNNING: ['border-accent', 'text-accent', 'Running'],
  COMPLETED: ['border-ok/50', 'text-ok', 'Done'], FAILED: ['border-critical/50', 'text-critical', 'Failed'],
};

export default function ScanPage() {
  const { id } = useParams();
  const [scan, setScan] = useState(null);
  const [error, setError] = useState('');
  const [, tick] = useState(0);

  useEffect(() => {  // Screen 7: poll GET /scans/{id}/ while the scan is queued or running
    let timer, stopped = false;
    const load = async () => {
      try {
        const s = await api(`/scans/${id}/`);
        if (stopped) return;
        setScan(s);
        if (ACTIVE.includes(s.status)) timer = setTimeout(load, 3000);
      } catch (e) {
        if (!stopped) setError(e.message);
      }
    };
    load();
    return () => { stopped = true; clearTimeout(timer); };
  }, [id]);
  useEffect(() => {  // keep elapsed times ticking between polls
    if (!scan || !ACTIVE.includes(scan.status)) return;
    const t = setInterval(() => tick((n) => n + 1), 1000);
    return () => clearInterval(t);
  }, [scan]);

  if (error && !scan) return <ErrorBox error={error} />;
  if (!scan) return <Loading />;
  const running = ACTIVE.includes(scan.status);
  const failed = scan.tool_runs.filter((r) => r.status === 'FAILED');

  return (
    <>
      <div className="flex items-start justify-between gap-4">
        <div>
          <p className="text-sm text-info"><Link href={`/projects/${scan.project}`} className="hover:text-accent">{scan.project_name}</Link> · {scan.scan_kind === 'RESCAN' ? 'Targeted re-scan' : 'Full scan'}{scan.trigger === 'SCHEDULED' && ' · scheduled'}</p>
          <h1 className="mt-1 flex items-center gap-3 text-2xl font-semibold">Scan <span className="font-mono text-lg text-info">{scan.id.slice(0, 8)}</span>
            <ScanStatusBadge status={scan.status} /></h1>
          <p className="mt-1 text-sm text-info">Started {formatDate(scan.started_at || scan.created_at)}
            {scan.triggered_by_email && <> by {scan.triggered_by_email}</>} · {duration(scan.started_at, scan.completed_at)}</p>
        </div>
        <div className="text-right">
          <div className="text-xs uppercase text-info">Security score</div>
          <div className="text-4xl"><ScoreBadge score={scan.security_score} /></div>
        </div>
      </div>

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {[...scan.tool_runs].sort((a, b) => TOOL_ORDER.indexOf(a.tool) - TOOL_ORDER.indexOf(b.tool)).map((r) => {
          const [border, color, label] = RUN[r.status] || RUN.QUEUED;
          const [name, what] = TOOL[r.tool] || [r.tool, ''];
          return (
            <div key={r.tool} className={`rounded-xl border bg-surface p-4 ${border}`}>
              <div className="flex items-center justify-between">
                <span className="font-semibold">{name}</span>
                <span className={`flex items-center gap-1.5 text-xs font-semibold ${color}`}>
                  {r.status === 'RUNNING' && <span className="h-2 w-2 animate-pulse rounded-full bg-accent" />}{label}
                </span>
              </div>
              <p className="text-xs text-info">{what}</p>
              <p className="mt-2 text-xs tabular-nums text-slate-400">{r.started_at ? duration(r.started_at, r.completed_at) : 'waiting'}</p>
              {r.error_message && <p className="mt-2 text-xs text-critical">{r.error_message}</p>}
            </div>
          );
        })}
      </div>

      {running && <Notice>Scan in progress. This page updates automatically; you can leave and come back.</Notice>}
      {scan.status === 'PARTIAL' && <Notice tone="warn">⚠ {failed.map((r) => TOOL[r.tool]?.[0] || r.tool).join(', ')} did not finish, so these results may be incomplete.</Notice>}
      {scan.scan_kind === 'RESCAN' && !running && <Notice>Targeted re-scans have no Security Score. The re-scanned finding’s status shows the verdict.</Notice>}

      {!running && scan.status !== 'FAILED' && (
        <Card title="Findings" actions={<>
          {scan.tool_runs.some((r) => r.tool === 'HEADERS' && r.status === 'COMPLETED') &&
            <ButtonLink variant="secondary" href={`/scans/${scan.id}/hardening`}>Hardening Lab</ButtonLink>}
          <ExportButtons scanId={scan.id} />
        </>}>
          <FindingsTable scanId={scan.id} />
        </Card>
      )}
    </>
  );
}
