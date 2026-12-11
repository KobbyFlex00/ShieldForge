'use client';

import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useEffect, useState } from 'react';
import { api } from '../lib/api';
import { Badge, Button, Card, ErrorBox, Loading, Notice, formatDate, inputClass } from './ui';

const TYPES = [['DAST', 'ZAP (DAST)'], ['SAST', 'Semgrep (SAST)'], ['HEADERS', 'Headers & cookies'], ['NMAP', 'Nmap']];
const OUTCOME = { QUEUED: ['ok', 'Scan started'], BLOCKED: ['bad', 'Blocked'], BUSY: ['warn', 'Skipped: scan already running'] };

// Continuous monitoring: a recurring full scan of this project, with alerts when risk gets worse.
export default function ScheduleCard({ project, canEdit }) {
  const router = useRouter();
  const [s, setS] = useState(null);
  const [form, setForm] = useState(null);
  const [attest, setAttest] = useState(false);
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');
  const [saved, setSaved] = useState(false);
  const hasSource = project.repo_type !== 'NONE';
  const scannable = project.verification_status !== 'UNVERIFIED';

  const apply = (d) => {
    setS(d);
    setForm({ enabled: d.enabled, frequency: d.frequency, scan_types: d.scan_types.length ? d.scan_types : d.effective_scan_types });
  };
  useEffect(() => { api(`/projects/${project.id}/schedule/`).then(apply).catch((e) => setError(e.message)); }, [project.id]);

  if (!s || !form) return <Card title="Scheduled scans">{error ? <ErrorBox error={error} /> : <Loading />}</Card>;

  const toggleType = (t) => setForm((f) => ({
    ...f, scan_types: f.scan_types.includes(t) ? f.scan_types.filter((x) => x !== t) : [...f.scan_types, t],
  }));

  async function save(e) {
    e.preventDefault();
    setBusy('save'); setError(''); setSaved(false);
    try {
      apply(await api(`/projects/${project.id}/schedule/`, { method: 'PUT', json: { ...form, attest } }));
      setAttest(false);
      setSaved(true);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy('');
    }
  }

  async function runNow() {
    setBusy('run'); setError('');
    try {
      const d = await api(`/projects/${project.id}/schedule/run/`, { method: 'POST' });
      router.push(`/scans/${d.scan.id}`);
    } catch (err) {
      setError(err.message);
      api(`/projects/${project.id}/schedule/`).then(apply).catch(() => {});
      setBusy('');
    }
  }

  const [tone, label] = OUTCOME[s.last_outcome] || [];
  return (
    <Card title="Scheduled scans" actions={
      <>
        <Badge tone={s.enabled ? 'ok' : 'muted'}>{s.enabled ? `On · ${s.frequency.toLowerCase()}` : 'Off'}</Badge>
        {canEdit && s.enabled && <Button variant="secondary" disabled={!!busy} onClick={runNow}>
          {busy === 'run' ? 'Starting…' : 'Run schedule now'}</Button>}
      </>}>
      <dl className="mb-4 grid grid-cols-[9rem_1fr] gap-y-2 text-sm">
        <dt className="text-info">Next run</dt><dd>{s.enabled ? formatDate(s.next_run_at) : '—'}</dd>
        <dt className="text-info">Last run</dt>
        <dd>{s.last_run_at ? <>{formatDate(s.last_run_at)} {tone && <Badge tone={tone}>{label}</Badge>}
          {s.last_scan && <Link href={`/scans/${s.last_scan}`} className="ml-2 text-accent hover:underline">view scan</Link>}</> : '—'}</dd>
        <dt className="text-info">Tools</dt><dd>{s.effective_scan_types.join(', ')}</dd>
        <dt className="text-info">Authorised by</dt>
        <dd>{s.attested_by_email ? <>{s.attested_by_email} <span className="text-info">· {formatDate(s.attested_at)}</span></> : '—'}</dd>
      </dl>
      <p className="mb-4 text-xs text-info">Every scheduled scan re-checks ownership and scope first. You and the admins get an alert (in the app and by email)
        when a scan finds new critical or high-risk issues, a verified fix comes back, the score drops by 10+ points, or the scan cannot run.</p>

      {canEdit && (
        <form onSubmit={save} className="space-y-3 border-t border-slate-700/60 pt-4">
          {!scannable && <Notice tone="warn">Verify ownership before turning on scheduled scans.</Notice>}
          <div className="flex flex-wrap items-center gap-4 text-sm">
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={form.enabled} disabled={!scannable}
                onChange={(e) => setForm({ ...form, enabled: e.target.checked })} /> Scan on a schedule
            </label>
            <select value={form.frequency} onChange={(e) => setForm({ ...form, frequency: e.target.value })}
              className={`${inputClass} w-auto py-1`} aria-label="Frequency">
              <option value="DAILY">Daily</option>
              <option value="WEEKLY">Weekly</option>
            </select>
          </div>
          <div className="flex flex-wrap gap-4 text-sm">
            {TYPES.map(([t, name]) => (
              <label key={t} className={`flex items-center gap-2 ${t === 'SAST' && !hasSource ? 'opacity-50' : ''}`}
                title={t === 'SAST' && !hasSource ? 'Link source code first' : undefined}>
                <input type="checkbox" disabled={t === 'SAST' && !hasSource} checked={form.scan_types.includes(t)}
                  onChange={() => toggleType(t)} /> {name}
              </label>
            ))}
          </div>
          {form.enabled && (
            <label className="flex items-start gap-2 text-sm">
              <input type="checkbox" className="mt-1" checked={attest} onChange={(e) => setAttest(e.target.checked)} />
              <span>I am authorised to scan <span className="font-mono text-xs">{project.target_url}</span> repeatedly on this schedule.
                This confirmation is recorded in the audit log.</span>
            </label>
          )}
          <div className="flex items-center gap-3">
            <Button disabled={!!busy || (form.enabled && !attest) || !form.scan_types.length}>{busy === 'save' ? 'Saving…' : 'Save schedule'}</Button>
            {saved && <span className="text-sm text-ok">Saved.</span>}
          </div>
        </form>
      )}
      <div className="mt-3"><ErrorBox error={error} /></div>
    </Card>
  );
}
