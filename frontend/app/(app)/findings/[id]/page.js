'use client';

import Link from 'next/link';
import { useParams } from 'next/navigation';
import { useCallback, useEffect, useRef, useState } from 'react';
import { useUser } from '../../../../components/AppShell';
import DiffView from '../../../../components/DiffView';
import { Badge, Button, Card, CopyButton, ErrorBox, FindingStatusBadge, Loading, Notice, SeverityBadge, findingLocation, formatDate, inputClass } from '../../../../components/ui';
import { api, canWrite, listOf } from '../../../../lib/api';

const ACTIVE = ['QUEUED', 'RUNNING'];
const TOOL_NAME = { ZAP: 'ZAP', SEMGREP: 'Semgrep', HEADERS: 'Headers', NMAP: 'Nmap' };

export default function FindingPage() {
  const { id } = useParams();
  const user = useUser();
  const [finding, setFinding] = useState(null);
  const [scan, setScan] = useState(null);
  const [rescan, setRescan] = useState(null);  // the targeted re-scan of this finding, if any is running
  const [verdict, setVerdict] = useState(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState('');
  const [note, setNote] = useState('');
  const poll = useRef(null);

  const load = useCallback(async () => {
    const f = await api(`/findings/${id}/`);
    setFinding(f);
    return f;
  }, [id]);

  const follow = useCallback((scanId, before) => {  // poll the re-scan until it ends, then show the verdict
    clearTimeout(poll.current);
    const tick = async () => {
      try {
        const s = await api(`/scans/${scanId}/`);
        setRescan(s);
        if (ACTIVE.includes(s.status)) { poll.current = setTimeout(tick, 3000); return; }
        const f = await load();
        setVerdict({ before, after: f.status, scan: s });
        setRescan(null);
      } catch (e) {
        setError(e.message);
      }
    };
    tick();
  }, [load]);

  useEffect(() => {
    (async () => {
      try {
        const f = await load();
        const s = await api(`/scans/${f.scan_job}/`);
        setScan(s);
        // A re-scan started earlier (or in another tab) may still be running: pick it up.
        const recent = listOf(await api(`/scans/?project=${s.project}&page_size=20`));
        const running = recent.find((x) => x.rescan_finding === f.id && ACTIVE.includes(x.status));
        if (running) follow(running.id, f.status);
      } catch (e) {
        setError(e.message);
      }
    })();
    return () => clearTimeout(poll.current);
  }, [load, follow]);

  async function setStatus(status) {
    setBusy(status);
    setError('');
    setVerdict(null);
    try {
      setFinding(await api(`/findings/${id}/status/`, { method: 'PATCH', json: { status, ...(note.trim() ? { note: note.trim() } : {}) } }));
      setNote('');
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy('');
    }
  }

  async function startRescan() {
    setBusy('rescan');
    setError('');
    setVerdict(null);
    try {
      const s = await api(`/findings/${id}/rescan/`, { method: 'POST' });
      follow(s.id, finding.status);
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy('');
    }
  }

  if (error && !finding) return <ErrorBox error={error} />;
  if (!finding) return <Loading />;
  const f = finding;
  const writable = canWrite(user);
  const codeFinding = f.source_tools.includes('SEMGREP');

  return (
    <>
      <div>
        <p className="text-sm text-info">
          {scan ? <><Link href={`/projects/${scan.project}`} className="hover:text-accent">{scan.project_name}</Link> · <Link href={`/scans/${scan.id}`} className="hover:text-accent">Scan {scan.id.slice(0, 8)}</Link></> : '…'}
        </p>
        <div className="mt-1 flex flex-wrap items-center gap-3">
          <SeverityBadge severity={f.severity} />
          <h1 className="text-2xl font-semibold">{f.title}</h1>
          <FindingStatusBadge status={f.status} />
          {f.confidence === 'VERIFIED_CORRELATED' && <Badge tone="accent" title="Confirmed by both the attack scan and the code scan">Verified correlated</Badge>}
        </div>
        <p className="mt-1 break-all font-mono text-sm text-slate-300">{findingLocation(f)}</p>
      </div>

      {/* Screen 3 actions sit above the panes; hidden for Auditors (Screen 9) */}
      {writable && (
        <Card>
          <div className="flex flex-wrap items-center gap-2">
            {f.status === 'OPEN' && <>
              <Button disabled={!!busy || !!rescan} onClick={() => setStatus('FIX_CLAIMED')}>{busy === 'FIX_CLAIMED' ? 'Saving…' : 'Mark as Fix Claimed'}</Button>
              <Button variant="secondary" disabled={!!busy || !!rescan} onClick={() => setStatus('FALSE_POSITIVE')}>Mark False Positive</Button>
            </>}
            {f.status === 'FIX_CLAIMED' && <>
              <Button disabled={!!busy || !!rescan} onClick={startRescan}>{busy === 'rescan' ? 'Starting…' : rescan ? 'Re-scan running…' : 'Re-Scan to Verify'}</Button>
              <Button variant="secondary" disabled={!!busy || !!rescan} onClick={() => setStatus('OPEN')}>Undo claim</Button>
            </>}
            {f.status === 'FALSE_POSITIVE' && <Button variant="secondary" disabled={!!busy} onClick={() => setStatus('OPEN')}>Reopen</Button>}
            {f.status === 'VERIFIED_FIXED' && <span className="text-sm text-ok">✓ A re-scan confirmed this is fixed{f.verified_fixed_scan && <> (<Link className="underline" href={`/scans/${f.verified_fixed_scan}`}>scan {f.verified_fixed_scan.slice(0, 8)}</Link>)</>}.</span>}
            {['OPEN', 'FIX_CLAIMED', 'FALSE_POSITIVE'].includes(f.status) && !rescan && (
              <input value={note} onChange={(e) => setNote(e.target.value)} maxLength={500} placeholder="Note for the audit log (optional)"
                className={`${inputClass} ml-auto max-w-xs py-1.5`} />
            )}
          </div>
          {f.status === 'FIX_CLAIMED' && !rescan && codeFinding && (
            <p className="mt-3 text-xs text-info">The re-scan reads your code again: Git projects are cloned fresh; for ZIP projects, upload the fixed code on the project page first.</p>
          )}
          {rescan && (
            <div className="mt-3"><Notice>Re-scan {rescan.status.toLowerCase()}: {rescan.tool_runs.map((r) => `${TOOL_NAME[r.tool] || r.tool} ${r.status.toLowerCase()}`).join(' · ')}</Notice></div>
          )}
          {verdict && <div className="mt-3"><Verdict v={verdict} /></div>}
          <div className="mt-3"><ErrorBox error={error} /></div>
        </Card>
      )}
      {!writable && verdict && <Verdict v={verdict} />}

      <div className="grid gap-6 lg:grid-cols-2">
        <div className="space-y-6">
          <Card title="Details">
            <dl className="grid grid-cols-[7rem_1fr] gap-y-2 text-sm">
              <dt className="text-info">CWE</dt>
              <dd>{f.cwe_id ? <a href={`https://cwe.mitre.org/data/definitions/${f.cwe_id.replace(/\D/g, '')}.html`} target="_blank" rel="noopener noreferrer" className="text-accent hover:underline">{f.cwe_id}</a> : '—'}</dd>
              <dt className="text-info">OWASP</dt><dd>{f.owasp_category || '—'}</dd>
              <dt className="text-info">Found by</dt><dd>{f.source_tools.join(' + ')}</dd>
              <dt className="text-info">Confidence</dt><dd>{f.confidence.replace(/_/g, ' ').toLowerCase()}</dd>
              {f.endpoint_url && <><dt className="text-info">Endpoint</dt><dd className="break-all font-mono text-xs">{f.endpoint_url}</dd></>}
              {f.parameter && <><dt className="text-info">Parameter</dt><dd className="font-mono text-xs">{f.parameter}</dd></>}
              {f.file_path && <><dt className="text-info">Code</dt><dd className="break-all font-mono text-xs">{findingLocation({ file_path: f.file_path, line_number: f.line_number })}</dd></>}
              <dt className="text-info">Updated</dt><dd>{formatDate(f.updated_at)}</dd>
            </dl>
          </Card>
          <Evidence ev={f.http_evidence} />
        </div>
        <div className="space-y-6">
          {f.remediation_patch ? (
            <Card title="Auto-generated secure fix" actions={<CopyButton text={f.remediation_patch} label="Copy patch" />}>
              <DiffView diff={f.remediation_patch} />
              <p className="mt-2 text-xs text-info">Apply with <span className="font-mono">git apply</span>, or copy the green lines. Review before merging.</p>
            </Card>
          ) : f.vulnerable_snippet ? (
            <Card title="Vulnerable code"><Code text={f.vulnerable_snippet} /></Card>
          ) : null}
          {f.remediation_guidance && (
            <Card title={f.remediation_patch ? 'Why and how' : 'Remediation guidance'}>
              <p className="whitespace-pre-wrap text-sm leading-relaxed text-slate-300">{f.remediation_guidance}</p>
            </Card>
          )}
        </div>
      </div>
    </>
  );
}

function Verdict({ v }) {
  const failed = v.scan.tool_runs.filter((r) => r.status === 'FAILED');
  if (v.after === 'VERIFIED_FIXED') return <Notice tone="ok">✓ Verified fixed: the re-scan no longer finds this issue.</Notice>;
  if (v.after === 'OPEN') return <Notice tone="warn">The re-scan still finds this issue, so it was reopened.</Notice>;
  return <Notice tone="warn">Inconclusive: {failed.length ? `${failed.map((r) => TOOL_NAME[r.tool]).join(', ')} failed` : 'the re-scan did not finish'}, so the finding stays Fix Claimed. Try again.</Notice>;
}

function Code({ text }) {
  return <pre className="overflow-x-auto rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-xs leading-5 text-slate-300">{text}</pre>;
}

function httpPart(p) {  // ZAP stores raw text; the header auditor stores {method,url} / {status,headers}
  if (!p) return '';
  if (typeof p === 'string') return p.trim();
  if (p.method || p.url) return `${p.method || 'GET'} ${p.url || ''}`;
  const headers = Array.isArray(p.headers) ? p.headers : Object.entries(p.headers || {});
  return [p.status && `HTTP ${p.status}`, ...headers.filter((h) => h.length === 2).map(([k, v]) => `${k}: ${v}`)].filter(Boolean).join('\n');
}

function Evidence({ ev }) {
  if (!ev) return null;
  const req = httpPart(ev.request), res = httpPart(ev.response);
  if (!req && !res && !ev.evidence) return null;
  return (
    <Card title="HTTP evidence">
      {ev.attack && <p className="mb-2 text-xs text-info">Attack payload: <span className="font-mono text-high">{ev.attack}</span></p>}
      {ev.evidence && <p className="mb-2 text-xs text-info">Matched: <span className="break-all font-mono text-medium">{ev.evidence}</span></p>}
      {req && <><h3 className="mb-1 text-xs uppercase text-info">Request</h3><Code text={req} /></>}
      {res && <><h3 className="mb-1 mt-3 text-xs uppercase text-info">Response</h3><Code text={res + (ev.response_body_excerpt ? `\n\n${ev.response_body_excerpt}` : '')} /></>}
      <p className="mt-2 text-xs text-info">Cookie values are redacted before storage.</p>
    </Card>
  );
}
