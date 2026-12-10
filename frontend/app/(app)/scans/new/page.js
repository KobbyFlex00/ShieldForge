'use client';

import Link from 'next/link';
import { useRouter, useSearchParams } from 'next/navigation';
import { Suspense, useEffect, useState } from 'react';
import { useUser } from '../../../../components/AppShell';
import { Button, Card, ErrorBox, Loading, Notice, VerificationBadge } from '../../../../components/ui';
import { api, canWrite, listOf } from '../../../../lib/api';

const MODULES = [
  { type: 'DAST', name: 'OWASP ZAP', desc: 'Crawls and actively attacks the running app (SQL injection, XSS, CSRF…).', time: '2–4 min' },
  { type: 'SAST', name: 'Semgrep', desc: 'Reads the source code; enables correlation and auto-generated patches.', time: '< 1 min', needsSource: true },
  { type: 'HEADERS', name: 'Header & cookie audit', desc: 'Checks CSP, HSTS, X-Frame-Options and cookie flags.', time: 'seconds' },
  { type: 'NMAP', name: 'Nmap', desc: 'Finds open TCP ports and the services behind them.', time: 'seconds' },
];

export default function NewScanPage() {
  return <Suspense fallback={<Loading />}><Wizard /></Suspense>;
}

function Wizard() {
  const router = useRouter();
  const user = useUser();
  const params = useSearchParams();
  const [projects, setProjects] = useState(null);
  const [projectId, setProjectId] = useState(params.get('project') || '');
  const [step, setStep] = useState(params.get('project') ? 2 : 1);
  const [types, setTypes] = useState([]);
  const [attest, setAttest] = useState(false);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => { api('/projects/?page_size=100').then((d) => setProjects(listOf(d))).catch((e) => setError(e.message)); }, []);
  const project = projects?.find((p) => p.id === projectId);
  const hasSource = project && project.repo_type !== 'NONE';
  useEffect(() => {  // default: every module the project supports
    if (project) setTypes(MODULES.filter((m) => !m.needsSource || hasSource).map((m) => m.type));
  }, [project, hasSource]);

  if (!canWrite(user)) return <Notice tone="warn">Auditors cannot launch scans.</Notice>;
  if (projects === null) return error ? <ErrorBox error={error} /> : <Loading />;

  async function launch() {
    setBusy(true);
    setError('');
    try {
      const scan = await api('/scans/trigger/', { method: 'POST', json: { project: projectId, scan_types: types, attest } });
      router.push(`/scans/${scan.id}`);
    } catch (e) {
      setError(e.message);
      setBusy(false);
    }
  }

  const steps = ['Project', 'Modules', 'Authorize'];
  return (
    <>
      <h1 className="text-2xl font-semibold">New unified scan</h1>
      <ol className="flex gap-2 text-sm">
        {steps.map((s, i) => (
          <li key={s} className={`flex items-center gap-2 rounded-full px-3 py-1 ${step === i + 1 ? 'bg-accent/15 text-accent' : step > i + 1 ? 'text-ok' : 'text-info'}`}>
            <span className="font-semibold">{step > i + 1 ? '✓' : i + 1}</span>{s}
          </li>
        ))}
      </ol>

      {step === 1 && (
        <Card title="1. Select a project">
          {!projects.length && <p className="text-sm text-info">No projects yet. <Link className="text-accent" href="/projects">Register one first.</Link></p>}
          <div className="space-y-2">
            {projects.map((p) => {
              const ok = p.verification_status !== 'UNVERIFIED';
              return (
                <label key={p.id} className={`flex items-center gap-3 rounded-lg border p-3 text-sm ${projectId === p.id ? 'border-accent bg-accent/5' : 'border-slate-700'} ${ok ? 'cursor-pointer' : 'opacity-50'}`}>
                  <input type="radio" name="project" disabled={!ok} checked={projectId === p.id} onChange={() => setProjectId(p.id)} />
                  <span className="font-medium">{p.name}</span><span className="font-mono text-xs text-info">{p.target_url}</span>
                  <span className="ml-auto"><VerificationBadge status={p.verification_status} /></span>
                  {!ok && <Link href={`/projects/${p.id}`} className="text-xs text-accent">Verify first</Link>}
                </label>
              );
            })}
          </div>
          <div className="mt-4"><Button disabled={!project} onClick={() => setStep(2)}>Next</Button></div>
        </Card>
      )}

      {step === 2 && project && (
        <Card title="2. Choose modules">
          <p className="mb-3 text-sm text-info">Scanning <span className="text-slate-200">{project.name}</span> · <span className="font-mono">{project.target_url}</span></p>
          <div className="grid gap-3 md:grid-cols-2">
            {MODULES.map((m) => {
              const disabled = m.needsSource && !hasSource;
              const on = types.includes(m.type);
              return (
                <label key={m.type} className={`flex gap-3 rounded-lg border p-3 text-sm ${on ? 'border-accent bg-accent/5' : 'border-slate-700'} ${disabled ? 'opacity-50' : 'cursor-pointer'}`}>
                  <input type="checkbox" disabled={disabled} checked={on}
                    onChange={() => setTypes(on ? types.filter((t) => t !== m.type) : [...types, m.type])} className="mt-1" />
                  <span>
                    <span className="font-medium">{m.name}</span> <span className="text-xs text-info">· {m.time}</span>
                    <span className="block text-xs text-slate-400">{m.desc}</span>
                    {disabled && <span className="block text-xs text-medium">Link a Git repo or upload a ZIP on the project page first.</span>}
                  </span>
                </label>
              );
            })}
          </div>
          {types.includes('DAST') && types.includes('SAST') && <p className="mt-3 text-xs text-ok">ZAP + Semgrep together: findings confirmed by both are marked Verified Correlated.</p>}
          <div className="mt-4 flex gap-2">
            <Button variant="secondary" onClick={() => setStep(1)}>Back</Button>
            <Button disabled={!types.length} onClick={() => setStep(3)}>Next</Button>
          </div>
        </Card>
      )}

      {step === 3 && project && (
        <Card title="3. Confirm authorization">
          <p className="text-sm">Modules: <span className="text-slate-200">{MODULES.filter((m) => types.includes(m.type)).map((m) => m.name).join(', ')}</span></p>
          <Notice tone="warn">ZAP sends real attack payloads to <span className="font-mono">{project.target_url}</span>. Never scan production data you cannot afford to change.</Notice>
          <label className="mt-4 flex items-start gap-2 text-sm">
            <input type="checkbox" checked={attest} onChange={(e) => setAttest(e.target.checked)} className="mt-1" />
            <span>I own this application or have written permission to run security tests against it.</span>
          </label>
          <div className="mt-4"><ErrorBox error={error} /></div>
          <div className="mt-4 flex gap-2">
            <Button variant="secondary" onClick={() => setStep(2)}>Back</Button>
            <Button disabled={!attest || busy} onClick={launch}>{busy ? 'Launching…' : 'Launch scan'}</Button>
          </div>
        </Card>
      )}
    </>
  );
}
