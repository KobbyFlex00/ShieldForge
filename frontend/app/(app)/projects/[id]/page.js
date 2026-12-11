'use client';

import { useParams, useSearchParams } from 'next/navigation';
import { Suspense, useCallback, useEffect, useState } from 'react';
import { useUser } from '../../../../components/AppShell';
import ScanHistory from '../../../../components/ScanHistory';
import ScheduleCard from '../../../../components/ScheduleCard';
import { Button, ButtonLink, Card, CopyButton, ErrorBox, Loading, Notice, VerificationBadge, formatDate } from '../../../../components/ui';
import { api, canWrite } from '../../../../lib/api';

export default function ProjectPage() {
  return <Suspense fallback={<Loading />}><Project /></Suspense>;
}

function Project() {
  const { id } = useParams();
  const user = useUser();
  const [project, setProject] = useState(null);
  const [error, setError] = useState('');
  const load = useCallback(() => api(`/projects/${id}/`).then(setProject).catch((e) => setError(e.message)), [id]);
  useEffect(() => { load(); }, [load]);

  if (error && !project) return <ErrorBox error={error} />;
  if (!project) return <Loading />;
  const scannable = project.verification_status !== 'UNVERIFIED';

  return (
    <>
      <div className="flex items-start justify-between gap-4">
        <div>
          <div className="flex items-center gap-3"><h1 className="text-2xl font-semibold">{project.name}</h1>
            <VerificationBadge status={project.verification_status} /></div>
          <p className="mt-1 font-mono text-sm text-slate-300">{project.target_url}</p>
        </div>
        {canWrite(user) && scannable && <ButtonLink href={`/scans/new?project=${project.id}`}>New scan</ButtonLink>}
      </div>
      <div className="grid gap-6 md:grid-cols-2">
        <Card title="Details">
          <dl className="grid grid-cols-[8rem_1fr] gap-y-2 text-sm">
            <dt className="text-info">Language</dt><dd>{project.language || 'Other / unknown'}</dd>
            <dt className="text-info">Owner</dt><dd>{project.owner_email}</dd>
            <dt className="text-info">Verification</dt>
            <dd>{project.verification_method ? project.verification_method.replace(/_/g, ' ').toLowerCase() : '—'}
              {project.verified_at && <span className="text-info"> · {formatDate(project.verified_at)}</span>}</dd>
            <dt className="text-info">Registered</dt><dd>{formatDate(project.created_at)}</dd>
          </dl>
        </Card>
        <SourceCard project={project} onChange={setProject} canEdit={canWrite(user)} />
      </div>
      {!scannable && <VerifyPanel project={project} onVerified={setProject} canEdit={canWrite(user)} />}
      <ScheduleCard project={project} canEdit={canWrite(user)} />
      <Card title="Scan history"><ScanHistory project={project.id} /></Card>
    </>
  );
}

function VerifyPanel({ project, onVerified, canEdit }) {
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');
  const v = project.verification;

  async function verify(method) {
    setBusy(method);
    setError('');
    try {
      onVerified(await api(`/projects/${project.id}/verify/`, { method: 'POST', json: { method } }));
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy('');
    }
  }

  return (
    <Card title="Verify ownership">
      <p className="mb-4 text-sm text-slate-300">Publish <b>one</b> of these, then click Verify. Scans stay disabled until ownership is proven.</p>
      {!v ? <Notice tone="warn">Only the project owner or an admin can see the verification token.</Notice> : (
        <div className="grid gap-4 md:grid-cols-2">
          {[
            ['DNS_TXT', 'Option A: DNS TXT record', [['Name', v.dns_txt.name], ['Value', v.dns_txt.value]]],
            ['FILE_TOKEN', 'Option B: token file', [['Path', v.file_token.path], ['Content', v.file_token.content]]],
          ].map(([method, title, rows]) => (
            <div key={method} className="space-y-3 rounded-lg border border-slate-700 bg-bg/60 p-4">
              <h3 className="text-sm font-semibold">{title}</h3>
              {rows.map(([k, val]) => (
                <div key={k}>
                  <div className="mb-1 flex items-center justify-between text-xs text-info">{k}<CopyButton text={val} /></div>
                  <code className="block break-all rounded bg-slate-900 px-2 py-1.5 font-mono text-xs">{val}</code>
                </div>
              ))}
              {canEdit && <Button disabled={!!busy} onClick={() => verify(method)}>{busy === method ? 'Checking…' : 'Verify now'}</Button>}
            </div>
          ))}
        </div>
      )}
      <div className="mt-4"><ErrorBox error={error} /></div>
    </Card>
  );
}

function SourceCard({ project, onChange, canEdit }) {
  const params = useSearchParams();
  const [file, setFile] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(params.get('upload_error') || '');
  const [done, setDone] = useState(false);

  async function upload(e) {
    e.preventDefault();
    setError('');
    setDone(false);
    if (file.size > 50 * 1024 * 1024) return setError('The ZIP is larger than 50 MB.');
    setBusy(true);
    const body = new FormData();
    body.append('archive', file);
    try {
      onChange(await api(`/projects/${project.id}/source/`, { method: 'POST', body }));
      setDone(true);
      e.target.reset();
      setFile(null);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card title="Source code">
      <p className="text-sm">
        {project.repo_type === 'GIT' && <>Git: <span className="break-all font-mono text-xs">{project.repo_location}</span></>}
        {project.repo_type === 'ZIP' && <>ZIP upload: <span className="font-mono text-xs">{project.repo_location.replace(/^upload:/, '')}</span></>}
        {project.repo_type === 'NONE' && <span className="text-info">None linked. SAST and auto-generated patches need source code.</span>}
      </p>
      {canEdit && (
        <form onSubmit={upload} className="mt-4 space-y-3">
          <input type="file" required accept=".zip,application/zip" onChange={(e) => setFile(e.target.files[0] || null)}
            className="block text-sm file:mr-3 file:rounded-md file:border-0 file:bg-slate-700 file:px-3 file:py-1.5 file:text-slate-100" />
          <Button variant="secondary" disabled={busy || !file}>{busy ? 'Uploading…' : project.repo_type === 'NONE' ? 'Upload ZIP' : 'Replace with ZIP'}</Button>
          <p className="text-xs text-info">Max 50 MB. Upload a new ZIP after fixing code, before re-scanning.</p>
          {done && <Notice tone="ok">Source uploaded.</Notice>}
          <ErrorBox error={error} />
        </form>
      )}
    </Card>
  );
}
