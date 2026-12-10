'use client';

import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useEffect, useState } from 'react';
import { useUser } from '../../../components/AppShell';
import { Button, Card, ErrorBox, Field, Loading, Notice, VerificationBadge, formatDate, inputClass } from '../../../components/ui';
import { api, canWrite, listOf } from '../../../lib/api';

const SOURCE_LABEL = { GIT: 'Git', ZIP: 'ZIP upload', NONE: '—' };

export default function ProjectsPage() {
  const user = useUser();
  const [projects, setProjects] = useState(null);
  const [error, setError] = useState('');
  const [adding, setAdding] = useState(false);

  useEffect(() => {
    api('/projects/?page_size=100').then((d) => setProjects(listOf(d))).catch((e) => setError(e.message));
  }, []);

  return (
    <>
      <div className="flex items-end justify-between">
        <div>
          <h1 className="text-2xl font-semibold">Projects</h1>
          <p className="text-sm text-info">Registered targets. Only verified or lab-mode projects can be scanned.</p>
        </div>
        {canWrite(user) && !adding && <Button onClick={() => setAdding(true)}>Add project</Button>}
      </div>
      <ErrorBox error={error} />
      {adding && <AddProject onCancel={() => setAdding(false)} />}
      <Card>
        {projects === null ? <Loading /> : projects.length === 0 ? (
          <p className="text-sm text-info">No projects yet.{canWrite(user) && ' Add one to get started.'}</p>
        ) : (
          <table className="w-full text-sm">
            <thead className="text-left text-xs uppercase text-info">
              <tr><th className="pb-2">Name</th><th className="pb-2">Target</th><th className="pb-2">Status</th>
                <th className="pb-2">Source</th><th className="pb-2">Owner</th><th className="pb-2">Created</th></tr>
            </thead>
            <tbody className="divide-y divide-slate-700/60">
              {projects.map((p) => (
                <tr key={p.id} className="hover:bg-slate-800/40">
                  <td className="py-2.5"><Link href={`/projects/${p.id}`} className="font-medium text-accent hover:underline">{p.name}</Link></td>
                  <td className="py-2.5 font-mono text-xs text-slate-300">{p.target_url}</td>
                  <td className="py-2.5"><VerificationBadge status={p.verification_status} /></td>
                  <td className="py-2.5 text-slate-300">{SOURCE_LABEL[p.repo_type] || p.repo_type}</td>
                  <td className="py-2.5 text-info">{p.owner_email}</td>
                  <td className="py-2.5 text-info">{formatDate(p.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </>
  );
}

function AddProject({ onCancel }) {
  const router = useRouter();
  const [form, setForm] = useState({ name: '', target_url: '', language: '', source: 'NONE', repo_location: '', attest: false });
  const [file, setFile] = useState(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.type === 'checkbox' ? e.target.checked : e.target.value });

  async function submit(e) {
    e.preventDefault();
    setError('');
    if (form.source === 'ZIP' && file && file.size > 50 * 1024 * 1024) return setError('The ZIP is larger than 50 MB.');
    setBusy(true);
    try {
      const project = await api('/projects/', {
        method: 'POST',
        json: { name: form.name, target_url: form.target_url, language: form.language, attest: form.attest,
                repo_type: form.source === 'GIT' ? 'GIT' : 'NONE', repo_location: form.source === 'GIT' ? form.repo_location : '' },
      });
      if (form.source === 'ZIP' && file) {
        const body = new FormData();
        body.append('archive', file);
        try {
          await api(`/projects/${project.id}/source/`, { method: 'POST', body });
        } catch (err) {  // the project exists; let the user retry the upload from its page
          return router.push(`/projects/${project.id}?upload_error=${encodeURIComponent(err.message)}`);
        }
      }
      router.push(`/projects/${project.id}`);
    } catch (err) {
      setError(err.message);
      setBusy(false);
    }
  }

  return (
    <Card title="Add project">
      <form onSubmit={submit} className="grid gap-4 md:grid-cols-2">
        <Field label="Name"><input required maxLength={100} value={form.name} onChange={set('name')} className={inputClass} /></Field>
        <Field label="Target URL" hint="The running web app to scan, e.g. https://staging.example.com">
          <input required value={form.target_url} onChange={set('target_url')} placeholder="https://" className={`${inputClass} font-mono`} />
        </Field>
        <Field label="Language" hint="Used for code correlation and auto-generated patches.">
          <select value={form.language} onChange={set('language')} className={inputClass}>
            <option value="">Other / unknown</option><option value="PYTHON">Python</option><option value="PHP">PHP</option>
          </select>
        </Field>
        <Field label="Source code (for SAST)">
          <select value={form.source} onChange={set('source')} className={inputClass}>
            <option value="NONE">None (DAST, headers and Nmap only)</option>
            <option value="GIT">Public Git repository (https)</option>
            <option value="ZIP">Upload a ZIP (max 50 MB)</option>
          </select>
        </Field>
        {form.source === 'GIT' && (
          <Field label="Git URL" hint="GitHub, GitLab or Bitbucket over https. Cloned fresh for each scan.">
            <input required value={form.repo_location} onChange={set('repo_location')} placeholder="https://github.com/org/repo.git"
              className={`${inputClass} font-mono`} />
          </Field>
        )}
        {form.source === 'ZIP' && (
          <Field label="ZIP archive" hint="Never executed. Symlinks, encrypted and path-traversal entries are rejected.">
            <input required type="file" accept=".zip,application/zip" onChange={(e) => setFile(e.target.files[0] || null)}
              className="text-sm file:mr-3 file:rounded-md file:border-0 file:bg-slate-700 file:px-3 file:py-1.5 file:text-slate-100" />
          </Field>
        )}
        <div className="md:col-span-2 space-y-3">
          <label className="flex items-start gap-2 text-sm">
            <input type="checkbox" required checked={form.attest} onChange={set('attest')} className="mt-1" />
            <span>I own this application or have written permission to test it.</span>
          </label>
          <Notice>Public targets must prove ownership (DNS TXT record or token file) before scanning. Targets on the admin lab allowlist are ready at once.</Notice>
          <ErrorBox error={error} />
          <div className="flex gap-2">
            <Button disabled={busy}>{busy ? 'Saving…' : 'Register project'}</Button>
            <Button type="button" variant="secondary" onClick={onCancel}>Cancel</Button>
          </div>
        </div>
      </form>
    </Card>
  );
}
