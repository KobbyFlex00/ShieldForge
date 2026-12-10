'use client';

import { Fragment, useCallback, useEffect, useState } from 'react';
import { useUser } from '../../../components/AppShell';
import { Badge, Button, Card, ErrorBox, Field, Loading, Notice, formatDate, inputClass } from '../../../components/ui';
import { api, listOf } from '../../../lib/api';

// Screen 8: Admin console. Admins get all three tabs; Auditors get the audit log, read-only.
const ROLES = ['ADMIN', 'DEVELOPER', 'AUDITOR'];
const ROLE_LABEL = { ADMIN: 'Admin', DEVELOPER: 'Developer', AUDITOR: 'Auditor' };

export default function AdminConsole() {
  const user = useUser();
  const tabs = user.role === 'ADMIN' ? [['users', 'Users & roles'], ['allowlist', 'Target allowlist'], ['audit', 'Audit log']]
    : user.role === 'AUDITOR' ? [['audit', 'Audit log']] : [];
  const [tab, setTab] = useState(tabs[0]?.[0]);

  if (!tabs.length) return <ErrorBox error="The admin console is for Admins and Auditors." />;
  return (
    <>
      <div>
        <h1 className="text-2xl font-semibold">Admin console</h1>
        {user.role === 'AUDITOR' && <p className="text-sm text-info">Read-only: the audit trail of every security-relevant action.</p>}
      </div>
      {tabs.length > 1 && (
        <div role="tablist" className="flex gap-1 border-b border-slate-700/60">
          {tabs.map(([k, label]) => (
            <button key={k} role="tab" aria-selected={tab === k} onClick={() => setTab(k)}
              className={`-mb-px border-b-2 px-3 py-2 text-sm ${tab === k ? 'border-accent text-accent' : 'border-transparent text-slate-300 hover:text-slate-100'}`}>
              {label}
            </button>
          ))}
        </div>
      )}
      {tab === 'users' && <Users me={user} />}
      {tab === 'allowlist' && <Allowlist />}
      {tab === 'audit' && <AuditLog />}
    </>
  );
}

function Users({ me }) {
  const [users, setUsers] = useState(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState('');
  const [form, setForm] = useState({ full_name: '', email: '', role: 'DEVELOPER', password: '' });
  const [created, setCreated] = useState('');

  const load = useCallback(() => api('/admin/users/?page_size=200').then((d) => setUsers(listOf(d))).catch((e) => setError(e.message)), []);
  useEffect(() => { load(); }, [load]);

  async function update(u, change) {
    setBusy(u.id); setError('');
    try {
      const next = await api(`/admin/users/${u.id}/`, { method: 'PATCH', json: change });
      setUsers((list) => list.map((x) => (x.id === u.id ? { ...x, ...next } : x)));
    } catch (e) { setError(e.message); } finally { setBusy(''); }
  }

  async function create(e) {
    e.preventDefault();
    setBusy('new'); setError(''); setCreated('');
    try {
      const u = await api('/admin/users/', { method: 'POST', json: form });
      setForm({ full_name: '', email: '', role: 'DEVELOPER', password: '' });
      setCreated(`${u.email} created as ${ROLE_LABEL[u.role]}. Share the password with them privately.`);
      load();
    } catch (err) { setError(err.message); } finally { setBusy(''); }
  }

  return (
    <>
      <ErrorBox error={error} />
      <Card title="Users">
        {!users ? <Loading /> : (
          <table className="w-full text-sm">
            <thead className="text-left text-xs uppercase text-info">
              <tr><th className="pb-2">Name</th><th className="pb-2">Email</th><th className="pb-2">Role</th><th className="pb-2">Status</th><th className="pb-2">Added</th><th /></tr>
            </thead>
            <tbody className="divide-y divide-slate-700/60">
              {users.map((u) => {
                const self = u.id === me.id;
                return (
                  <tr key={u.id} className={u.is_active ? '' : 'opacity-60'}>
                    <td className="py-2.5">{u.full_name}{self && <span className="ml-2 text-xs text-info">(you)</span>}</td>
                    <td className="font-mono text-xs">{u.email}</td>
                    <td>
                      <select value={u.role} disabled={self || busy === u.id} aria-label={`Role for ${u.email}`}
                        title={self ? 'You cannot change your own role' : undefined}
                        onChange={(e) => update(u, { role: e.target.value })}
                        className="rounded-md border border-slate-600 bg-bg px-2 py-1 text-xs disabled:opacity-50">
                        {ROLES.map((r) => <option key={r} value={r}>{ROLE_LABEL[r]}</option>)}
                      </select>
                    </td>
                    <td>{u.is_active ? <Badge tone="ok">Active</Badge> : <Badge>Disabled</Badge>}</td>
                    <td className="text-slate-300">{formatDate(u.created_at)}</td>
                    <td className="text-right">
                      {!self && (
                        <Button variant={u.is_active ? 'danger' : 'secondary'} disabled={busy === u.id}
                          onClick={() => update(u, { is_active: !u.is_active })}>
                          {u.is_active ? 'Disable' : 'Enable'}
                        </Button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
        <p className="mt-3 text-xs text-info">Users are disabled, never deleted, so the audit trail keeps its history. A disabled user cannot sign in.</p>
      </Card>
      <Card title="Add a user">
        <form onSubmit={create} className="grid gap-3 md:grid-cols-2">
          <Field label="Full name"><input required maxLength={120} className={inputClass} value={form.full_name} onChange={(e) => setForm({ ...form, full_name: e.target.value })} /></Field>
          <Field label="Email"><input required type="email" className={inputClass} value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} /></Field>
          <Field label="Role">
            <select className={inputClass} value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
              {ROLES.map((r) => <option key={r} value={r}>{ROLE_LABEL[r]}</option>)}
            </select>
          </Field>
          <Field label="Initial password" hint="At least 10 characters; not a common password.">
            <input required type="password" minLength={10} autoComplete="new-password" className={inputClass} value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} />
          </Field>
          <div className="flex items-center gap-3 md:col-span-2">
            <Button type="submit" disabled={busy === 'new'}>{busy === 'new' ? 'Creating…' : 'Create user'}</Button>
            {created && <span className="text-sm text-ok">{created}</span>}
          </div>
        </form>
      </Card>
    </>
  );
}

function Allowlist() {
  const [items, setItems] = useState(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState('');
  const [pattern, setPattern] = useState('');
  const [lab, setLab] = useState(false);

  const load = useCallback(() => api('/admin/allowlist/?page_size=200').then((d) => setItems(listOf(d))).catch((e) => setError(e.message)), []);
  useEffect(() => { load(); }, [load]);

  async function toggle(i) {
    setBusy(i.id); setError('');
    try {
      const next = await api(`/admin/allowlist/${i.id}/`, { method: 'PATCH', json: { is_lab_target: !i.is_lab_target } });
      setItems((list) => list.map((x) => (x.id === i.id ? next : x)));
    } catch (e) { setError(e.message); } finally { setBusy(''); }
  }

  async function remove(i) {
    if (!window.confirm(`Remove ${i.pattern} from the allowlist? New scans of it will be refused.`)) return;
    setBusy(i.id); setError('');
    try { await api(`/admin/allowlist/${i.id}/`, { method: 'DELETE' }); setItems((list) => list.filter((x) => x.id !== i.id)); }
    catch (e) { setError(e.message); } finally { setBusy(''); }
  }

  async function add(e) {
    e.preventDefault();
    setBusy('new'); setError('');
    try { await api('/admin/allowlist/', { method: 'POST', json: { pattern, is_lab_target: lab } }); setPattern(''); setLab(false); load(); }
    catch (err) { setError(err.message); } finally { setBusy(''); }
  }

  return (
    <>
      <Notice>
        Public targets need domain verification. <strong>Lab mode</strong> lets a private or loopback host (like the demo app) be
        scanned without verification. Only enable it for machines you control. Cloud-metadata addresses are always refused.
      </Notice>
      <ErrorBox error={error} />
      <Card title="Allowlisted targets">
        {!items ? <Loading /> : !items.length ? <p className="text-sm text-info">No entries yet.</p> : (
          <ul className="divide-y divide-slate-700/60">
            {items.map((i) => (
              <li key={i.id} className="flex flex-wrap items-center gap-3 py-3">
                <span className="font-mono text-sm">{i.pattern}</span>
                <span className="text-xs text-info">added {formatDate(i.created_at)}</span>
                <label className="ml-auto inline-flex cursor-pointer items-center gap-2 text-sm">
                  <span className={i.is_lab_target ? 'text-medium' : 'text-info'}>Lab mode {i.is_lab_target ? 'on' : 'off'}</span>
                  <button role="switch" aria-checked={i.is_lab_target} aria-label={`Lab mode for ${i.pattern}`} disabled={busy === i.id}
                    onClick={() => toggle(i)}
                    className={`relative h-5 w-9 rounded-full transition disabled:opacity-50 ${i.is_lab_target ? 'bg-medium' : 'bg-slate-600'}`}>
                    <span className={`absolute top-0.5 h-4 w-4 rounded-full bg-white transition-all ${i.is_lab_target ? 'left-[18px]' : 'left-0.5'}`} />
                  </button>
                </label>
                <Button variant="danger" disabled={busy === i.id} onClick={() => remove(i)}>Remove</Button>
              </li>
            ))}
          </ul>
        )}
      </Card>
      <Card title="Add a target">
        <form onSubmit={add} className="flex flex-wrap items-end gap-3">
          <div className="min-w-[16rem] flex-1">
            <Field label="Hostname, IP address or CIDR block"><input required className={inputClass} value={pattern} onChange={(e) => setPattern(e.target.value)} placeholder="demo-target" /></Field>
          </div>
          <label className="mb-2 inline-flex items-center gap-2 text-sm"><input type="checkbox" checked={lab} onChange={(e) => setLab(e.target.checked)} /> Lab mode</label>
          <Button type="submit" disabled={busy === 'new'}>Add</Button>
        </form>
      </Card>
    </>
  );
}

function AuditLog() {
  const [rows, setRows] = useState(null);
  const [count, setCount] = useState(0);
  const [page, setPage] = useState(1);
  const [actions, setActions] = useState([]);
  const [f, setF] = useState({ action: '', user: '', entity_type: '' });
  const [applied, setApplied] = useState(f);
  const [error, setError] = useState('');
  const [open, setOpen] = useState(null);
  const SIZE = 50;

  useEffect(() => { api('/admin/audit-log/actions/').then((d) => setActions(d.actions)).catch(() => {}); }, []);
  useEffect(() => {
    const q = new URLSearchParams({ page, page_size: SIZE, ...Object.fromEntries(Object.entries(applied).filter(([, v]) => v)) });
    setRows(null);
    api(`/admin/audit-log/?${q}`).then((d) => { setRows(listOf(d)); setCount(d.count ?? 0); }).catch((e) => setError(e.message));
  }, [page, applied]);

  const apply = (e) => { e.preventDefault(); setPage(1); setApplied(f); };
  const pages = Math.max(1, Math.ceil(count / SIZE));

  return (
    <Card title="Audit log">
      <form onSubmit={apply} className="mb-4 flex flex-wrap items-end gap-2 text-sm">
        <select aria-label="Action" value={f.action} onChange={(e) => setF({ ...f, action: e.target.value })} className="rounded-md border border-slate-600 bg-bg px-2 py-1.5">
          <option value="">All actions</option>
          {actions.map((a) => <option key={a} value={a}>{a}</option>)}
        </select>
        <select aria-label="Entity type" value={f.entity_type} onChange={(e) => setF({ ...f, entity_type: e.target.value })} className="rounded-md border border-slate-600 bg-bg px-2 py-1.5">
          <option value="">All entities</option>
          {['user', 'project', 'scan', 'finding', 'allowlist'].map((t) => <option key={t} value={t}>{t}</option>)}
        </select>
        <input aria-label="User email contains" placeholder="User email contains…" value={f.user} onChange={(e) => setF({ ...f, user: e.target.value })}
          className="rounded-md border border-slate-600 bg-bg px-2 py-1.5" />
        <Button type="submit" variant="secondary">Filter</Button>
        <span className="ml-auto text-xs text-info">{count} entr{count === 1 ? 'y' : 'ies'}</span>
      </form>
      <ErrorBox error={error} />
      {!rows ? <Loading /> : !rows.length ? <p className="text-sm text-info">No entries match.</p> : (
        <table className="w-full text-sm">
          <thead className="text-left text-xs uppercase text-info">
            <tr><th className="pb-2">When</th><th className="pb-2">Who</th><th className="pb-2">Action</th><th className="pb-2">Entity</th><th className="pb-2">IP</th></tr>
          </thead>
          <tbody className="divide-y divide-slate-700/60">
            {rows.map((r) => (
              <Fragment key={r.id}>
                <tr onClick={() => setOpen(open === r.id ? null : r.id)} className="cursor-pointer hover:bg-slate-800/40">
                  <td className="whitespace-nowrap py-2 pr-3 text-slate-300">{formatDate(r.created_at)}</td>
                  <td className="pr-3 font-mono text-xs">{r.user_email || <span className="text-info">system</span>}</td>
                  <td className="pr-3"><span className={/FAILED|DENIED|REJECT/.test(r.action) ? 'text-critical' : ''}>{r.action}</span></td>
                  <td className="pr-3 text-xs text-slate-300">{r.entity_type}{r.entity_id && <span className="text-info"> {r.entity_id.slice(0, 8)}</span>}</td>
                  <td className="font-mono text-xs text-slate-300">{(r.ip_address || '').replace(/^::ffff:/, '')}</td>
                </tr>
                {open === r.id && r.details && (
                  <tr><td colSpan={5} className="pb-3">
                    <pre className="overflow-x-auto rounded-md border border-slate-700 bg-slate-950 p-2 font-mono text-xs text-slate-300">{JSON.stringify(r.details, null, 2)}</pre>
                  </td></tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
      )}
      {pages > 1 && (
        <div className="mt-4 flex items-center justify-end gap-2 text-sm">
          <Button variant="secondary" disabled={page <= 1} onClick={() => setPage(page - 1)}>Newer</Button>
          <span className="text-info">Page {page} of {pages}</span>
          <Button variant="secondary" disabled={page >= pages} onClick={() => setPage(page + 1)}>Older</Button>
        </div>
      )}
      <p className="mt-3 text-xs text-info">Click a row for its details. Entries cannot be edited or deleted.</p>
    </Card>
  );
}
