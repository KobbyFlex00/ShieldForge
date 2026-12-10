'use client';

import Link from 'next/link';
import { useState } from 'react';

const SEVERITY = {
  CRITICAL: 'bg-critical/15 text-critical border-critical/40',
  HIGH: 'bg-high/15 text-high border-high/40',
  MEDIUM: 'bg-medium/15 text-medium border-medium/40',
  LOW: 'bg-low/15 text-low border-low/40',
  INFO: 'bg-info/15 text-info border-info/40',
};
const TONES = {
  ok: 'bg-ok/15 text-ok border-ok/40',
  warn: 'bg-medium/15 text-medium border-medium/40',
  bad: 'bg-critical/15 text-critical border-critical/40',
  info: 'bg-low/15 text-low border-low/40',
  muted: 'bg-info/10 text-info border-info/30',
  accent: 'bg-accent/15 text-accent border-accent/40',
};

export function Badge({ tone = 'muted', children, title }) {
  return (
    <span title={title}
      className={`inline-flex items-center rounded border px-1.5 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${TONES[tone]}`}>
      {children}
    </span>
  );
}

export function SeverityBadge({ severity }) {
  return (
    <span className={`inline-flex items-center rounded border px-1.5 py-0.5 text-[11px] font-semibold tracking-wide ${SEVERITY[severity] || SEVERITY.INFO}`}>
      {severity}
    </span>
  );
}

const VERIFICATION = { VERIFIED: ['ok', 'Verified'], LAB_MODE: ['info', 'Lab mode'], UNVERIFIED: ['warn', 'Unverified'] };
export function VerificationBadge({ status }) {
  const [tone, label] = VERIFICATION[status] || ['muted', status];
  return <Badge tone={tone}>{label}</Badge>;
}

const SCAN_STATUS = { QUEUED: 'muted', RUNNING: 'accent', COMPLETED: 'ok', PARTIAL: 'warn', FAILED: 'bad' };
export function ScanStatusBadge({ status }) {
  return (
    <Badge tone={SCAN_STATUS[status] || 'muted'}
      title={status === 'PARTIAL' ? 'At least one scanner failed; results may be incomplete.' : undefined}>
      {status === 'PARTIAL' ? '⚠ Partial' : status.toLowerCase()}
    </Badge>
  );
}

export function Card({ title, actions, children, className = '' }) {
  return (
    <section className={`rounded-xl border border-slate-700/60 bg-surface p-5 ${className}`}>
      {(title || actions) && (
        <header className="mb-4 flex items-center justify-between gap-3">
          {title && <h2 className="font-semibold">{title}</h2>}
          {actions && <div className="flex items-center gap-2">{actions}</div>}
        </header>
      )}
      {children}
    </section>
  );
}

const BUTTON = {
  primary: 'bg-accent text-white hover:bg-blue-500',
  secondary: 'border border-slate-600 text-slate-200 hover:bg-slate-700/60',
  danger: 'border border-critical/50 text-critical hover:bg-critical/10',
};
export function Button({ variant = 'primary', className = '', ...props }) {
  return (
    <button {...props}
      className={`rounded-md px-3 py-1.5 text-sm font-medium transition disabled:cursor-not-allowed disabled:opacity-50 ${BUTTON[variant]} ${className}`} />
  );
}
export function ButtonLink({ variant = 'primary', className = '', ...props }) {
  return <Link {...props} className={`inline-block rounded-md px-3 py-1.5 text-sm font-medium transition ${BUTTON[variant]} ${className}`} />;
}

export function ErrorBox({ error }) {
  if (!error) return null;
  return <p role="alert" className="rounded-md border border-critical/40 bg-critical/10 px-3 py-2 text-sm text-critical">{error}</p>;
}

export function Notice({ tone = 'info', children }) {
  const c = { info: 'border-low/40 bg-low/10 text-low', warn: 'border-medium/40 bg-medium/10 text-medium', ok: 'border-ok/40 bg-ok/10 text-ok' };
  return <div className={`rounded-md border px-3 py-2 text-sm ${c[tone]}`}>{children}</div>;
}

export function Loading({ label = 'Loading…' }) {
  return <p className="text-sm text-info">{label}</p>;
}

export function CopyButton({ text, label = 'Copy' }) {
  const [done, setDone] = useState(false);
  return (
    <Button type="button" variant="secondary" className="px-2 py-1 text-xs"
      onClick={async () => { await navigator.clipboard.writeText(text); setDone(true); setTimeout(() => setDone(false), 1500); }}>
      {done ? 'Copied' : label}
    </Button>
  );
}

export function Field({ label, hint, children }) {
  return (
    <label className="block text-sm">
      <span className="text-slate-300">{label}</span>
      <div className="mt-1">{children}</div>
      {hint && <span className="mt-1 block text-xs text-info">{hint}</span>}
    </label>
  );
}
export const inputClass = 'w-full rounded-md border border-slate-600 bg-bg px-3 py-2 text-sm focus:border-accent focus:outline-none';

export function formatDate(iso) {
  if (!iso) return '—';
  return new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

export function duration(start, end) {
  if (!start) return '';
  const s = Math.max(0, Math.round(((end ? new Date(end) : new Date()) - new Date(start)) / 1000));
  return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${String(s % 60).padStart(2, '0')}s`;
}

export function ScoreBadge({ score }) {
  if (score === null || score === undefined) return <span className="text-info">—</span>;
  const tone = score >= 90 ? 'text-ok' : score >= 70 ? 'text-low' : score >= 40 ? 'text-medium' : 'text-critical';
  return <span className={`font-semibold tabular-nums ${tone}`}>{score}</span>;
}

export function SeverityCounts({ counts }) {
  if (!counts) return null;
  return (
    <span className="inline-flex gap-1.5 tabular-nums text-xs">
      {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((s) => (
        <span key={s} title={s.toLowerCase()} className={counts[s] ? { CRITICAL: 'text-critical', HIGH: 'text-high', MEDIUM: 'text-medium', LOW: 'text-low' }[s] : 'text-slate-600'}>
          {s[0]}{counts[s] || 0}
        </span>
      ))}
    </span>
  );
}

const FINDING_STATUS = {
  OPEN: ['bad', 'Open'], FIX_CLAIMED: ['warn', 'Fix claimed'],
  VERIFIED_FIXED: ['ok', '✓ Verified fixed'], FALSE_POSITIVE: ['muted', 'False positive'],
};
export function FindingStatusBadge({ status }) {
  const [tone, label] = FINDING_STATUS[status] || ['muted', status];
  return <Badge tone={tone}>{label}</Badge>;
}

export function findingLocation(f) {
  if (f.file_path) return (f.line_number ? `${f.file_path}:${f.line_number}` : f.file_path) + (f.parameter ? ` [${f.parameter}]` : '');
  return [f.endpoint_url, f.parameter && `[${f.parameter}]`].filter(Boolean).join(' ');
}
