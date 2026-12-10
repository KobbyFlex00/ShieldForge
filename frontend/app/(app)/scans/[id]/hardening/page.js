'use client';

import Link from 'next/link';
import { useParams } from 'next/navigation';
import { useEffect, useMemo, useState } from 'react';
import { CopyButton, Card, ErrorBox, Loading, Notice, SeverityBadge } from '../../../../../components/ui';
import { api, listOf } from '../../../../../lib/api';

// The auditor's recommended_config has one block per platform, each starting "# Nginx (...)", "# PHP", …
function configSections(text) {
  const out = {};
  let key = null;
  for (const line of (text || '').split('\n')) {
    const m = /^#\s*(Nginx|Apache|PHP|Python)\b/i.exec(line);
    if (m) { key = m[1].toLowerCase(); out[key] = out[key] || []; continue; }
    if (key && line.trim()) out[key].push(line);
  }
  return out;
}

const PLATFORMS = [['nginx', 'Nginx'], ['apache', 'Apache'], ['php', 'PHP'], ['python', 'Python']];

export default function HardeningLab() {
  const { id } = useParams();
  const [scan, setScan] = useState(null);
  const [items, setItems] = useState(null);
  const [error, setError] = useState('');
  const [open, setOpen] = useState({});

  useEffect(() => {
    Promise.all([api(`/scans/${id}/`), api(`/scans/${id}/header-audits/?page_size=200`)])
      .then(([s, a]) => { setScan(s); setItems(listOf(a)); }).catch((e) => setError(e.message));
  }, [id]);

  const failing = useMemo(() => (items || []).filter((i) => !i.is_compliant), [items]);
  const bundles = useMemo(() => Object.fromEntries(PLATFORMS.map(([k]) => {
    const lines = failing.flatMap((i) => (configSections(i.recommended_config)[k] || []).map((l) => l));
    return [k, lines.length ? `# ShieldForge hardening fixes (${k})\n${[...new Set(lines)].join('\n')}\n` : ''];
  })), [failing]);

  if (error) return <ErrorBox error={error} />;
  if (!items || !scan) return <Loading />;
  const headers = items.filter((i) => i.item_type === 'HEADER'), cookies = items.filter((i) => i.item_type === 'COOKIE');

  return (
    <>
      <div>
        <p className="text-sm text-info"><Link href={`/scans/${scan.id}`} className="hover:text-accent">← Scan {scan.id.slice(0, 8)}</Link> · {scan.project_name}</p>
        <h1 className="mt-1 text-2xl font-semibold">Header & cookie hardening lab</h1>
        <p className="text-sm text-info">Live response headers and cookie flags from <span className="font-mono">{scan.target_url}</span>.</p>
      </div>
      {!items.length ? <Notice>This scan did not run the header audit.</Notice> : (
        <>
          <Card title={`${items.length - failing.length} of ${items.length} checks pass`}
            actions={PLATFORMS.filter(([k]) => bundles[k]).map(([k, label]) => <CopyButton key={k} text={bundles[k]} label={`Copy ${label} config`} />)}>
            <div className="h-2 overflow-hidden rounded-full bg-slate-700">
              <div className="h-full bg-ok" style={{ width: `${Math.round(100 * (items.length - failing.length) / items.length)}%` }} />
            </div>
            {failing.length ? <p className="mt-3 text-xs text-info">Each Copy button gathers the fixes for every failing check into one snippet for that platform.</p>
              : <p className="mt-3 text-sm text-ok">Everything passes. Nothing to change.</p>}
          </Card>
          {[['Security headers', headers], ['Cookies', cookies]].map(([title, list]) => list.length > 0 && (
            <Card key={title} title={title}>
              <ul className="divide-y divide-slate-700/60">
                {list.map((i) => {
                  const sections = configSections(i.recommended_config);
                  return (
                    <li key={i.id} className="py-3">
                      <button className="flex w-full items-start gap-3 text-left" onClick={() => setOpen({ ...open, [i.id]: !open[i.id] })}
                        aria-expanded={!!open[i.id]} disabled={i.is_compliant && !i.recommended_config}>
                        <span className={`mt-0.5 text-lg leading-none ${i.is_compliant ? 'text-ok' : 'text-critical'}`}>{i.is_compliant ? '✓' : '✗'}</span>
                        <span className="flex-1">
                          <span className="font-mono text-sm">{i.header_name}</span>
                          <span className="mt-0.5 block break-all font-mono text-xs text-info">{i.observed_value || '(missing)'}</span>
                        </span>
                        {!i.is_compliant && i.severity && <SeverityBadge severity={i.severity} />}
                        {!i.is_compliant && <span className="text-xs text-accent">{open[i.id] ? 'Hide fix' : 'Show fix'}</span>}
                      </button>
                      {open[i.id] && (
                        <div className="mt-3 grid gap-3 pl-8 md:grid-cols-2">
                          {PLATFORMS.filter(([k]) => sections[k]).map(([k, label]) => (
                            <div key={k}>
                              <div className="mb-1 flex items-center justify-between text-xs text-info">{label}<CopyButton text={sections[k].join('\n')} /></div>
                              <pre className="overflow-x-auto rounded-md border border-slate-700 bg-slate-950 p-2 font-mono text-xs text-slate-300">{sections[k].join('\n')}</pre>
                            </div>
                          ))}
                        </div>
                      )}
                    </li>
                  );
                })}
              </ul>
            </Card>
          ))}
        </>
      )}
    </>
  );
}
