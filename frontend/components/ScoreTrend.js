'use client';

import { useEffect, useMemo, useRef, useState } from 'react';
import { ScoreBadge, formatDate } from './ui';

// Categorical palette (dark steps), validated against the card surface #1E293B: lightness band, chroma, CVD and
// normal-vision separation, 3:1 contrast all pass. Colour follows the project (fixed slot by its position in the
// summary's name-sorted list of projects with trend points), never its rank on screen. A 9th folds into the table.
export const SERIES = ['#338ced', '#e76624', '#00a888', '#d28e05', '#e24d8b', '#0aac23', '#9887ef', '#eb6263'];

const H = 240, PAD = { top: 12, right: 16, bottom: 28, left: 36 };

export default function ScoreTrend({ points, projects }) {
  const box = useRef(null);
  const [width, setWidth] = useState(640);
  const [hover, setHover] = useState(null);
  const [table, setTable] = useState(false);

  useEffect(() => {
    const ro = new ResizeObserver(([e]) => setWidth(Math.max(320, Math.floor(e.contentRect.width))));
    if (box.current) ro.observe(box.current);
    return () => ro.disconnect();
  }, [points.length]);

  // Slots go to projects that have trend points, in the summary's name order, so a project keeps its colour while
  // others come and go only when the set of scanned projects changes. Past 8, the rest are listed in the table view.
  const trended = useMemo(() => projects.filter((p) => points.some((t) => t.project_id === p.id)), [projects, points]);
  const color = useMemo(() => Object.fromEntries(trended.slice(0, SERIES.length).map((p, i) => [p.id, SERIES[i]])), [trended]);
  const hidden = Math.max(0, trended.length - SERIES.length);
  const series = useMemo(() => {
    const by = {};
    for (const p of points) if (color[p.project_id]) (by[p.project_id] ||= []).push({ ...p, t: new Date(p.completed_at).getTime() });
    return projects.filter((p) => by[p.id]).map((p) => ({ id: p.id, name: p.name, color: color[p.id], pts: by[p.id] }));
  }, [points, projects, color]);

  if (!points.length) {
    return <p className="py-10 text-center text-sm text-info">No scored scans in the last 90 days. Run a full scan to start the trend.</p>;
  }

  const ts = points.map((p) => new Date(p.completed_at).getTime());
  let t0 = Math.min(...ts), t1 = Math.max(...ts);
  if (t1 - t0 < 864e5) { t0 -= 432e5; t1 += 432e5; }  // a single day: give the axis some width
  const iw = width - PAD.left - PAD.right, ih = H - PAD.top - PAD.bottom;
  const x = (t) => PAD.left + ((t - t0) / (t1 - t0)) * iw;
  const y = (s) => PAD.top + (1 - s / 100) * ih;
  const fmt = (t) => new Date(t).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
  // Up to 4 date ticks, never the same label twice (a short span would otherwise repeat "Dec 10").
  const ticks = [];
  for (let i = 0; i < 4; i++) {
    const t = t0 + ((t1 - t0) * i) / 3;
    if (!ticks.some((u) => fmt(u) === fmt(t))) ticks.push(t);
  }
  if (ticks.length === 1) ticks[0] = (t0 + t1) / 2;
  const all = series.flatMap((s) => s.pts.map((p) => ({ ...p, s })));

  // Selective direct labels: each line's latest score (with its name when there are several), pushed apart so
  // lines that end close together never print on top of each other.
  const labels = series.length > 4 ? [] : series.map((s) => {
    const last = s.pts[s.pts.length - 1];
    const right = x(last.t) > width - 170;
    return { id: s.id, x: x(last.t) + (right ? -10 : 10), anchor: right ? 'end' : 'start', want: y(last.score),
             text: `${last.score}${series.length > 1 ? ` ${s.name}` : ''}` };
  }).sort((a, b) => a.want - b.want);
  const GAP = 15, top = PAD.top + 6, bottom = PAD.top + ih - 6;
  labels.forEach((l, i) => { l.y = Math.max(l.want, i ? labels[i - 1].y + GAP : top); });
  for (let i = labels.length - 1; i >= 0; i--) {  // then pull back up if the stack ran off the bottom
    labels[i].y = Math.min(labels[i].y, i === labels.length - 1 ? bottom : labels[i + 1].y - GAP);
  }

  function onMove(e) {
    const r = e.currentTarget.getBoundingClientRect();
    const mx = e.clientX - r.left, my = e.clientY - r.top;
    let best = null, d = Infinity;
    for (const p of all) {
      const dd = Math.hypot(x(p.t) - mx, (y(p.score) - my) * 0.5);  // favour the nearest date
      if (dd < d) { d = dd; best = p; }
    }
    setHover(d < 60 ? best : null);
  }

  return (
    <div ref={box}>
      <div className="mb-3 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-300">
        {series.length > 1 && series.map((s) => (
          <span key={s.id} className="inline-flex items-center gap-1.5">
            <span className="inline-block h-0.5 w-4 rounded" style={{ background: s.color }} />{s.name}
          </span>
        ))}
        {hidden > 0 && !table && <span className="text-info">+{hidden} more project{hidden === 1 ? '' : 's'} in the table view</span>}
        <button onClick={() => setTable(!table)} className="ml-auto text-accent hover:underline">{table ? 'Show chart' : 'Show as table'}</button>
      </div>
      {table ? (
        <table className="w-full text-sm">
          <thead className="text-left text-xs uppercase text-info"><tr><th className="pb-2">Finished</th><th className="pb-2">Project</th><th className="pb-2">Score</th></tr></thead>
          <tbody className="divide-y divide-slate-700/60">
            {[...points].reverse().map((p) => (
              <tr key={p.scan_id}><td className="py-1.5">{formatDate(p.completed_at)}</td><td>{p.project_name}</td><td><ScoreBadge score={p.score} /></td></tr>
            ))}
          </tbody>
        </table>
      ) : (
        <div className="relative">
          <svg width={width} height={H} role="img" aria-label="Security score per project over the last 90 days"
            onMouseMove={onMove} onMouseLeave={() => setHover(null)}>
            {[0, 25, 50, 75, 100].map((v) => (
              <g key={v}>
                <line x1={PAD.left} x2={width - PAD.right} y1={y(v)} y2={y(v)} stroke="#334155" strokeWidth="1" strokeDasharray={v ? '2 4' : ''} />
                <text x={PAD.left - 8} y={y(v)} dy="0.32em" textAnchor="end" fontSize="11" fill="#94A3B8">{v}</text>
              </g>
            ))}
            {ticks.map((t, i) => (
              <text key={i} x={x(t)} y={H - 8} textAnchor={ticks.length === 1 ? 'middle' : i === 0 ? 'start' : i === ticks.length - 1 ? 'end' : 'middle'} fontSize="11" fill="#94A3B8">{fmt(t)}</text>
            ))}
            {hover && <line x1={x(hover.t)} x2={x(hover.t)} y1={PAD.top} y2={PAD.top + ih} stroke="#64748B" strokeWidth="1" />}
            {series.map((s) => (
              <g key={s.id}>
                {s.pts.length > 1 && (
                  <polyline fill="none" stroke={s.color} strokeWidth="2" strokeLinejoin="round" strokeLinecap="round"
                    points={s.pts.map((p) => `${x(p.t)},${y(p.score)}`).join(' ')} />
                )}
                {s.pts.map((p) => (
                  <circle key={p.scan_id} cx={x(p.t)} cy={y(p.score)} r={hover?.scan_id === p.scan_id ? 6 : 4}
                    fill={s.color} stroke="#1E293B" strokeWidth="2" />
                ))}
              </g>
            ))}
            {labels.map((l) => (
              <text key={l.id} x={l.x} y={l.y} dy="0.32em" textAnchor={l.anchor} fontSize="12" fontWeight="600" fill="#E2E8F0">{l.text}</text>
            ))}
          </svg>
          {hover && (
            <div className="pointer-events-none absolute z-10 rounded-md border border-slate-600 bg-bg px-3 py-2 text-xs shadow-lg"
              style={{ left: Math.min(x(hover.t) + 12, width - 190), top: Math.max(0, y(hover.score) - 56) }}>
              <div className="flex items-center gap-1.5 font-medium text-slate-100">
                <span className="inline-block h-2 w-2 rounded-full" style={{ background: hover.s.color }} />{hover.s.name}
              </div>
              <div className="mt-0.5 text-slate-300">Score <span className="font-semibold text-slate-100">{hover.score}</span> · {formatDate(hover.completed_at)}</div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
