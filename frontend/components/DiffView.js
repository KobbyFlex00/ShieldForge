'use client';

// Git-style unified diff with old/new line numbers, red removals and green additions (Doc 04 Screen 3).
export function parseDiff(diff) {
  const rows = [];
  let oldNo = 0, newNo = 0;
  for (const line of (diff || '').replace(/\r\n/g, '\n').split('\n')) {
    if (line.startsWith('--- ') || line.startsWith('+++ ')) { rows.push({ kind: 'file', text: line }); continue; }
    const hunk = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(line);
    if (hunk) { oldNo = +hunk[1]; newNo = +hunk[2]; rows.push({ kind: 'hunk', text: line }); continue; }
    if (line.startsWith('+')) rows.push({ kind: 'add', newNo: newNo++, text: line.slice(1) });
    else if (line.startsWith('-')) rows.push({ kind: 'del', oldNo: oldNo++, text: line.slice(1) });
    else if (line.startsWith(' ')) rows.push({ kind: 'ctx', oldNo: oldNo++, newNo: newNo++, text: line.slice(1) });
  }
  return rows;
}

const ROW = { add: 'bg-ok/10', del: 'bg-critical/10', hunk: 'bg-accent/10 text-accent', file: 'text-info', ctx: '' };
const SIGN = { add: '+', del: '−', ctx: ' ' };

export default function DiffView({ diff }) {
  const rows = parseDiff(diff);
  return (
    <div className="overflow-x-auto rounded-lg border border-slate-700 bg-slate-950 font-mono text-xs leading-5">
      <table className="w-full border-collapse">
        <tbody>
          {rows.map((r, i) => (r.kind === 'file' || r.kind === 'hunk') ? (
            <tr key={i} className={ROW[r.kind]}><td colSpan={4} className="px-3 py-0.5">{r.text}</td></tr>
          ) : (
            <tr key={i} className={ROW[r.kind]}>
              <td className="w-10 select-none px-2 text-right text-slate-600">{r.oldNo ?? ''}</td>
              <td className="w-10 select-none px-2 text-right text-slate-600">{r.newNo ?? ''}</td>
              <td className={`w-4 select-none ${r.kind === 'add' ? 'text-ok' : r.kind === 'del' ? 'text-critical' : ''}`}>{SIGN[r.kind]}</td>
              <td className={`whitespace-pre pr-4 ${r.kind === 'add' ? 'text-emerald-200' : r.kind === 'del' ? 'text-red-200' : 'text-slate-300'}`}>{r.text}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
