'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { useEffect, useState } from 'react';
import { api } from '../lib/api';

export const ALERTS_CHANGED = 'sf-alerts-changed';  // dispatched by the alerts page after marking read

// Top-bar bell: unread alert count, refreshed every 30 s, on navigation and when alerts are marked read.
export default function AlertBell() {
  const pathname = usePathname();
  const [unread, setUnread] = useState(0);

  useEffect(() => {
    let stopped = false;
    const load = () => api('/alerts/unread-count/').then((d) => !stopped && setUnread(d.unread)).catch(() => {});
    load();
    const timer = setInterval(load, 30000);
    window.addEventListener(ALERTS_CHANGED, load);
    return () => { stopped = true; clearInterval(timer); window.removeEventListener(ALERTS_CHANGED, load); };
  }, [pathname]);

  const active = pathname.startsWith('/alerts');
  return (
    <Link href="/alerts" title={unread ? `${unread} unread alert${unread > 1 ? 's' : ''}` : 'Alerts'}
      aria-label={`Alerts${unread ? `, ${unread} unread` : ''}`}
      className={`relative rounded-md p-1.5 ${active ? 'bg-accent/15 text-accent' : 'text-slate-300 hover:bg-slate-800'}`}>
      <svg viewBox="0 0 24 24" className="h-5 w-5" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true">
        <path strokeLinecap="round" strokeLinejoin="round"
          d="M14.857 17.082a23.848 23.848 0 0 0 5.454-1.31A8.967 8.967 0 0 1 18 9.75V9A6 6 0 0 0 6 9v.75a8.967 8.967 0 0 1-2.312 6.022c1.733.64 3.56 1.085 5.455 1.31m5.714 0a24.255 24.255 0 0 1-5.714 0m5.714 0a3 3 0 1 1-5.714 0" />
      </svg>
      {unread > 0 && (
        <span className="absolute -right-1 -top-1 min-w-[1.1rem] rounded-full bg-critical px-1 text-center text-[10px] font-bold leading-[1.1rem] text-white">
          {unread > 99 ? '99+' : unread}
        </span>
      )}
    </Link>
  );
}
