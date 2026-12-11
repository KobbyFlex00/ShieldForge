'use client';

import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import { createContext, useContext, useEffect, useState } from 'react';
import { canWrite, getUser, logout, restoreSession } from '../lib/api';
import AlertBell from './AlertBell';

const UserContext = createContext(null);
export const useUser = () => useContext(UserContext);

const NAV = [
  { href: '/dashboard', label: 'Dashboard' },
  { href: '/projects', label: 'Projects' },
  { href: '/scans', label: 'Scans' },
  { href: '/admin', label: 'Admin', roles: ['ADMIN', 'AUDITOR'] },  // Screen 8; Auditors see the audit log only
];

export default function AppShell({ children }) {
  const router = useRouter();
  const pathname = usePathname();
  const [user, setUser] = useState(null);

  useEffect(() => {
    (async () => {
      if (!(await restoreSession())) return router.replace('/login');
      setUser(getUser());
    })();
  }, [router]);

  if (!user) return <main className="p-8 text-sm text-info">Loading…</main>;

  return (
    <UserContext.Provider value={user}>
      <div className="min-h-screen">
        <header className="sticky top-0 z-10 border-b border-slate-800 bg-bg/90 backdrop-blur">
          <div className="mx-auto flex max-w-6xl items-center gap-6 px-6 py-3">
            <Link href="/dashboard" className="font-semibold tracking-tight">
              <span className="text-accent">▲</span> ShieldForge
            </Link>
            <nav className="flex gap-1 text-sm">
              {NAV.filter((n) => !n.roles || n.roles.includes(user.role)).map((n) => {
                const active = pathname === n.href || pathname.startsWith(`${n.href}/`);
                return (
                  <Link key={n.href} href={n.href}
                    className={`rounded-md px-3 py-1.5 ${active ? 'bg-accent/15 text-accent' : 'text-slate-300 hover:bg-slate-800'}`}>
                    {n.label}
                  </Link>
                );
              })}
            </nav>
            <div className="ml-auto flex items-center gap-3 text-sm">
              <AlertBell />
              <span className="text-info">{user.full_name} · <span className="text-slate-300">{user.role.toLowerCase()}</span></span>
              <button onClick={async () => { await logout(); router.replace('/login'); }}
                className="rounded-md border border-slate-700 px-2.5 py-1 text-xs hover:bg-slate-800">Sign out</button>
            </div>
          </div>
          {!canWrite(user) && (
            <div className="border-t border-slate-800 bg-low/10 py-1 text-center text-xs text-low">
              Read-only auditor session: scans, triage and project changes are disabled.
            </div>
          )}
        </header>
        <main className="mx-auto max-w-6xl space-y-6 px-6 py-8">{children}</main>
      </div>
    </UserContext.Provider>
  );
}
