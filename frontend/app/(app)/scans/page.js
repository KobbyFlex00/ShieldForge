'use client';

import { useUser } from '../../../components/AppShell';
import ScanHistory from '../../../components/ScanHistory';
import { ButtonLink, Card } from '../../../components/ui';
import { canWrite } from '../../../lib/api';

export default function ScansPage() {
  const user = useUser();
  return (
    <>
      <div className="flex items-end justify-between">
        <div>
          <h1 className="text-2xl font-semibold">Scans</h1>
          <p className="text-sm text-info">Every scan with its Security Score. Partial means a scanner failed, so results may be incomplete.</p>
        </div>
        {canWrite(user) && <ButtonLink href="/scans/new">New scan</ButtonLink>}
      </div>
      <Card><ScanHistory limit={100} /></Card>
    </>
  );
}
