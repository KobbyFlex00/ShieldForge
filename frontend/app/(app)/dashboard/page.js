'use client';

import { useUser } from '../../../components/AppShell';
import ScanHistory from '../../../components/ScanHistory';
import { ButtonLink, Card } from '../../../components/ui';
import { canWrite } from '../../../lib/api';

// Screen 1's KPI cards and trend chart arrive with GET /dashboard/summary/ in a later UI batch.
export default function Dashboard() {
  const user = useUser();
  return (
    <>
      <div className="flex items-end justify-between">
        <div>
          <h1 className="text-2xl font-semibold">Dashboard</h1>
          <p className="text-sm text-info">Welcome back, {user.full_name}.</p>
        </div>
        {canWrite(user) && <ButtonLink href="/scans/new">New scan</ButtonLink>}
      </div>
      <Card title="Recent scan activity" actions={<ButtonLink variant="secondary" href="/scans">All scans</ButtonLink>}>
        <ScanHistory limit={10} />
      </Card>
    </>
  );
}
