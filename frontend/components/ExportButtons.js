'use client';

import { useState } from 'react';
import { download } from '../lib/api';
import { Button } from './ui';

// Screen 9: available to every role, Auditors included.
export default function ExportButtons({ scanId, disabled }) {
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');
  const go = async (fmt) => {
    setBusy(fmt);
    setError('');
    try {
      await download(`/scans/${scanId}/report/${fmt}/`, `shieldforge-report.${fmt}`);
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy('');
    }
  };
  return (
    <span className="inline-flex items-center gap-2">
      {error && <span role="alert" className="text-xs text-critical">{error}</span>}
      <Button variant="secondary" disabled={disabled || !!busy} onClick={() => go('pdf')}>{busy === 'pdf' ? 'Preparing…' : 'Export PDF'}</Button>
      <Button variant="secondary" disabled={disabled || !!busy} onClick={() => go('json')}>{busy === 'json' ? 'Preparing…' : 'Export JSON'}</Button>
    </span>
  );
}
