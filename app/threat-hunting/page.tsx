import { Suspense } from 'react';
import { ThreatHuntingPage } from '@/components/security/threat-hunting/threat-hunting-page';

export default function ThreatHuntingRoute() {
  return (
    <Suspense>
      <ThreatHuntingPage view="dashboard" />
    </Suspense>
  );
}
