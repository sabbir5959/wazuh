import { Suspense } from 'react';
import { ThreatHuntingPage } from '@/components/security/threat-hunting/threat-hunting-page';

export default function ThreatHuntingEventsRoute() {
  return (
    <Suspense>
      <ThreatHuntingPage view="events" />
    </Suspense>
  );
}
