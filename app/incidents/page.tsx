import { Suspense } from 'react';
import { IncidentsPage } from '@/components/incidents/incidents-page';

export default function IncidentsRoute() {
  return (
    <Suspense>
      <IncidentsPage />
    </Suspense>
  );
}
