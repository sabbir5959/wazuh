import { Suspense } from 'react';
import { InvestigationsPage } from '@/components/investigations/investigations-page';

export default function InvestigationsRoute() {
  return (
    <Suspense>
      <InvestigationsPage />
    </Suspense>
  );
}
