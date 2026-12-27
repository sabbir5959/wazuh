import { Suspense } from 'react';
import { VulnerabilitiesPage as VulnerabilitiesDashboard } from '@/components/security/vulnerabilities-page';

// The dashboard reads its opening filters from the URL, which Next needs a boundary around before
// it can prerender this route.
export default function VulnerabilitiesEventsPage() {
  return (
    <Suspense fallback={null}>
      <VulnerabilitiesDashboard />
    </Suspense>
  );
}
