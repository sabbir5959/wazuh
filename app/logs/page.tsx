import { Suspense } from 'react';
import { DiscoverPage } from '@/components/discover/discover-page';

export default function LogsRoute() {
  return (
    <Suspense>
      <DiscoverPage />
    </Suspense>
  );
}
