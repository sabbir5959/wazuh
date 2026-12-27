import { Suspense } from 'react';
import { AttacksPage } from '@/components/security/attacks-page';

export default function Page() {
  return (
    <Suspense fallback={null}>
      <AttacksPage />
    </Suspense>
  );
}
