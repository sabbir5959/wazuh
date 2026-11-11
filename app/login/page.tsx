import { Suspense } from 'react';
import { LoginPage } from '@/components/auth/login-page';

export const metadata = { title: 'Sign in · SOC Dashboard' };

export default function Page() {
  return (
    <Suspense>
      <LoginPage />
    </Suspense>
  );
}
