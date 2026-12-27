import { Suspense } from 'react';
import { IntroSplash } from '@/components/auth/intro-splash';
import { LoginPage } from '@/components/auth/login-page';

export const metadata = { title: 'Sign in · SOC Dashboard' };

export default function Page() {
  return (
    <Suspense>
      {/* Plays once per tab, over the form, then gets out of the way. */}
      <IntroSplash />
      <LoginPage />
    </Suspense>
  );
}
