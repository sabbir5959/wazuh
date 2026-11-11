import { NextResponse } from 'next/server';
import { SESSION_COOKIE } from '@/lib/auth/session';

export const dynamic = 'force-dynamic';

export async function POST() {
  const response = NextResponse.json({ status: 'ok' }, { headers: { 'Cache-Control': 'no-store' } });
  response.cookies.delete(SESSION_COOKIE);
  return response;
}
