import { NextResponse, type NextRequest } from 'next/server';
import { AuthInputError, AuthNotFoundError } from './store';
import { cookieOptions, createSessionToken, SESSION_COOKIE } from './session';

// Shared bits for the auth, users and roles API routes.

const json = (body: unknown, status = 200) => NextResponse.json(body, { status, headers: { 'Cache-Control': 'no-store' } });
export const ok = (body: Record<string, unknown> = {}) => json({ status: 'ok', ...body });
export const fail = (message: string, status = 400) => json({ status: 'error', message }, status);

// A JSON content type makes browsers preflight cross-site writes, which these APIs never allow.
export async function readBody(request: NextRequest): Promise<Record<string, unknown>> {
  if (!request.headers.get('content-type')?.includes('application/json')) throw new AuthInputError('Content-Type must be application/json');
  const body = await request.json().catch(() => { throw new AuthInputError('Invalid JSON body'); });
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new AuthInputError('Body must be a JSON object');
  return body as Record<string, unknown>;
}

export function authError(error: unknown, label: string) {
  if (error instanceof AuthInputError) return fail(error.message, 400);
  if (error instanceof AuthNotFoundError) return fail(error.message, 404);
  console.error(`${label} error`, error);
  return fail(`${label} failed`, 500);
}

/** The cookie is Secure when the browser reached the app over https (directly or via a proxy). */
export function isHttps(request: NextRequest) {
  return request.nextUrl.protocol === 'https:' || request.headers.get('x-forwarded-proto')?.split(',')[0].trim() === 'https';
}

export async function withSessionCookie(response: NextResponse, request: NextRequest, userId: string, sessionVersion: number) {
  response.cookies.set(SESSION_COOKIE, await createSessionToken(userId, sessionVersion), cookieOptions(isHttps(request)));
  return response;
}
