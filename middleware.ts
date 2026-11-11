import { NextResponse, type NextRequest } from 'next/server';
import { allowed, homeFor, ruleFor } from '@/lib/auth/modules';
import { readSession, SESSION_COOKIE } from '@/lib/auth/session';

// Every page and API request passes through here: no valid session → sign-in page (or 401 for
// APIs); a password that must be changed → the change-password page; a module the role cannot use
// → "no access" (or 403). Route handlers receive the signed-in user in the x-soc-user headers,
// which are always overwritten here so a browser cannot set them.

export const config = {
  runtime: 'nodejs',
  matcher: ['/((?!_next/static|_next/image|favicon.ico|icon.svg|robots.txt).*)']
};

const CHANGE_PASSWORD = '/account/password';

function deny(request: NextRequest, status: 401 | 403, message: string, redirectTo: string) {
  if (request.nextUrl.pathname.startsWith('/api/')) return NextResponse.json({ status: 'error', message }, { status });
  const url = request.nextUrl.clone();
  url.pathname = redirectTo;
  url.search = status === 401 && request.nextUrl.pathname !== '/' ? `?next=${encodeURIComponent(request.nextUrl.pathname + request.nextUrl.search)}` : '';
  return NextResponse.redirect(url);
}

export async function middleware(request: NextRequest) {
  const { pathname } = request.nextUrl;
  const headers = new Headers(request.headers);
  headers.delete('x-soc-user');
  headers.delete('x-soc-user-id');

  if (ruleFor(pathname).kind === 'public') return NextResponse.next({ request: { headers } });

  const session = await readSession(request.cookies.get(SESSION_COOKIE)?.value).catch((error) => {
    console.error('Session check failed', error);
    return null;
  });
  if (!session) {
    const response = deny(request, 401, 'Sign in required', '/login');
    if (request.cookies.has(SESSION_COOKIE)) response.cookies.delete(SESSION_COOKIE);
    return response;
  }

  const { user, permissions } = session;
  const passwordPages = pathname === CHANGE_PASSWORD || pathname.startsWith('/api/auth/');
  if (user.mustChangePassword && !passwordPages) return deny(request, 403, 'Change your password first', CHANGE_PASSWORD);
  if (!allowed(permissions, pathname, request.method)) {
    // The home page sends a role without Overview to the first page it can open.
    const home = homeFor(permissions);
    return deny(request, 403, 'Your role does not allow this', pathname === '/' && home !== '/' ? home : '/no-access');
  }

  headers.set('x-soc-user', user.username);
  headers.set('x-soc-user-id', user.id);
  return NextResponse.next({ request: { headers } });
}
