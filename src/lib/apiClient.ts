// In-memory authenticated fetch client.
// Access tokens are kept strictly in JavaScript memory (never localStorage/sessionStorage).
// Refresh tokens are transmitted exclusively via HttpOnly cookies with credentials: 'include'.

let inMemoryAccessToken: string | null = null;
let refreshPromise: Promise<string | null> | null = null;
let authExpiredListener: (() => void) | null = null;
let sessionUpdatedListener: ((session: any) => void) | null = null;

export function setAccessToken(token: string | null): void {
  inMemoryAccessToken = token;
}

export function getAccessToken(): string | null {
  return inMemoryAccessToken;
}

export function registerAuthHandlers(handlers: {
  onAuthExpired?: () => void;
  onSessionUpdated?: (session: any) => void;
}): void {
  authExpiredListener = handlers.onAuthExpired ?? null;
  sessionUpdatedListener = handlers.onSessionUpdated ?? null;
}

export async function refreshAccessToken(): Promise<string | null> {
  if (refreshPromise) {
    return refreshPromise;
  }

  refreshPromise = (async () => {
    try {
      const res = await fetch('/api/v1/auth/refresh', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
      if (!res.ok) {
        inMemoryAccessToken = null;
        return null;
      }
      const data = await res.json();
      inMemoryAccessToken = data.access_token || null;
      if (sessionUpdatedListener) {
        sessionUpdatedListener(data);
      }
      return inMemoryAccessToken;
    } catch {
      inMemoryAccessToken = null;
      return null;
    } finally {
      refreshPromise = null;
    }
  })();

  return refreshPromise;
}

export async function apiFetch(input: RequestInfo | URL, init: RequestInit = {}): Promise<Response> {
  const buildHeaders = (token: string | null): Headers => {
    const headers = new Headers(init.headers || undefined);
    if (token && !headers.has('Authorization')) {
      headers.set('Authorization', `Bearer ${token}`);
    }
    return headers;
  };

  let res = await fetch(input, {
    ...init,
    credentials: 'include',
    headers: buildHeaders(inMemoryAccessToken),
  });

  if (res.status === 401) {
    const urlStr = typeof input === 'string' ? input : input.toString();
    const isAuthRoute = urlStr.includes('/api/v1/auth/login') || urlStr.includes('/api/v1/auth/refresh') || urlStr.includes('/api/v1/auth/register');
    if (!isAuthRoute) {
      const newToken = await refreshAccessToken();
      if (newToken) {
        res = await fetch(input, {
          ...init,
          credentials: 'include',
          headers: buildHeaders(newToken),
        });
      } else if (authExpiredListener) {
        authExpiredListener();
      }
    }
  }

  return res;
}

export async function apiDownload(url: string, fallbackFilename: string): Promise<void> {
  const res = await apiFetch(url, { method: 'GET' });
  if (!res.ok) {
    throw new Error(`Export failed (HTTP ${res.status})`);
  }
  const blob = await res.blob();
  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = objectUrl;
  link.setAttribute('download', fallbackFilename);
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
}

export function extractApiErrorMessage(data: any, fallback: string): string {
  if (!data) return fallback;
  if (typeof data.detail === 'string') return data.detail;
  if (data.error?.message) return data.error.message;
  if (typeof data.message === 'string') return data.message;
  return fallback;
}
