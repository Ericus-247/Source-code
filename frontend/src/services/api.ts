const API_BASE = import.meta.env.VITE_API_BASE_URL || '/api/v1';

function getStoredToken(): string | null {
  return localStorage.getItem('sc_token') || sessionStorage.getItem('sc_token');
}

export function storeSessionToken(token: string, rememberMe: boolean): void {
  if (rememberMe) {
    localStorage.setItem('sc_token', token);
    sessionStorage.removeItem('sc_token');
  } else {
    sessionStorage.setItem('sc_token', token);
    localStorage.removeItem('sc_token');
  }
}

export function clearStoredToken(): void {
  localStorage.removeItem('sc_token');
  sessionStorage.removeItem('sc_token');
}

export async function apiRequest<T>(
  path: string,
  options: RequestInit = {}
): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(options.headers || {});
  if (token && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  if (!(options.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const response = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
    credentials: 'include',
  });

  if (!response.ok) {
    let errMsg = `Request failed (${response.status})`;
    try {
      const data = await response.json();
      if (data?.error) errMsg = data.error;
    } catch {
      // ignore non-json error body
    }
    throw new Error(errMsg);
  }

  return (await response.json()) as T;
}

export async function downloadAuthorizedFile(path: string, fallbackFileName: string): Promise<void> {
  const token = getStoredToken();
  const headers = new Headers();
  if (token) headers.set('Authorization', `Bearer ${token}`);

  const response = await fetch(`${API_BASE}${path}`, {
    method: 'GET',
    headers,
    credentials: 'include',
  });

  if (!response.ok) {
    let msg = `Download failed (${response.status})`;
    try {
      const err = await response.json();
      if (err?.error) msg = err.error;
    } catch {
      // ignore
    }
    throw new Error(msg);
  }

  const blob = await response.blob();
  const disposition = response.headers.get('Content-Disposition') || '';
  const match = disposition.match(/filename="?([^"]+)"?/i);
  const fileName = match?.[1] || fallbackFileName;

  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = fileName;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
