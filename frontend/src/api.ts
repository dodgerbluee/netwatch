import { Injectable, signal } from '@angular/core';

/** A provider someone can sign in with. Dates from before they were recorded are missing. */
export interface Connection {
  name: string;
  display_name: string;
  enabled: boolean;
  connected_at: string | null;
  last_used_at: string | null;
}

export interface Session {
  user: {
    id: number;
    username: string;
    display_name: string;
    email: string;
    is_admin: boolean;
    has_password: boolean;
    connections: Connection[];
    avatar: string;
  };
  signed_in_until: string;
  idle_hours: number;
  csrf: string;
  enforcement: boolean;
  policies: number;
  providers: { name: string; display_name: string }[];
  version: string;
  releases_url: string;
}

export const messageOf = (error: unknown) =>
  error instanceof Error ? error.message : 'Something went wrong. Please try again.';

/** The value of a named form field as text. */
export const text = (data: FormData, name: string) => String(data.get(name) ?? '').trim();

@Injectable({ providedIn: 'root' })
export class Api {
  readonly session = signal<Session | null>(null);
  readonly authLink = signal('');

  async refreshSession(signal?: AbortSignal): Promise<void> {
    this.session.set(await this.request<Session>('/api/ui/session', { signal }));
  }

  send<T = { ok: boolean }>(method: string, url: string, body?: unknown): Promise<T> {
    if (body === undefined || body instanceof FormData || body instanceof Blob) {
      return this.request<T>(url, { method, body });
    }
    return this.request<T>(url, {
      method, body: JSON.stringify(body), headers: { 'Content-Type': 'application/json' },
    });
  }

  async request<T>(url: string, options: RequestInit = {}): Promise<T> {
    const headers = new Headers(options.headers);
    headers.set('Accept', 'application/json');
    headers.set('X-CSRF-Token', this.session()?.csrf ?? '');
    let response: Response;
    try {
      response = await fetch(url, { ...options, headers });
    } catch (error) {
      options.signal?.throwIfAborted();
      throw new Error('Netwatch did not answer. Check your connection and try again.', { cause: error });
    }
    const isJson = response.headers.get('content-type')?.includes('application/json');
    const payload = isJson ? await response.json() : null;
    options.signal?.throwIfAborted();
    if (response.status === 401 || response.redirected) {
      if (payload?.error === 'setup required' || new URL(response.url).pathname === '/setup') {
        this.authLink.set('/setup');
        throw new Error('Create an administrator account to get started.');
      }
      this.authLink.set('/login?next=' + encodeURIComponent(location.pathname + location.search));
      throw new Error('Your session has ended. Sign in to continue.');
    }
    if (!response.ok) {
      throw new Error(typeof payload?.detail === 'string' ? payload.detail
        : response.status === 422 ? 'Check the values and try again.'
          : 'The request failed. Please try again.');
    }
    if (!isJson) throw new Error('The server returned an unexpected response.');
    return payload;
  }
}
