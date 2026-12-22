import { request as httpsRequest } from 'node:https';
import { URL } from 'node:url';

type RequestOptions = {
  method?: 'GET' | 'POST' | 'PUT' | 'DELETE';
  headers?: Record<string, string>;
  body?: string;
  serverName?: string;
};

export type WazuhHttpResponse = {
  status: number;
  text: string;
  json<T>(): T;
};

/** The response without parsing it, for endpoints that answer with XML or plain text. */
export function requestRaw(url: string, options: RequestOptions = {}): Promise<WazuhHttpResponse> {
  return new Promise((resolve, reject) => {
    const target = new URL(url);
    const req = httpsRequest(
      {
        protocol: target.protocol,
        hostname: target.hostname,
        port: target.port,
        path: `${target.pathname}${target.search}`,
        method: options.method ?? 'GET',
        headers: options.headers,
        rejectUnauthorized: false,
        servername: options.serverName ?? target.hostname
      },
      (res) => {
        const chunks: Uint8Array[] = [];

        res.on('data', (chunk) => {
          if (typeof chunk === 'string') {
            chunks.push(new TextEncoder().encode(chunk));
            return;
          }

          if (chunk instanceof Uint8Array) {
            chunks.push(chunk);
            return;
          }

          if (chunk instanceof ArrayBuffer) {
            chunks.push(new Uint8Array(chunk));
            return;
          }

          chunks.push(new Uint8Array(chunk as ArrayBufferLike));
        });

        res.on('end', () => {
          const totalLength = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
          const buffer = new Uint8Array(totalLength);
          let offset = 0;

          for (const chunk of chunks) {
            buffer.set(chunk, offset);
            offset += chunk.length;
          }

          const text = new TextDecoder().decode(buffer);
          resolve({
            status: res.statusCode ?? 0,
            text,
            json<T>() {
              return JSON.parse(text) as T;
            }
          });
        });
      }
    );

    req.on('error', reject);

    if (options.body) {
      req.write(options.body);
    }

    req.end();
  });
}

export function buildBasicAuthHeader(username: string, password: string) {
  return `Basic ${btoa(`${username}:${password}`)}`;
}

export function buildBearerAuthHeader(token: string) {
  return `Bearer ${token}`;
}

export async function requestJson<T>(url: string, options: RequestOptions = {}): Promise<{ status: number; data: T; text: string }> {
  const response = await requestRaw(url, options);
  return {
    status: response.status,
    data: response.json<T>(),
    text: response.text
  };
}