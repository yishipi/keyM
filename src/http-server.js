import { randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { KeyMError, record } from './input.js';
import { createApiMap } from './routes.js';
import { MAX_CHROME_CSV_REQUEST_BYTES } from './chrome-import.js';

const BODY_LIMITS = Object.freeze({
  '/api/attachments/upload': 16 * 1024 * 1024,
  '/api/items/import-chrome': MAX_CHROME_CSV_REQUEST_BYTES
});

const STATIC_FILES = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/app.js': ['app.js', 'text/javascript; charset=utf-8'],
  '/api.js': ['api.js', 'text/javascript; charset=utf-8'],
  '/items.js': ['items.js', 'text/javascript; charset=utf-8'],
  '/settings.js': ['settings.js', 'text/javascript; charset=utf-8'],
  '/styles.css': ['styles.css', 'text/css; charset=utf-8']
};

const CONTENT_SECURITY_POLICY =
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob: data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";

/** Hosts the local console and enforces the HTTP trust boundary. */
export async function startLocalServer({ directory, port, vault, syncService, sshDir, releaseLock }) {
  const api = createApiMap({ vault, syncService, sshDir });
  let launchToken = randomBytes(32).toString('base64url');
  const session = randomBytes(32).toString('base64url');
  let origin = '';

  const server = createServer(async (request, response) => {
    response.setHeader('Content-Security-Policy', CONTENT_SECURITY_POLICY);
    response.setHeader('X-Content-Type-Options', 'nosniff');
    response.setHeader('Referrer-Policy', 'no-referrer');
    response.setHeader('Cache-Control', 'no-store');

    try {
      const path = (request.url ?? '/').split('?')[0];
      if (`http://${request.headers.host}` !== origin) {
        throw new KeyMError('只允许通过本机地址访问 KeyM 控制台', { status: 403, code: 'forbidden_host' });
      }
      if (request.method === 'GET' && path === '/favicon.ico') return response.writeHead(204).end();
      if (request.method === 'GET' && Object.hasOwn(STATIC_FILES, path)) {
        const [file, mime] = STATIC_FILES[path];
        const data = await readFile(new URL(`../public/${file}`, import.meta.url));
        response.writeHead(200, { 'Content-Type': mime });
        return response.end(data);
      }
      if (request.method === 'POST' && path === '/api/session') {
        requireConsoleOrigin(request, origin);
        const { token } = await readJsonBody(request, 8 * 1024);
        if (!launchToken || token !== launchToken) throw sessionRequired();
        launchToken = null;
        return sendJson(response, 200, { session });
      }
      if (request.headers.authorization !== `Bearer ${session}`) throw sessionRequired();

      if (request.method === 'GET' && path === '/api/status') {
        return sendJson(response, 200, await vault.getStatus());
      }
      if (request.method === 'GET' && path === '/api/items') {
        const url = new URL(request.url, origin);
        const includeDeleted = url.searchParams.get('includeDeleted') === '1';
        return sendJson(response, 200, { items: vault.listItems({ includeDeleted }) });
      }
      if (request.method !== 'POST' || !api.has(path)) {
        throw new KeyMError('请求接口不存在', { status: 404, code: 'not_found' });
      }
      requireConsoleOrigin(request, origin);
      const maxBytes = BODY_LIMITS[path] ?? 512 * 1024;
      const input = await readJsonBody(request, maxBytes);
      return sendJson(response, 200, await api.get(path)(input));
    } catch (error) {
      if (error instanceof KeyMError) {
        return sendJson(response, error.status, { error: error.message, code: error.code });
      }
      console.error(`请求失败 (${error.code ?? error.name ?? 'Error'})`);
      return sendJson(response, 500, { error: '本机服务处理失败，请重试', code: 'internal' });
    }
  });

  try {
    await new Promise((ready, error) => {
      server.once('error', error);
      server.listen(port, '127.0.0.1', ready);
    });
    origin = `http://127.0.0.1:${server.address().port}`;
  } catch (error) {
    server.close();
    vault.lock('listen_failed');
    throw error;
  }

  return {
    directory,
    origin,
    vault,
    syncService,
    launchUrl: `${origin}/#session=${launchToken}`,
    issueLaunchUrl() {
      launchToken = randomBytes(32).toString('base64url');
      return `${origin}/#session=${launchToken}`;
    },
    lockVault(reason = 'tray') {
      vault.lock(reason);
    },
    async close() {
      try {
        vault.lock('shutdown');
        const closed = new Promise(done => server.close(done));
        server.closeIdleConnections();
        await closed;
      } finally {
        await releaseLock();
      }
    }
  };
}

function requireConsoleOrigin(request, origin) {
  if (request.headers.origin !== origin || !/^application\/json(?:;|$)/i.test(request.headers['content-type'] ?? '')) {
    throw new KeyMError('请从本机 KeyM 控制台提交请求', { status: 403, code: 'forbidden_origin' });
  }
}

function sessionRequired() {
  return new KeyMError('请通过 KeyM 托盘或启动终端的一次性授权链接打开控制台', { status: 401, code: 'session_required' });
}

async function readJsonBody(request, maxBytes) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > maxBytes) throw new KeyMError('请求内容超出大小限制', { status: 413, code: 'payload_too_large' });
    chunks.push(chunk);
  }
  try {
    return record(JSON.parse(Buffer.concat(chunks).toString('utf8')));
  } catch {
    throw new KeyMError('请求须提供有效的 JSON 对象');
  }
}

function sendJson(response, status, value) {
  response.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  response.end(JSON.stringify(value));
}
