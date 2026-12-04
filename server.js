const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const ROOT_DIR = path.resolve(__dirname);

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
};

const ALLOWED_STATIC_FILES = new Set([
  '/index.html',
  '/data/viewer_data.json',
]);

function safeEqual(a, b) {
  const hashA = crypto.createHash('sha256').update(String(a), 'utf8').digest();
  const hashB = crypto.createHash('sha256').update(String(b), 'utf8').digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

function isAuthorized(authHeader, password) {
  if (!password) return true;
  if (!authHeader || !authHeader.startsWith('Basic ')) return false;
  const decoded = Buffer.from(authHeader.slice(6), 'base64').toString('utf8');
  const matchEmptyUser = safeEqual(decoded, `:${password}`);
  const matchAdminUser = safeEqual(decoded, `admin:${password}`);
  return matchEmptyUser || matchAdminUser;
}

function resolveRequestPath(rawUrl, rootDir = ROOT_DIR) {
  if (typeof rawUrl !== 'string' || rawUrl.includes('\0')) {
    return { status: 403, error: 'Forbidden' };
  }

  const rawPathBeforeQuery = rawUrl.split(/[?#]/)[0];
  if (/(?:%00|%5c|\\)/i.test(rawPathBeforeQuery)) {
    return { status: 403, error: 'Forbidden' };
  }

  let decodedRawPath;
  try {
    decodedRawPath = decodeURIComponent(rawPathBeforeQuery);
  } catch {
    return { status: 400, error: 'Bad request' };
  }

  if (decodedRawPath.includes('\0') || decodedRawPath.includes('\\')) {
    return { status: 403, error: 'Forbidden' };
  }

  // Reject traversal segments before URL normalization collapses them
  const rawSegments = rawPathBeforeQuery.split('/');
  const decodedRawSegments = decodedRawPath.split('/');
  if (
    rawSegments.some((s) => s === '..' || s.toLowerCase().includes('%2e')) ||
    decodedRawSegments.some((s) => s === '..')
  ) {
    return { status: 403, error: 'Forbidden' };
  }

  let parsedUrl;
  try {
    parsedUrl = new URL(rawUrl, 'http://localhost');
  } catch {
    return { status: 400, error: 'Bad request' };
  }

  let decodedPathname;
  try {
    decodedPathname = decodeURIComponent(parsedUrl.pathname);
  } catch {
    return { status: 400, error: 'Bad request' };
  }

  const normalized = path.posix.normalize(decodedPathname === '/' ? '/index.html' : decodedPathname);

  const ext = path.extname(normalized).toLowerCase();
  const isAllowedAsset =
    ALLOWED_STATIC_FILES.has(normalized) ||
    (normalized.startsWith('/data/') && Boolean(MIME[ext]) && !normalized.split('/').some((s) => s.startsWith('.')));

  if (!isAllowedAsset) {
    return { status: 404, error: 'Not found' };
  }

  const resolvedRoot = path.resolve(rootDir);
  const resolvedPath = path.resolve(resolvedRoot, `.${normalized}`);
  if (!resolvedPath.startsWith(resolvedRoot + path.sep)) {
    return { status: 403, error: 'Forbidden' };
  }

  return { status: 200, filePath: resolvedPath, contentType: MIME[ext] || 'application/octet-stream' };
}

function createRequestHandler(options = {}) {
  const password = options.password !== undefined ? options.password : (process.env.SITE_PASSWORD || '');
  const rootDir = options.rootDir || ROOT_DIR;

  return (req, res) => {
    if (req.method && req.method !== 'GET' && req.method !== 'HEAD') {
      res.writeHead(405, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('Method not allowed');
    }

    // Basic auth if password set
    if (!isAuthorized(req.headers && req.headers.authorization, password)) {
      res.writeHead(401, {
        'WWW-Authenticate': 'Basic realm="axis-explorer"',
        'Content-Type': 'text/plain; charset=utf-8',
      });
      return res.end('Unauthorized');
    }

    const resolved = resolveRequestPath(req.url || '/', rootDir);
    if (resolved.status !== 200) {
      res.writeHead(resolved.status, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end(resolved.error);
    }

    fs.readFile(resolved.filePath, (err, data) => {
      if (err) {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        return res.end('Not found');
      }
      res.writeHead(200, { 'Content-Type': resolved.contentType });
      if (req.method === 'HEAD') {
        return res.end();
      }
      res.end(data);
    });
  };
}

function createAppServer(options = {}) {
  return http.createServer(createRequestHandler(options));
}

if (require.main === module) {
  const server = createAppServer();
  server.listen(PORT, () => {
    console.log(`Axis Explorer running on http://localhost:${PORT}`);
  });
}

module.exports = {
  createAppServer,
  createRequestHandler,
  resolveRequestPath,
  isAuthorized,
  safeEqual,
  ALLOWED_STATIC_FILES,
};
