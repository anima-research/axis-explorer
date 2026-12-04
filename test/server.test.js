const test = require('node:test');
const assert = require('node:assert/strict');
const { createRequestHandler, isAuthorized, resolveRequestPath } = require('../server');

function invokeHandler(handler, { url = '/', method = 'GET', headers = {} } = {}) {
  return new Promise((resolve) => {
    let statusCode = 200;
    let resHeaders = {};
    const chunks = [];
    const req = { url, method, headers };
    const res = {
      writeHead(code, hdrs = {}) {
        statusCode = code;
        resHeaders = hdrs;
      },
      end(body) {
        if (body !== undefined) {
          chunks.push(Buffer.isBuffer(body) ? body : Buffer.from(String(body)));
        }
        resolve({
          status: statusCode,
          headers: resHeaders,
          body: Buffer.concat(chunks).toString('utf8'),
        });
      },
    };
    handler(req, res);
  });
}

test('blocks path traversal attempts', async () => {
  const handler = createRequestHandler({ password: '' });
  const maliciousUrls = [
    '/../package.json',
    '/../../etc/passwd',
    '/%2e%2e/etc/passwd',
    '/%2E%2E/package.json',
    '/data/../../server.js',
    '/index.html%00.png',
    '/..\\server.js',
    '/../index.html',
  ];

  for (const url of maliciousUrls) {
    const res = await invokeHandler(handler, { url });
    assert.ok(
      res.status === 403 || res.status === 404,
      `Expected 403 or 404 for ${url}, got ${res.status}`
    );
  }
});

test('blocks non-allowlisted repo files like server.js and package.json', async () => {
  const handler = createRequestHandler({ password: '' });
  for (const url of ['/server.js', '/package.json', '/Dockerfile', '/.git/HEAD']) {
    const res = await invokeHandler(handler, { url });
    assert.equal(res.status, 404, `Expected 404 for ${url}, got ${res.status}`);
  }
});

test('serves valid routes including query strings', async () => {
  const handler = createRequestHandler({ password: '' });

  const rootRes = await invokeHandler(handler, { url: '/' });
  assert.equal(rootRes.status, 200);
  assert.match(rootRes.headers['Content-Type'], /text\/html/);
  assert.match(rootRes.body, /Assistant Axis Explorer/);

  const queryRes = await invokeHandler(handler, { url: '/index.html?foo=1' });
  assert.equal(queryRes.status, 200);
  assert.match(queryRes.body, /Assistant Axis Explorer/);

  const dataRes = await invokeHandler(handler, { url: '/data/viewer_data.json?v=2' });
  assert.equal(dataRes.status, 200);
  assert.match(dataRes.headers['Content-Type'], /application\/json/);
});

test('enforces timing-safe Basic Auth when password is set', async () => {
  const handler = createRequestHandler({ password: 'super-secret-password' });

  const unauth = await invokeHandler(handler, { url: '/' });
  assert.equal(unauth.status, 401);

  const wrongCreds = Buffer.from('admin:wrong').toString('base64');
  const badRes = await invokeHandler(handler, {
    url: '/',
    headers: { authorization: `Basic ${wrongCreds}` },
  });
  assert.equal(badRes.status, 401);

  const validAdmin = Buffer.from('admin:super-secret-password').toString('base64');
  const okAdmin = await invokeHandler(handler, {
    url: '/index.html',
    headers: { authorization: `Basic ${validAdmin}` },
  });
  assert.equal(okAdmin.status, 200);

  const validEmptyUser = Buffer.from(':super-secret-password').toString('base64');
  assert.equal(isAuthorized(`Basic ${validEmptyUser}`, 'super-secret-password'), true);
  assert.equal(isAuthorized(`Basic ${wrongCreds}`, 'super-secret-password'), false);
});

test('resolveRequestPath rejects raw null bytes', () => {
  const res = resolveRequestPath('/index.html\0');
  assert.equal(res.status, 403);
});
