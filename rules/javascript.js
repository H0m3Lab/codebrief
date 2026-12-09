// Test cases for javascript.yml (semgrep --test). Not real code.
const { spawn } = require('child_process');
const crypto = require('crypto');
let chain = Promise.resolve();
let queue = Promise.resolve();

function add(job) {
  // ruleid: js-queue-without-catch
  chain = chain.then(async () => { await job(); });
  // ok: js-queue-without-catch
  chain = chain.then(async () => { await job(); }).catch((e) => console.error(e));
  // ruleid: js-queue-without-catch
  const run = queue.then(job);
  queue = run;
  // ok: js-queue-without-catch
  const r = fetch('x').then(job);
  return r;
}

function throttled(fn) {
  // ok: js-queue-without-catch
  const run = queue.then(async () => fn());
  queue = run.catch(() => undefined);
  return run;
}

// ruleid: js-trust-proxy-everyone
const app = Fastify({ logger: true, trustProxy: true });
// ok: js-trust-proxy-everyone
const app2 = Fastify({ logger: true, trustProxy: config.trustProxy });
// ruleid: js-trust-proxy-everyone
express().set('trust proxy', true);

// ruleid: js-child-gets-full-env
spawn('claude', ['-p'], { cwd: '/w', env: process.env });
// ok: js-child-gets-full-env
spawn('claude', ['-p'], { cwd: '/w', env: { PATH: process.env.PATH } });

function check(req, token) {
  // ruleid: js-secret-compare-not-constant-time
  if (req.headers.authorization === token) return true;
  // ok: js-secret-compare-not-constant-time
  return crypto.timingSafeEqual(Buffer.from(req.headers.authorization), Buffer.from(token));
}

// ---- 2026-12 weekly AI audit rules
function ask(p, prompt) {
  // ruleid: js-child-stdin-without-error-handler
  p.stdin.end(prompt);
}
function askSafe(p, prompt) {
  p.stdin.on('error', () => {});
  // ok: js-child-stdin-without-error-handler
  p.stdin.end(prompt);
}

const ser = {
  // ruleid: js-security-check-on-raw-url
  req: (r) => ({ url: r.url.startsWith(WEBHOOK_PREFIX) ? '[hidden]' : r.url }),
};
app.addHook('onRequest', async (req) => {
  // ok: js-security-check-on-raw-url
  if (req.routeOptions.url.startsWith('/api/')) return;
  // ruleid: js-security-check-on-raw-url
  if (!req.url.startsWith('/api/')) return;
});
app.setNotFoundHandler((req, reply) => {
  // ok: js-security-check-on-raw-url
  if (req.url.startsWith('/api/')) return reply.code(404).send({});
});
