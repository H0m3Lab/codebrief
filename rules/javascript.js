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
