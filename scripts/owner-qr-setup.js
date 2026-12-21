import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { createInterface } from 'node:readline/promises';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
import { stdin, stdout } from 'node:process';
import qr from 'qrcode-terminal';
import TeraBoxApp from 'terabox-api';

const LOGIN_TIMEOUT_MS = 3 * 60 * 1000;

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

export function extractNdusCookie(cookieHeader) {
  if (typeof cookieHeader !== 'string') throw new Error('TeraBox did not return a session cookie');
  const pair = cookieHeader.split(';').map(part => part.trim()).find(part => part.startsWith('ndus='));
  const value = pair?.slice('ndus='.length);
  if (!value || value.length < 16 || value.length > 8192 || /[\r\n;\u0000]/.test(value)) {
    throw new Error('TeraBox QR login did not return a valid owner session');
  }
  return value;
}

function qrRequestBody(app) {
  const body = new app.FormUrlEncoded();
  body.append('client', 'web');
  body.append('pass_version', '2.8');
  body.append('lang', 'en');
  body.append('clientfrom', 'h5');
  body.append('pcftoken', app.data.pcftoken);
  return body;
}

async function loginByQr() {
  const app = new TeraBoxApp();
  await app.updateAppData('login');
  const query = new URLSearchParams(app.params.app).toString();
  const request = await app.doReq(
    '/passport/qrcode/get?' + query + '&jsToken=' + app.data.jsToken,
    {
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Referer: app.params.whost },
      method: 'POST',
      body: qrRequestBody(app).str(),
    },
  );
  if (!request?.data?.uuid || !Number.isFinite(Number(request.data.seq))) {
    throw new Error('TeraBox QR login could not be initialized');
  }

  qr.generate(app.params.whost + '/?action=login&uuid=' + request.data.uuid, { small: true });
  stdout.write('\nScan this QR code using the Melyqra-owned TeraBox account.\n');
  stdout.write('Waiting for owner confirmation (maximum 3 minutes)…\n');

  const started = Date.now();
  let sequence = Number(request.data.seq);
  let status;
  do {
    if (Date.now() - started > LOGIN_TIMEOUT_MS) throw new Error('TeraBox QR login timed out');
    await sleep(1000);
    status = await app.doReq(
      '/passport/qrcode/login?' + query + '&jsToken=' + app.data.jsToken,
      {
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', Referer: app.params.whost },
        method: 'POST',
        body: (() => {
          const body = qrRequestBody(app);
          body.append('uuid', request.data.uuid);
          body.append('seq', sequence++);
          body.append('step', 0);
          return body.str();
        })(),
        save_cookies: false,
        timeout: 60000,
      },
    );
    if (Number(status?.code) !== 39 && Number(status?.code) !== 0) {
      throw new Error('TeraBox QR login was declined, expired, or rejected');
    }
  } while (Number(status?.code) === 39);

  const final = await app.doReq(
    '/passport/qrcode/login?' + query + '&jsToken=' + app.data.jsToken,
    {
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Referer: app.params.whost },
      method: 'POST',
      body: (() => {
        const body = qrRequestBody(app);
        body.append('uuid', request.data.uuid);
        body.append('seq', sequence);
        body.append('step', 1);
        return body.str();
      })(),
      save_cookies: true,
      timeout: 60000,
    },
  );
  if (Number(final?.code) !== 0) throw new Error('TeraBox did not complete the owner session login');
  const ndus = extractNdusCookie(app.params.cookie);
  return { ndus, displayName: status.data?.uname || final.data?.uname || 'owner account' };
}

function putWorkerSecret(name, value) {
  if (!['TERABOX_NDUS', 'ARCHIVE_SERVICE_TOKEN'].includes(name)) {
    throw new Error('Refusing to write an unexpected Worker secret');
  }
  const command = process.platform === 'win32' ? 'cmd.exe' : 'npx';
  const args = process.platform === 'win32'
    ? ['/d', '/s', '/c', 'npx.cmd wrangler secret put ' + name]
    : ['wrangler', 'secret', 'put', name];
  const result = spawnSync(command, args, {
    input: value + '\n',
    encoding: 'utf8',
    windowsHide: true,
    stdio: ['pipe', 'ignore', 'ignore'],
    timeout: 120000,
    maxBuffer: 1024 * 1024,
  });
  if (result.error || result.status !== 0) {
    throw new Error('Cloudflare secret upload failed for ' + name + '. Check Wrangler login and confirm the Worker has been deployed, then rerun this setup.');
  }
}

async function main() {
  stdout.write('Melyqra owner TeraBox setup — QR login (no Open Platform registration).\n');
  stdout.write('Use only the dedicated TeraBox account owned by Melyqra.\n\n');
  const { ndus, displayName } = await loginByQr();
  const internalToken = randomBytes(48).toString('base64url');
  const rl = createInterface({ input: stdin, output: stdout });
  try {
    const answer = await rl.question(
      'Owner account authenticated. Upload the session securely to the deployed Cloudflare Worker now? [y/N] ',
    );
    if (!/^y(es)?$/i.test(answer.trim())) {
      stdout.write('No Worker secrets were changed. Re-run this setup after the Worker is deployed.\n');
      return;
    }
    putWorkerSecret('ARCHIVE_SERVICE_TOKEN', internalToken);
    putWorkerSecret('TERABOX_NDUS', ndus);
    stdout.write('Owner TeraBox session and internal service secret were uploaded to Cloudflare Worker secrets.\n');
    stdout.write('Copy this token directly into the Oracle Container Instance ARCHIVE_SERVICE_TOKEN setting; do not save or share it:\n');
    stdout.write(internalToken + '\n');
    stdout.write('Account label: ' + String(displayName).replace(/[\r\n\u0000-\u001f]/g, '').slice(0, 80) + '\n');
    stdout.write('The session cookie was not printed, saved to disk, or sent to this chat.\n');
  } finally {
    rl.close();
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch(() => {
    process.stderr.write('Owner setup failed. No session value was printed. Verify the QR login and Wrangler status, then retry.\n');
    process.exitCode = 1;
  });
}
