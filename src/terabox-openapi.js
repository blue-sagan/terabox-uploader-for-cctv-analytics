import { createHash } from 'node:crypto';
import { normalizeVerifiedGmail } from './security.js';

const AUTH_ORIGIN = 'https://www.terabox.com';
const APP_ID = '250528';
const MAX_RESPONSE_BYTES = 1024 * 1024;
const DEFAULT_CHUNK_SIZE = 8 * 1024 * 1024;
const MIN_MULTIPART_CHUNK_SIZE = 4 * 1024 * 1024;

function md5(buffer) {
  return createHash('md5').update(buffer).digest('hex');
}

function trustedTeraBoxDomain(value) {
  if (typeof value !== 'string' || value.length > 253) {
    throw new Error('TeraBox returned an invalid API domain');
  }
  const host = value.replace(/^https:\/\//i, '').replace(/\/$/, '').toLowerCase();
  if (!/^(?:[a-z0-9-]+\.)*terabox\.com$/.test(host)) {
    throw new Error('TeraBox returned an untrusted TeraBox domain');
  }
  return host;
}

function appRootPath(value) {
  if (typeof value !== 'string' || !value.startsWith('/From：Other Applications/') ||
      value.length > 512 || value.includes('\\') ||
      value.split('/').some(part => part === '.' || part === '..') ||
      /[\u0000-\u001f]/.test(value)) {
    throw new Error('A safe, owner-configured TeraBox application root is required');
  }
  return value.replace(/\/+$/, '');
}

function form(fields) {
  const data = new FormData();
  for (const [key, value] of Object.entries(fields)) data.set(key, String(value));
  return data;
}

async function readBoundedResponseText(response, operation) {
  const reader = response.body?.getReader?.();
  if (!reader) {
    const text = await response.text();
    if (Buffer.byteLength(text, 'utf8') > MAX_RESPONSE_BYTES) {
      throw new Error(`TeraBox ${operation} response was too large`);
    }
    return text;
  }
  const chunks = [];
  let totalBytes = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    totalBytes += value.byteLength;
    if (totalBytes > MAX_RESPONSE_BYTES) {
      await reader.cancel().catch(() => {});
      throw new Error(`TeraBox ${operation} response was too large`);
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(bytes);
}

async function parseResponse(response, operation, { allowMissingErrno = false } = {}) {
  if (!response.ok) throw new Error(`TeraBox ${operation} request failed (HTTP ${response.status})`);
  const declaredLength = Number(response.headers?.get?.('content-length'));
  if (Number.isFinite(declaredLength) && declaredLength > MAX_RESPONSE_BYTES) {
    throw new Error(`TeraBox ${operation} response was too large`);
  }
  const text = await readBoundedResponseText(response, operation);
  let body;
  try { body = JSON.parse(text); } catch { throw new Error(`TeraBox ${operation} returned invalid JSON`); }
  const hasErrno = body && typeof body === 'object' &&
    Object.prototype.hasOwnProperty.call(body, 'errno');
  const validStatus = hasErrno ? Number(body.errno) === 0 : allowMissingErrno;
  if (!body || typeof body !== 'object' || !validStatus) {
    const code = Number.isFinite(Number(body?.errno)) ? Number(body.errno) : 'unknown';
    throw new Error(`TeraBox ${operation} failed (provider code ${code})`);
  }
  return body.data ?? body;
}

function chunkBuffers(content, chunkSize) {
  if (!Buffer.isBuffer(content) || content.length === 0) throw new Error('Evidence content must be a non-empty Buffer');
  if (!Number.isSafeInteger(chunkSize) || chunkSize < MIN_MULTIPART_CHUNK_SIZE) {
    throw new Error('TeraBox multipart chunk size must be at least 4 MiB');
  }
  let count = Math.ceil(content.length / chunkSize);
  while (count > 1 && Math.floor(content.length / count) < MIN_MULTIPART_CHUNK_SIZE) count--;
  const balancedSize = Math.ceil(content.length / count);
  const chunks = [];
  for (let offset = 0; offset < content.length; offset += balancedSize) {
    chunks.push(content.subarray(offset, Math.min(offset + balancedSize, content.length)));
  }
  if (chunks.length > 1 && chunks.some(chunk => chunk.length < MIN_MULTIPART_CHUNK_SIZE)) {
    throw new Error('Unable to satisfy TeraBox multipart minimum chunk size');
  }
  return chunks;
}

export function signTeraBoxRequest({ clientId, clientSecret, privateSecret, timestamp }) {
  if (![clientId, clientSecret, privateSecret].every(value => typeof value === 'string' && value.length > 0)) {
    throw new Error('TeraBox Open Platform application credentials are required');
  }
  return createHash('md5')
    .update(`${clientId}_${timestamp}_${clientSecret}_${privateSecret}`)
    .digest('hex');
}

export function tenantArchivePath(root, identity) {
  const base = appRootPath(root);
  const email = normalizeVerifiedGmail(identity);
  if (!identity || typeof identity.sub !== 'string' ||
      identity.sub.length < 8 || identity.sub.length > 255 ||
      !/^[A-Za-z0-9_-]+$/.test(identity.sub)) {
    throw new Error('A valid immutable Google subject is required');
  }
  return `${base}/evidence/${email}/`;
}

export class TeraBoxOpenPlatform {
  constructor({
    clientId, clientSecret, privateSecret, tokenStore, fetchImpl = fetch,
    now = Date.now, appRoot, chunkSize = DEFAULT_CHUNK_SIZE,
  }) {
    this.clientId = clientId;
    this.clientSecret = clientSecret;
    this.privateSecret = privateSecret;
    this.tokenStore = tokenStore;
    this.fetchImpl = fetchImpl;
    this.now = now;
    this.appRoot = appRoot == null ? null : appRootPath(appRoot);
    this.chunkSize = chunkSize;
    this.refreshInFlight = null;
    if (!tokenStore || typeof tokenStore.get !== 'function' || typeof tokenStore.set !== 'function') {
      throw new Error('A persistent owner token store is required');
    }
  }

  signedFields(extra = {}) {
    const timestamp = Math.floor(this.now() / 1000);
    return {
      client_id: this.clientId,
      ...extra,
      timestamp,
      sign: signTeraBoxRequest({
        clientId: this.clientId, clientSecret: this.clientSecret,
        privateSecret: this.privateSecret, timestamp,
      }),
    };
  }

  async authPost(path, fields, operation) {
    const response = await this.fetchImpl(new URL(path, AUTH_ORIGIN), {
      method: 'POST',
      body: form(fields),
      signal: AbortSignal.timeout(15000),
      redirect: 'error',
    });
    return parseResponse(response, operation);
  }

  async tokenInfo(accessToken) {
    const data = await this.authPost('/oauth/tokeninfo', { access_token: accessToken }, 'tokeninfo');
    const apiDomain = trustedTeraBoxDomain(data.api_domain);
    const uploadDomain = trustedTeraBoxDomain(data.upload_domain);
    if (data.user_id == null || String(data.user_id).length > 128) {
      throw new Error('TeraBox tokeninfo did not identify the authorized owner account');
    }
    return { apiDomain, uploadDomain, userId: String(data.user_id) };
  }

  async exchangeAuthorizationCode(code) {
    if (typeof code !== 'string' || code.length < 1 || code.length > 512) {
      throw new Error('A valid one-time TeraBox authorization code is required');
    }
    const data = await this.authPost('/oauth/gettoken', this.signedFields({
      client_secret: this.clientSecret,
      grant_type: 'authorization_code',
      code,
    }), 'authorization code exchange');
    if (typeof data.access_token !== 'string' || typeof data.refresh_token !== 'string' ||
        !Number.isFinite(Number(data.expires_in)) || Number(data.expires_in) <= 0) {
      throw new Error('TeraBox returned an incomplete token response');
    }
    const domains = await this.tokenInfo(data.access_token);
    const existing = await this.tokenStore.get();
    if (existing && existing.userId !== domains.userId) {
      throw new Error('A different TeraBox owner account is already connected; disconnect it explicitly before switching archive ownership');
    }
    const record = {
      accessToken: data.access_token,
      refreshToken: data.refresh_token,
      expiresAt: this.now() + Number(data.expires_in) * 1000,
      refreshExpiresAt: this.now() + 30 * 24 * 60 * 60 * 1000,
      domainsFetchedAt: this.now(),
      ...domains,
    };
    await this.tokenStore.set(record);
    return { connected: true, userId: record.userId, apiDomain: record.apiDomain };
  }

  async refreshTokens(record) {
    if (!Number.isFinite(record.refreshExpiresAt) || record.refreshExpiresAt <= this.now()) {
      throw new Error('TeraBox owner authorization expired; reauthorize the owner account');
    }
    const data = await this.authPost('/oauth/refreshtoken', this.signedFields({
      client_secret: this.clientSecret,
      refresh_token: record.refreshToken,
    }), 'token refresh');
    if (typeof data.access_token !== 'string' || typeof data.refresh_token !== 'string' ||
        !Number.isFinite(Number(data.expires_in)) || Number(data.expires_in) <= 0) {
      throw new Error('TeraBox returned an incomplete rotated token response');
    }
    const domains = await this.tokenInfo(data.access_token);
    if (domains.userId !== record.userId) {
      throw new Error('TeraBox owner account changed; refusing to switch archive ownership');
    }
    const updated = {
      accessToken: data.access_token,
      refreshToken: data.refresh_token,
      expiresAt: this.now() + Number(data.expires_in) * 1000,
      refreshExpiresAt: record.refreshExpiresAt,
      domainsFetchedAt: this.now(),
      ...domains,
    };
    await this.tokenStore.set(updated);
    return updated;
  }

  async connectionStatus() {
    const record = await this.tokenStore.get();
    return {
      connected: Boolean(record && typeof record.accessToken === 'string' &&
        typeof record.refreshToken === 'string' && typeof record.userId === 'string'),
      userId: record?.userId ?? null,
      apiDomain: record?.apiDomain ?? null,
      expiresAt: record?.expiresAt ?? null,
      refreshExpiresAt: record?.refreshExpiresAt ?? null,
      needsReauthorization: Boolean(record && record.refreshExpiresAt <= this.now()),
    };
  }

  async getAccessContext() {
    if (this.refreshInFlight) return this.refreshInFlight;
    const run = async () => {
      const record = await this.tokenStore.get();
      if (!record || typeof record.accessToken !== 'string' ||
          typeof record.refreshToken !== 'string' || typeof record.userId !== 'string') {
        throw new Error('TeraBox owner account is not connected');
      }
      if (record.expiresAt > this.now() + 120000 &&
          Number.isFinite(record.domainsFetchedAt) &&
          record.domainsFetchedAt > this.now() - 60 * 60 * 1000) return record;
      const refreshIfNeeded = async () => {
        const latest = await this.tokenStore.get();
        if (!latest) throw new Error('TeraBox owner account is not connected');
        if (latest.expiresAt <= this.now() + 120000) return this.refreshTokens(latest);
        if (Number.isFinite(latest.domainsFetchedAt) &&
            latest.domainsFetchedAt > this.now() - 60 * 60 * 1000) return latest;
        const domains = await this.tokenInfo(latest.accessToken);
        if (domains.userId !== latest.userId) {
          throw new Error('TeraBox owner account changed; refusing to switch archive ownership');
        }
        const updated = { ...latest, ...domains, domainsFetchedAt: this.now() };
        await this.tokenStore.set(updated);
        return updated;
      };
      return typeof this.tokenStore.withLock === 'function'
        ? this.tokenStore.withLock(refreshIfNeeded)
        : refreshIfNeeded();
    };
    this.refreshInFlight = run();
    try { return await this.refreshInFlight; }
    finally { this.refreshInFlight = null; }
  }

  apiUrl(context, path) {
    const host = path.includes('/rest/2.0/pcs/superfile2')
      ? context.uploadDomain : context.apiDomain;
    const url = new URL(path, `https://${host}`);
    url.searchParams.set('access_tokens', context.accessToken);
    return url;
  }

  async apiPost(context, path, fields, operation) {
    const response = await this.fetchImpl(this.apiUrl(context, path), {
      method: 'POST',
      body: form(fields),
      signal: AbortSignal.timeout(30000),
      redirect: 'error',
    });
    return parseResponse(response, operation);
  }

  async apiGet(context, path, params, operation) {
    const url = this.apiUrl(context, path);
    for (const [key, value] of Object.entries(params)) url.searchParams.set(key, String(value));
    const response = await this.fetchImpl(url, {
      method: 'GET', signal: AbortSignal.timeout(15000), redirect: 'error',
    });
    return parseResponse(response, operation);
  }

  async verifyTenantFolder(context, folderPath) {
    const parent = folderPath.replace(/\/$/, '');
    const separator = parent.lastIndexOf('/');
    const parentPath = separator > 0 ? parent.slice(0, separator) : '/';
    const name = parent.slice(separator + 1);
    const data = await this.apiGet(context, '/openapi/api/list', {
      dir: parentPath, num: 100, page: 1, order: 'name', desc: 0,
    }, 'tenant folder verification');
    const entries = Array.isArray(data.info) ? data.info : Array.isArray(data.list) ? data.list : [];
    const found = entries.find(item => item.server_filename === name && item.isdir === 1 &&
      (item.path === parent || item.path === folderPath));
    if (!found) {
      throw new Error('The verified Gmail evidence folder does not exist in the TeraBox app space. Create it in TeraBox or confirm the official folder-provisioning API with TeraBox before enabling automatic tenant provisioning.');
    }
  }

  async putEvidence({ identity, objectName, content }) {
    if (!this.appRoot) throw new Error('TeraBox application root is not configured');
    const folderPath = tenantArchivePath(this.appRoot, identity);
    if (typeof objectName !== 'string' || objectName.length < 1 || objectName.length > 180 ||
        !/^[A-Za-z0-9][A-Za-z0-9._ -]*$/.test(objectName) ||
        objectName === '.' || objectName === '..' || objectName.endsWith('.') || objectName.endsWith(' ')) {
      throw new Error('Invalid evidence object name');
    }
    const context = await this.getAccessContext();
    await this.verifyTenantFolder(context, folderPath);
    const chunks = chunkBuffers(content, this.chunkSize);
    const blockList = chunks.map(md5);
    const path = `${folderPath}${objectName}`;
    const precreate = await this.apiPost(context, '/openapi/api/precreate', {
      path, autoinit: 1, block_list: JSON.stringify(blockList),
    }, 'upload precreate');

    if (Number(precreate.return_type) === 2) {
      const existing = precreate.info;
      if (!existing || !existing.fs_id || existing.path !== path ||
          Number(existing.size) !== content.length ||
          typeof existing.md5 !== 'string' || existing.md5.toLowerCase() !== md5(content)) {
        throw new Error('An existing remote file does not match the evidence size and checksum; refusing to treat it as archived');
      }
      return { fsId: String(existing.fs_id), path, size: content.length, md5: md5(content), existing: true };
    }
    if (!precreate.uploadid || !Array.isArray(precreate.block_list)) {
      throw new Error('TeraBox precreate returned an incomplete upload session');
    }
    const pendingParts = precreate.block_list.map(Number);
    if (pendingParts.some(index => !Number.isInteger(index) || index < 0 || index >= chunks.length)) {
      throw new Error('TeraBox returned an invalid multipart block list');
    }
    for (const partseq of pendingParts) {
      const uploadUrl = this.apiUrl(context, '/rest/2.0/pcs/superfile2');
      for (const [key, value] of Object.entries({
        method: 'upload', app_id: APP_ID, path, uploadid: precreate.uploadid, partseq,
      })) uploadUrl.searchParams.set(key, String(value));
      const body = new FormData();
      body.set('file', new Blob([chunks[partseq]]), objectName);
      const response = await this.fetchImpl(uploadUrl, {
        method: 'POST', body, signal: AbortSignal.timeout(60000), redirect: 'error',
      });
      const uploaded = await parseResponse(response, 'multipart upload', { allowMissingErrno: true });
      if (Number(uploaded.partseq) !== partseq || uploaded.md5?.toLowerCase() !== blockList[partseq]) {
        throw new Error('TeraBox multipart checksum verification failed');
      }
    }

    const created = await this.apiPost(context, '/openapi/api/create', {
      path, size: content.length, uploadid: precreate.uploadid,
      block_list: JSON.stringify(blockList), rtype: 0,
    }, 'file finalization');
    if (!created.fs_id || created.path !== path || Number(created.size) !== content.length ||
        typeof created.md5 !== 'string' || created.md5.toLowerCase() !== md5(content)) {
      throw new Error('TeraBox final file metadata did not match the uploaded evidence');
    }
    const readback = await this.apiGet(context, '/openapi/api/list', {
      dir: (folderPath.endsWith('/') ? folderPath.slice(0, -1) : folderPath), num: 100, page: 1, order: 'name', desc: 0,
    }, 'final archive read-back');
    const entries = Array.isArray(readback.info) ? readback.info :
      Array.isArray(readback.list) ? readback.list : [];
    const verified = entries.find(item =>
      item.server_filename === objectName && item.path === path &&
      String(item.fs_id) === String(created.fs_id));
    if (!verified || Number(verified.size) !== content.length ||
        typeof verified.md5 !== 'string' || verified.md5.toLowerCase() !== md5(content)) {
      throw new Error('TeraBox remote metadata read-back did not match the uploaded evidence');
    }
    return {
      fsId: String(created.fs_id), path, size: content.length,
      md5: md5(content), existing: false,
    };
  }
}
