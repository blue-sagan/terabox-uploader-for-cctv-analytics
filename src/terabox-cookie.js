import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash, timingSafeEqual } from 'node:crypto';
import TeraBoxApp from 'terabox-api';
import { hashFile, uploadChunks } from 'terabox-api/helper.js';
import { tenantEvidencePath, safeObjectName } from './security.js';

function expectedRemoteMd5(hash) {
  return hash.chunks.length > 1
    ? createHash('md5').update(JSON.stringify(hash.chunks)).digest('hex')
    : hash.file;
}

function providerOk(result, operation) {
  if (!result || Number(result.errno) !== 0) {
    throw new Error(`TeraBox ${operation} failed (provider code ${Number.isFinite(Number(result?.errno)) ? result.errno : 'unknown'})`);
  }
  return result;
}

export class TeraBoxCookieArchive {
  constructor({
    ndus,
    appFactory = cookie => new TeraBoxApp(cookie),
    hashFileImpl = hashFile,
    uploadChunksImpl = uploadChunks,
    maxFileBytes = 10 * 1024 * 1024,
    temporaryDirectory = tmpdir(),
  }) {
    if (typeof ndus !== 'string' || ndus.length < 16 || ndus.length > 8192 ||
        /[\r\n;\u0000]/.test(ndus)) {
      throw new Error('A valid owner TeraBox NDUS session cookie is required');
    }
    this.ndus = ndus;
    this.appFactory = appFactory;
    this.hashFileImpl = hashFileImpl;
    this.uploadChunksImpl = uploadChunksImpl;
    this.maxFileBytes = maxFileBytes;
    this.temporaryDirectory = temporaryDirectory;
    this.accountCheck = null;
  }

  async getApp() {
    const app = this.appFactory(this.ndus);
    const check = await app.checkLogin();
    if (!check || Number(check.errno) !== 0) {
      throw new Error('The owner TeraBox session is invalid or expired; reconnect the owner account');
    }
    return app;
  }

  async putEvidence({ identity, objectName, content }) {
    const tenantPath = '/' + tenantEvidencePath(identity).replace(/^\/+|\/+$/g, '');
    const name = safeObjectName(objectName);
    if (!Buffer.isBuffer(content) || content.length < 1 || content.length > this.maxFileBytes) {
      throw new Error('Evidence content is empty or exceeds the configured upload limit');
    }

    const app = await this.getApp();
    let folder = await app.getRemoteDir(tenantPath);
    if (!folder || Number(folder.errno) !== 0) {
      providerOk(await app.createDir(tenantPath), 'tenant folder creation');
      folder = await app.getRemoteDir(tenantPath);
    }
    folder = providerOk(folder, 'tenant folder verification');
    if (!Array.isArray(folder.list)) {
      throw new Error('TeraBox tenant folder listing was not valid');
    }

    const existing = folder.list.find(item => item.server_filename === name);
    const temporary = await mkdtemp(join(this.temporaryDirectory, 'melyqra-evidence-'));
    const filePath = join(temporary, name);
    try {
      await writeFile(filePath, content, { flag: 'wx', mode: 0o600 });
      const hash = await this.hashFileImpl(filePath);
      if (!hash || typeof hash.file !== 'string' || !/^[a-f0-9]{32}$/.test(hash.file) ||
          !Array.isArray(hash.chunks) || !hash.chunks.length ||
          hash.chunks.some(value => typeof value !== 'string' || !/^[a-f0-9]{32}$/.test(value))) {
        throw new Error('The cloned TeraBox uploader produced invalid evidence hashes');
      }

      const fullPath = `${tenantPath.replace(/\/+$/, '')}/${name}`;
      const remoteMd5 = expectedRemoteMd5(hash);
      if (existing) {
        if (Number(existing.size) !== content.length) {
          throw new Error('A different file already exists at this evidence path; refusing to overwrite it');
        }
        const meta = providerOk(await app.getFileMeta([fullPath]), 'existing evidence verification');
        const record = meta.info?.[0];
        if (!record || Number(record.size) !== content.length ||
            typeof record.md5 !== 'string' || record.md5.toLowerCase() !== remoteMd5) {
          throw new Error('An existing remote file failed size or checksum verification');
        }
        return { fsId: String(record.fs_id), path: fullPath, size: content.length, md5: remoteMd5, fileMd5: hash.file, existing: true };
      }

      const uploadData = {
        remote_dir: tenantPath.replace(/\/+$/, ''),
        file: name,
        size: content.length,
        hash,
        upload_id: '',
      };
      const precreate = providerOk(await app.precreateFile(uploadData), 'upload precreate');
      if (typeof precreate.uploadid !== 'string' || !Array.isArray(precreate.block_list)) {
        throw new Error('TeraBox did not return a valid resumable upload session');
      }
      uploadData.upload_id = precreate.uploadid;
      uploadData.uploaded = new Array(hash.chunks.length).fill(true);
      for (const block of precreate.block_list) {
        const index = Number(block);
        if (!Number.isInteger(index) || index < 0 || index >= uploadData.uploaded.length) {
          throw new Error('TeraBox returned an invalid pending chunk index');
        }
        uploadData.uploaded[index] = false;
      }
      const uploaded = await this.uploadChunksImpl(app, uploadData, filePath, 3, 5);
      if (!uploaded?.ok) throw new Error('One or more TeraBox evidence chunks failed to upload');

      const created = providerOk(await app.createFile(uploadData), 'file finalization');
      if (typeof created.path !== 'string' || Number(created.size) !== content.length) {
        throw new Error('TeraBox finalization metadata did not match the evidence size');
      }
      const readback = providerOk(await app.getFileMeta([created.path]), 'final evidence read-back');
      const finalMeta = readback.info?.[0];
      if (!finalMeta || Number(finalMeta.size) !== content.length ||
          typeof finalMeta.md5 !== 'string' || finalMeta.md5.toLowerCase() !== remoteMd5) {
        throw new Error('TeraBox remote evidence failed final size or MD5 verification');
      }
      return {
        fsId: String(finalMeta.fs_id ?? created.fs_id),
        path: created.path,
        size: content.length,
        md5: remoteMd5,
        fileMd5: hash.file,
        existing: false,
      };
    } finally {
      await rm(temporary, { recursive: true, force: true });
    }
  }
}

export function safeInternalTokenMatch(expected, supplied) {
  if (typeof expected !== 'string' || expected.length < 32 ||
      typeof supplied !== 'string' || supplied.length !== expected.length) return false;
  return timingSafeEqual(Buffer.from(expected), Buffer.from(supplied));
}
