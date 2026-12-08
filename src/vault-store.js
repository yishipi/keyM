import { mkdir, readFile, readdir, rm, rmdir, writeFile } from 'node:fs/promises';
import { renameSync } from 'node:fs';
import { atomicWriteFile } from './file-write.js';
import { join } from 'node:path';
import { KeyMError } from './input.js';

export const META_FILE = 'vault.meta.json';
export const SYNC_STATE_FILE = 'sync-state.json';
const FILE_PATTERN = /^(items|blobs)\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.enc$/;

export function isVaultFile(path) {
  return path === META_FILE || FILE_PATTERN.test(path);
}

export async function readOptional(path) {
  try {
    return await readFile(path);
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
}

export { atomicWriteFile } from './file-write.js';

/** Owns the encrypted file layout and replays committed write batches after interruption. */
export class VaultStore {
  constructor(root) {
    this.root = root;
    this.directory = join(root, 'vault');
    this.transaction = join(this.directory, '.transaction');
    this.manifest = join(this.transaction, 'commit.json');
    this.faulted = false;
  }

  async init() {
    await mkdir(join(this.directory, 'items'), { recursive: true });
    await mkdir(join(this.directory, 'blobs'), { recursive: true });
    const pending = await readOptional(this.manifest);
    if (pending) await this.apply(JSON.parse(pending.toString('utf8')));
    await this.cleanStage();
  }

  path(file) {
    if (file === SYNC_STATE_FILE) return join(this.root, file);
    if (isVaultFile(file)) return join(this.directory, file);
    throw new KeyMError('无效的保险库文件路径', { code: 'invalid_vault_path' });
  }

  read(file) {
    return readOptional(this.path(file));
  }

  /** Enumerates only files owned by the vault. */
  async *files() {
    if (await this.read(META_FILE)) yield META_FILE;
    for (const dir of ['items', 'blobs']) {
      for (const entry of await readdir(join(this.directory, dir), { withFileTypes: true })) {
        const file = dir + '/' + entry.name;
        if (entry.isFile() && isVaultFile(file)) yield file;
      }
    }
  }

  /** Stages a batch before recording intent. Once intent is recorded, startup can finish it. */
  async commit(changes, assertCurrent = () => {}) {
    if (this.faulted) {
      throw new KeyMError('保险库有未完成的写入，请重启 KeyM 恢复', { status: 503, code: 'vault_recovery_required' });
    }
    await this.cleanStage();
    await mkdir(this.transaction, { recursive: true });
    const manifest = [];
    let recorded = false;
    try {
      for await (const [file, data] of changes) {
        this.path(file);
        const stage = data === null ? null : manifest.length + '.stage';
        if (stage) await writeFile(join(this.transaction, stage), data, { flag: 'wx', flush: true });
        manifest.push({ file, stage });
      }
      const intent = join(this.transaction, 'intent.json');
      await writeFile(intent, JSON.stringify(manifest), { flag: 'wx', flush: true });
      assertCurrent();
      renameSync(intent, this.manifest);
      recorded = true;
      await this.apply(manifest);
    } catch (error) {
      if (recorded || await readOptional(this.manifest)) {
        this.faulted = true;
      } else {
        await this.cleanStage();
      }
      throw error;
    }
    await this.cleanStage().catch(() => {});
  }

  async apply(manifest) {
    for (const { file, stage } of manifest) {
      if (stage !== null && !/^\d+\.stage$/.test(stage)) throw new Error('Invalid vault transaction');
      const target = this.path(file);
      if (stage === null) await rm(target, { force: true });
      else await atomicWriteFile(target, await readFile(join(this.transaction, stage)));
    }
    await rm(this.manifest);
  }

  async cleanStage() {
    let files;
    try {
      files = await readdir(this.transaction);
    } catch (error) {
      if (error.code === 'ENOENT') return;
      throw error;
    }
    for (const file of files) await rm(join(this.transaction, file), { force: true });
    await rmdir(this.transaction);
  }
}

