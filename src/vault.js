import { randomBytes } from 'node:crypto';
import { MAX_CHROME_CSV_BYTES, parseChromePasswordsCsv, passwordFingerprint } from './chrome-import.js';
import { createVaultMeta, DEFAULT_KDF, decryptBlob, decryptItem, encryptBlob, encryptItem, gitBlobSha, sha256Hex, unwrapDekFromMeta, wipeBuffer, wrapDekIntoMeta } from './crypto.js';
import { KeyMError, assertUuid } from './input.js';
import { attachmentIds, blobPath, buildAttachment, buildItem, fileId, itemPath, revise } from './vault-records.js';
import { VaultSession } from './vault-session.js';
import { repoKey, VaultSettings } from './vault-settings.js';
import { META_FILE, SYNC_STATE_FILE, VaultStore } from './vault-store.js';

export { ITEM_TYPES, MAX_ATTACHMENT_BYTES } from './vault-records.js';
export { atomicWriteFile } from './vault-store.js';

const emptySyncState = () => ({ repoKey: '', lastSyncedAt: null, files: {} });
const jsonFile = value => JSON.stringify(value, null, 2) + '\n';

/** Coordinates vault use cases and serializes disk mutations within a single process. */
export class VaultManager {
  constructor(rootDir, { kdfOptions = DEFAULT_KDF, dpapi, onLockChange } = {}) {
    this.store = new VaultStore(rootDir);
    this.vaultDir = this.store.directory;
    this.settings = new VaultSettings(rootDir, dpapi);
    this.session = new VaultSession(onLockChange);
    this.session.onTimeout = () => this.lock('idle_timeout');
    this.kdfOptions = kdfOptions;
    this.meta = null;
    this.items = new Map();
    this.digests = new Map();
    this.syncState = emptySyncState();
    this.queue = Promise.resolve();
  }

  /** Recovers any committed write batch before exposing storage or synchronizing. */
  async initStorage() {
    await this.store.init();
    await this.settings.load();
    this.session.configure(this.settings.autoLockMinutes);
    const meta = await this.store.read(META_FILE);
    this.meta = meta ? readVaultMeta(meta) : null;
    const state = await this.store.read(SYNC_STATE_FILE);
    this.syncState = state ? JSON.parse(state.toString('utf8')) : emptySyncState();
    for await (const path of this.store.files()) {
      const bytes = await this.store.read(path);
      if (bytes) this.digests.set(path, sha256Hex(bytes));
    }
  }

  get initialized() { return this.meta !== null; }
  get unlocked() { return this.session.unlocked; }

  run(work, { unlocked = false, activity = false } = {}) {
    const epoch = this.session.epoch;
    const assertCurrent = () => this.session.assertCurrent(epoch);
    const job = this.queue.then(async () => {
      if (this.store.faulted) throw new KeyMError('保险库有未完成的写入，请重启 KeyM 恢复', { status: 503, code: 'vault_recovery_required' });
      assertCurrent();
      if (unlocked) this.requireUnlocked();
      if (activity) this.session.activity();
      try {
        return await work({ epoch, assertCurrent });
      } catch (error) {
        if (this.store.faulted) this.lock('storage_failure');
        throw error;
      }
    });
    this.queue = job.catch(() => {});
    return job;
  }

  /** Returns status without reading ciphertext from disk. */
  getStatus() {
    const gh = this.settings.github;
    const tracked = this.trackedFiles(repoKey(gh));
    let pendingChanges = 0;
    for (const [path, sha256] of this.digests) if (tracked[path]?.localSha256 !== sha256) pendingChanges++;
    for (const path of Object.keys(tracked)) if (!this.digests.has(path)) pendingChanges++;
    const entries = this.unlocked ? [...this.items.values()] : [];
    const trashCount = entries.filter(item => Boolean(item.deletedAt)).length;
    return {
      initialized: this.initialized, unlocked: this.unlocked,
      csvImportMaxBytes: MAX_CHROME_CSV_BYTES,
      vaultId: this.meta?.vaultId ?? null, metaUpdatedAt: this.meta?.updatedAt ?? null,
      autoLockMinutes: this.settings.autoLockMinutes, autoLockRemainingSec: this.session.remainingSeconds,
      itemCount: this.unlocked ? entries.length - trashCount : null, trashCount: this.unlocked ? trashCount : null,
      github: {
        configured: Boolean(gh.owner && gh.repo && gh.tokenProtected),
        owner: gh.owner, repo: gh.repo, branch: gh.branch, allowPublicRepo: gh.allowPublicRepo,
        hasToken: Boolean(gh.tokenProtected), tokenProtection: gh.tokenProtection,
        lastSyncedAt: this.syncState.repoKey === repoKey(gh) ? this.syncState.lastSyncedAt : null,
        pendingChanges
      }
    };
  }

  trackedFiles(target) {
    return this.syncState.repoKey === target ? (this.syncState.files ?? {}) : {};
  }

  /** Creates a new vault under the same write gate used by restore. */
  createVault(password) {
    return this.run(async ({ epoch, assertCurrent }) => {
      if (this.initialized) throw new KeyMError('本机已存在保险库，请直接解锁', { status: 409, code: 'already_initialized' });
      const { meta, dek } = await createVaultMeta(password, this.kdfOptions);
      try {
        await this.commit([[META_FILE, jsonFile(meta)]], assertCurrent);
        this.meta = meta;
        this.session.open(dek, epoch);
        return this.getStatus();
      } finally {
        if (this.session.key !== dek) wipeBuffer(dek);
      }
    });
  }

  /** Loads and authenticates every entry before enabling an unlocked session. */
  unlock(password) {
    return this.run(async ({ epoch }) => {
      if (!this.meta) throw new KeyMError('本机尚未初始化保险库，请先新建或从 GitHub 拉取', { code: 'not_initialized' });
      const key = await unwrapDekFromMeta(this.meta, password);
      try {
        const items = new Map();
        for await (const path of this.store.files()) {
          if (!path.startsWith('items/')) continue;
          const item = decryptItem(key, (await this.store.read(path)).toString('utf8'), fileId(path));
          items.set(item.id, item);
        }
        this.session.open(key, epoch);
        this.items = items;
        return this.getStatus();
      } finally {
        if (this.session.key !== key) wipeBuffer(key);
      }
    });
  }

  /** Locks immediately even when an asynchronous work item is still pending. */
  lock(reason = 'manual') {
    this.session.lock(reason);
    this.items.clear();
  }

  requireUnlocked() { this.session.requireUnlocked(); }

  touchActivity() {
    this.requireUnlocked();
    this.session.activity();
  }

  /** Changes the password binding, optionally replacing the entire data-key generation. */
  changeMasterPassword(currentPassword, newPassword, rotate = false) {
    return this.run(async ({ epoch, assertCurrent }) => {
      const previousKey = await unwrapDekFromMeta(this.meta, currentPassword);
      const nextKey = rotate ? randomBytes(32) : previousKey;
      try {
        assertCurrent();
        const nextMeta = await wrapDekIntoMeta({
          vaultId: this.meta.vaultId, dek: nextKey, password: newPassword,
          createdAt: this.meta.createdAt, kdfOptions: this.kdfOptions
        });
        const store = this.store;
        const changes = async function* () {
          if (rotate) {
            for await (const path of store.files()) {
              assertCurrent();
              if (path === META_FILE) continue;
              const raw = await store.read(path);
              if (path.startsWith('items/')) {
                yield [path, encryptItem(nextKey, decryptItem(previousKey, raw.toString('utf8'), fileId(path)))];
              } else {
                const plain = decryptBlob(previousKey, fileId(path), raw);
                try { yield [path, encryptBlob(nextKey, fileId(path), plain)]; }
                finally { wipeBuffer(plain); }
              }
            }
          }
          yield [META_FILE, jsonFile(nextMeta)];
        };
        await this.commit(changes(), assertCurrent);
        this.meta = nextMeta;
        if (rotate && this.session.epoch === epoch) this.session.open(nextKey, epoch);
        return this.getStatus();
      } finally {
        wipeBuffer(previousKey);
        if (rotate && this.session.key !== nextKey) wipeBuffer(nextKey);
      }
    }, { unlocked: true, activity: true });
  }

  rotateDek(currentPassword, newPassword) {
    return this.changeMasterPassword(currentPassword, newPassword, true);
  }

  listItems({ includeDeleted = false } = {}) {
    this.requireUnlocked();
    return [...this.items.values()].filter(item => includeDeleted || !item.deletedAt)
      .sort((a, b) => Number(Boolean(b.favorite)) - Number(Boolean(a.favorite)) || String(b.updatedAt).localeCompare(String(a.updatedAt)));
  }

  getItem(id) {
    this.requireUnlocked();
    const item = this.items.get(assertUuid(id, '条目 ID'));
    if (!item) throw new KeyMError('未找到对应条目', { status: 404, code: 'not_found' });
    return item;
  }

  saveItem(input) {
    return this.writeItem(() => buildItem(input, input.id ? this.getItem(input.id) : null));
  }

  /** 校验并批量保存新凭据，将备注冲突和无效行反馈给导入界面。 */
  importChromeCsv(csvText, { tag = 'Chrome' } = {}) {
    return this.run(async ({ epoch, assertCurrent }) => {
      const parsed = parseChromePasswordsCsv(csvText, { tag });
      const staged = preparePasswordImports(this.items.values(), parsed);
      if (staged.items.length) {
        const key = this.session.key;
        const changes = staged.items.map(item => [itemPath(item.id), encryptItem(key, item)]);
        await this.commit(changes, assertCurrent);
        this.session.assertCurrent(epoch);
        for (const item of staged.items) this.items.set(item.id, item);
      }
      return { ...staged.summary, status: this.getStatus() };
    }, { unlocked: true, activity: true });
  }

  setItemDeleted(id, deleted) {
    return this.writeItem(() => revise(this.getItem(id), { deletedAt: deleted ? new Date().toISOString() : null }));
  }

  writeItem(build) {
    return this.run(async ({ epoch, assertCurrent }) => {
      const item = build();
      await this.commit([[itemPath(item.id), encryptItem(this.session.key, item)]], assertCurrent);
      this.installItem(item, epoch);
      return item;
    }, { unlocked: true, activity: true });
  }

  /** Removes a trashed record along with attachments no other record refers to. */
  purgeItem(id) {
    return this.run(async ({ epoch, assertCurrent }) => {
      const item = this.getItem(id);
      if (!item.deletedAt) throw new KeyMError('请先移入回收站后再彻底删除', { status: 409, code: 'must_trash_first' });
      const removable = this.unreferenced(item.id, item.attachments ?? []);
      await this.commit([[itemPath(item.id), null], ...removable.map(path => [path, null])], assertCurrent);
      if (this.session.epoch === epoch) this.items.delete(item.id);
      return { id: item.id, purgedAttachments: removable.length };
    }, { unlocked: true, activity: true });
  }

  /** Saves the attachment and its owning record as one write batch. */
  addAttachment(id, input) {
    return this.run(async ({ epoch, assertCurrent }) => {
      const item = this.getItem(id);
      const { bytes, attachment } = buildAttachment(input);
      let ciphertext;
      try { ciphertext = encryptBlob(this.session.key, attachment.id, bytes); }
      finally { wipeBuffer(bytes); }
      const updated = revise(item, { attachments: [...(item.attachments ?? []), attachment] });
      await this.commit([[blobPath(attachment.id), ciphertext], [itemPath(item.id), encryptItem(this.session.key, updated)]], assertCurrent);
      this.installItem(updated, epoch);
      return { item: updated, attachment };
    }, { unlocked: true, activity: true });
  }

  readAttachment(id, blobId) {
    return this.run(async ({ assertCurrent }) => {
      const item = this.getItem(id);
      const meta = this.findAttachment(item, blobId);
      const enc = await this.store.read(blobPath(meta.id));
      assertCurrent();
      if (!enc) throw new KeyMError('附件密文文件缺失，请先从 GitHub 同步拉取', { status: 404, code: 'blob_missing' });
      return { meta, buffer: decryptBlob(this.session.key, meta.id, enc) };
    }, { unlocked: true, activity: true });
  }

  deleteAttachment(id, blobId) {
    return this.run(async ({ epoch, assertCurrent }) => {
      const item = this.getItem(id);
      const attachment = this.findAttachment(item, blobId);
      const updated = revise(item, { attachments: item.attachments.filter(att => att.id !== attachment.id) });
      const changes = [[itemPath(item.id), encryptItem(this.session.key, updated)], ...this.unreferenced(item.id, [attachment]).map(path => [path, null])];
      await this.commit(changes, assertCurrent);
      this.installItem(updated, epoch);
      return updated;
    }, { unlocked: true, activity: true });
  }

  findAttachment(item, blobId) {
    const id = assertUuid(blobId, '附件 ID');
    const attachment = (item.attachments ?? []).find(entry => entry.id === id);
    if (!attachment) throw new KeyMError('未找到对应附件', { status: 404, code: 'not_found' });
    return attachment;
  }

  unreferenced(exceptId, attachments) {
    const activeIds = attachmentIds([...this.items.values()].filter(item => item.id !== exceptId));
    return attachments.filter(att => !activeIds.has(att.id)).map(att => blobPath(att.id));
  }

  installItem(item, epoch) {
    this.session.assertCurrent(epoch);
    this.items.set(item.id, item);
  }

  saveSettings({ autoLockMinutes }) {
    return this.run(async () => {
      await this.settings.setAutoLock(autoLockMinutes);
      this.session.configure(this.settings.autoLockMinutes);
      return this.getStatus();
    });
  }

  saveGitHubConfig(input) { return this.run(async () => { await this.settings.setGitHub(input); return this.getStatus(); }); }
  clearGitHubToken() { return this.run(async () => { await this.settings.clearToken(); return this.getStatus(); }); }
  resolveGitHubCredentials(input) { return this.settings.credentials(input); }

  /** Grants sync scoped readers and codecs while holding the vault write gate. */
  syncOperation(work, { restore = false } = {}) {
    return this.run(async ({ epoch, assertCurrent }) => {
      if (restore && this.initialized) throw new KeyMError('本机已有保险库，请使用双向同步', { status: 409, code: 'already_initialized' });
      const keys = [];
      const codecFor = key => {
        keys.push(key);
        return {
          sameKey: another => another?.matches(key) ?? false,
          matches: candidate => candidate.equals(key),
          readItem: (path, data) => decryptItem(key, data.toString('utf8'), fileId(path)),
          writeItem: item => Buffer.from(encryptItem(key, item), 'utf8'),
          readBlob: (id, data) => decryptBlob(key, id, data),
          writeBlob: (id, bytes) => encryptBlob(key, id, bytes)
        };
      };
      try {
        return await work({
          assertCurrent,
          localCodec: restore ? null : codecFor(Buffer.from(this.session.key)),
          openCodec: async (meta, password) => codecFor(await unwrapDekFromMeta(meta, password)),
          files: () => this.scanLocalFiles(assertCurrent),
          tracked: target => this.trackedFiles(target),
          credentials: input => this.resolveGitHubCredentials(input),
          apply: async ({ changes, syncState, meta, items, relock }) => {
            await this.commit([...changes, [SYNC_STATE_FILE, jsonFile(syncState)]], assertCurrent);
            this.meta = meta;
            this.syncState = syncState;
            if (relock) this.lock('remote_meta_updated');
            else if (this.session.epoch === epoch && this.unlocked) this.items = items;
            return this.getStatus();
          }
        });
      } finally {
        for (const key of keys) wipeBuffer(key);
      }
    }, { unlocked: !restore, activity: !restore });
  }

  async scanLocalFiles(assertCurrent) {
    const files = new Map();
    for await (const path of this.store.files()) {
      assertCurrent();
      const data = await this.store.read(path);
      if (data) files.set(path, { data, sha: gitBlobSha(data) });
    }
    return files;
  }

  async commit(changes, assertCurrent) {
    const updated = new Map();
    async function* withDigests() {
      for await (const [path, data] of changes) {
        if (path !== SYNC_STATE_FILE) updated.set(path, data === null ? null : sha256Hex(data));
        yield [path, data];
      }
    }
    await this.store.commit(withDigests(), assertCurrent);
    for (const [path, digest] of updated) {
      if (digest === null) this.digests.delete(path);
      else this.digests.set(path, digest);
    }
  }
}

/** Plans the import using active records and earlier rows from the same file. */
function preparePasswordImports(existingItems, parsed) {
  const notesByCredential = new Map();
  for (const item of existingItems) {
    if (item.deletedAt || item.type !== 'password') continue;
    const fingerprint = passwordFingerprint(item.fields);
    const notes = notesByCredential.get(fingerprint) ?? new Set();
    notes.add(normalizeImportNote(item.fields.notes));
    notesByCredential.set(fingerprint, notes);
  }

  const items = [];
  const issues = [...parsed.issues];
  let skippedDuplicates = 0;
  let skippedNoteConflicts = 0;
  for (const entry of parsed.records) {
    const fingerprint = passwordFingerprint(entry.fields);
    const notes = notesByCredential.get(fingerprint);
    const incomingNote = normalizeImportNote(entry.fields.notes);
    if (!notes) {
      items.push(buildItem(entry, null));
      notesByCredential.set(fingerprint, new Set([incomingNote]));
    } else if (!incomingNote || notes.has(incomingNote)) {
      skippedDuplicates++;
    } else {
      skippedNoteConflicts++;
      issues.push({
        line: entry.line, code: 'note_conflict', reason: '同一凭据已有不同备注，请核对源文件中的备注'
      });
    }
  }
  issues.sort((a, b) => a.line - b.line);
  return {
    items, summary: {
      imported: items.length, skippedDuplicates, skippedNoteConflicts, skippedInvalid: parsed.issues.length,
      skippedEmpty: parsed.skippedEmpty, totalRows: parsed.totalRows, issues
    }
  };
}

function normalizeImportNote(value) {
  return String(value ?? '').replace(/\r\n?/g, '\n');
}

/** Parses the v1 metadata before using its identity in a sync decision. */
export function readVaultMeta(bytes) {
  let meta;
  try {
    meta = JSON.parse(bytes.toString('utf8'));
    if (meta.format === 'keym-vault-v1' && assertUuid(meta.vaultId) && meta.kdf && meta.wrappedDek) return meta;
  } catch { /* Invalid format. */ }
  throw new KeyMError('保险库元数据损坏或格式不受支持', { code: 'corrupt_meta' });
}
