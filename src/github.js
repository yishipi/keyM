import { sha256Hex } from './crypto.js';
import { GitHubClient } from './github-client.js';
import { KeyMError, text } from './input.js';
import { readVaultMeta } from './vault.js';
import { blobPath } from './vault-records.js';
import { META_FILE } from './vault-store.js';
import { repoKey } from './vault-settings.js';
import { decodeEntries, diffFiles, materialize, mergeEntries, validateAttachments } from './sync-merge.js';

/** Coordinates validation, merge and commit for manual GitHub synchronization. */
export class GitHubSyncService {
  constructor(vault, options = {}) {
    this.vault = vault;
    this.client = new GitHubClient(options);
  }

  async testConnection(input = {}) {
    const creds = await this.vault.resolveGitHubCredentials(input);
    const info = await this.client.repoInfo(creds);
    const remote = await this.client.readSnapshot(creds);
    const paths = [...remote.files.keys()];
    return {
      owner: creds.owner, repo: creds.repo, branch: creds.branch, private: Boolean(info.private),
      defaultBranch: info.default_branch, remoteHasVault: remote.files.has(META_FILE),
      remoteItemCount: paths.filter(path => path.startsWith('items/')).length,
      remoteBlobCount: paths.filter(path => path.startsWith('blobs/')).length
    };
  }

  /** Restores a verified initial snapshot without exposing any files from a failed recovery. */
  pullRemoteToLocal(input = {}) {
    const password = text(input.masterPassword, '原保险库主密码', { max: 512, trim: false });
    return this.vault.syncOperation(async scope => {
      const creds = await scope.credentials(input);
      await this.client.repoInfo(creds, true);
      const remote = await this.client.readSnapshot(creds);
      if (!remote.files.has(META_FILE)) throw new KeyMError('远端分支没有保险库', { status: 404, code: 'remote_vault_missing' });
      const files = await this.download(creds, remote, new Map(), scope.assertCurrent);
      const meta = readVaultMeta(files.get(META_FILE).data);
      const codec = await scope.openCodec(meta, password);
      validateAttachments(decodeEntries(files, codec, scope.assertCurrent), files, codec, scope.assertCurrent);
      const status = await scope.apply({
        changes: diffFiles(new Map(), files), syncState: makeSyncState(creds, files), meta, relock: true
      });
      return { pulled: files.size, vaultId: meta.vaultId, status };
    }, { restore: true });
  }

  sync(input = {}) {
    return this.vault.syncOperation(async scope => {
      const creds = await scope.credentials(input);
      const info = await this.client.repoInfo(creds, true);
      const remote = await this.client.readSnapshot(creds);
      const localFiles = await scope.files();
      if (!remote.files.has(META_FILE) && remote.files.size) {
        throw new KeyMError('远端保存了未提交完整的保险库，请先核对该分支', { status: 409, code: 'remote_vault_missing' });
      }
      const remoteFiles = await this.download(creds, remote, localFiles, scope.assertCurrent);
      const tracked = scope.tracked(repoKey(creds));
      const keys = await chooseCodecs(scope, input, localFiles.get(META_FILE), remoteFiles.get(META_FILE), tracked[META_FILE]);
      const local = decodeEntries(localFiles, scope.localCodec, scope.assertCurrent);
      const unchangedRemote = keys.tryLocalForRemote && remoteFiles.size === Object.keys(tracked).length &&
        [...remoteFiles].every(([path, file]) => tracked[path]?.remoteSha === file.sha);
      const remoteEntries = unchangedRemote ? new Map() : readRemoteEntries(remoteFiles, keys, scope.assertCurrent);
      const { merged, conflicts } = unchangedRemote ? { merged: local, conflicts: [] } : mergeEntries(local, remoteEntries, tracked);
      const knownReferences = new Set();
      for (const list of [local, remoteEntries]) {
        for (const { item } of list.values()) for (const attachment of item.attachments ?? []) knownReferences.add(blobPath(attachment.id));
      }
      const desired = materialize(merged, keys.targetMeta, keys.targetCodec, [
        { files: localFiles, codec: scope.localCodec },
        ...(unchangedRemote ? [] : [{ files: remoteFiles, codec: keys.remoteCodec }])
      ], knownReferences, scope.assertCurrent);
      const changes = diffFiles(localFiles, desired);
      const uploads = diffFiles(remoteFiles, desired);
      await this.client.publish(creds, info, remote, desired, scope.assertCurrent);
      const status = await scope.apply({
        changes, syncState: makeSyncState(creds, desired), meta: readVaultMeta(keys.targetMeta.data),
        items: new Map([...merged.values()].map(entry => [entry.item.id, entry.item])), relock: keys.relock
      });
      return {
        pushed: uploads.filter(([, data]) => data !== null).length,
        pulled: changes.filter(([, data]) => data !== null).length,
        deletedRemote: uploads.filter(([, data]) => data === null).length,
        deletedLocal: changes.filter(([, data]) => data === null).length,
        conflicts, relockRequired: keys.relock, status
      };
    });
  }

  async download(creds, remote, local, assertCurrent) {
    const files = new Map();
    for (const [path, sha] of remote.files) {
      assertCurrent();
      const existing = local.get(path);
      files.set(path, existing?.sha === sha ? existing : { data: await this.client.download(creds, sha), sha });
    }
    return files;
  }
}

async function chooseCodecs(scope, input, localFile, remoteFile, previous) {
  const localCodec = scope.localCodec;
  const local = { targetMeta: localFile, targetCodec: localCodec, remoteCodec: localCodec, relock: false };
  if (!remoteFile || localFile.sha === remoteFile.sha) return local;
  const remoteMeta = readVaultMeta(remoteFile.data);
  if (readVaultMeta(localFile.data).vaultId !== remoteMeta.vaultId) {
    throw new KeyMError('远端仓库存在另一个保险库', { status: 409, code: 'vault_id_mismatch' });
  }
  const remoteChanged = previous?.remoteSha !== remoteFile.sha;
  if (!remoteChanged && input.remotePassword == null) return { ...local, tryLocalForRemote: true };
  if (input.remotePassword == null) throw remotePasswordRequired();
  const password = text(input.remotePassword, '远端保险库主密码', { max: 512, trim: false });
  const remoteCodec = await scope.openCodec(remoteMeta, password);
  if (!remoteChanged) return { ...local, remoteCodec };
  return { targetMeta: remoteFile, remoteCodec, targetCodec: remoteCodec, relock: true };
}

function readRemoteEntries(files, keys, assertCurrent) {
  try {
    const entries = decodeEntries(files, keys.remoteCodec, assertCurrent);
    validateAttachments(entries, files, keys.remoteCodec, assertCurrent);
    return entries;
  } catch (error) {
    if (keys.tryLocalForRemote && ['decrypt_failed', 'corrupt_blob'].includes(error.code)) throw remotePasswordRequired();
    throw error;
  }
}

function remotePasswordRequired() {
  return new KeyMError('请输入与远端快照对应的主密码，才能安全合并本地修改', { status: 409, code: 'remote_password_required' });
}

function makeSyncState(creds, files) {
  return {
    repoKey: repoKey(creds), lastSyncedAt: new Date().toISOString(),
    files: Object.fromEntries([...files].map(([path, { data, sha }]) => [path, { remoteSha: sha, localSha256: sha256Hex(data) }]))
  };
}
