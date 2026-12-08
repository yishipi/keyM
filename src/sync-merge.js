import { createHash } from 'node:crypto';
import { gitBlobSha, sha256Hex, wipeBuffer } from './crypto.js';
import { assertUuid, KeyMError } from './input.js';
import { blobPath } from './vault-records.js';
import { META_FILE } from './vault-store.js';

export const syncFile = data => {
  const bytes = Buffer.isBuffer(data) ? data : Buffer.from(data, 'utf8');
  return { data: bytes, sha: gitBlobSha(bytes) };
};

export function decodeEntries(files, codec, assertCurrent) {
  const entries = new Map();
  for (const [path, file] of files) {
    if (!path.startsWith('items/')) continue;
    assertCurrent();
    const item = codec.readItem(path, file.data);
    if (path !== 'items/' + assertUuid(item.id) + '.enc' || !Array.isArray(item.attachments ?? [])) {
      throw new KeyMError('保险库条目结构或文件标识不匹配', { code: 'corrupt_item' });
    }
    entries.set(path, { item, file, files, codec });
  }
  return entries;
}

function readAttachment(entry, attachment) {
  const id = assertUuid(attachment.id, '附件 ID');
  const path = blobPath(id);
  const file = entry.files.get(path);
  if (!file) return null;
  const bytes = entry.codec.readBlob(id, file.data);
  if (bytes.length !== attachment.size || sha256Hex(bytes) !== attachment.sha256) {
    wipeBuffer(bytes);
    throw new KeyMError('附件校验失败，已取消同步', { code: 'corrupt_blob' });
  }
  return { bytes, file };
}

/** Validates authenticated remote records and all attachments they reference before local writes. */
export function validateAttachments(entries, files, codec, assertCurrent) {
  const validated = new Map();
  for (const entry of entries.values()) {
    for (const attachment of entry.item.attachments ?? []) {
      assertCurrent();
      const existing = validated.get(attachment.id);
      if (existing?.sha256 === attachment.sha256 && existing?.size === attachment.size) continue;
      const attachmentData = readAttachment(entry, attachment);
      if (!attachmentData) throw new KeyMError('远端保险库缺少附件，已保留本地数据', { code: 'blob_missing' });
      wipeBuffer(attachmentData.bytes);
      validated.set(attachment.id, attachment);
    }
  }
  for (const [path, file] of files) {
    if (path.startsWith('blobs/') && !validated.has(path.slice(6, -4))) {
      assertCurrent();
      wipeBuffer(codec.readBlob(path.slice(6, -4), file.data));
    }
  }
}

/** Resolves entries before computing which attachment files may be removed. */
export function mergeEntries(local, remote, tracked) {
  const merged = new Map();
  const conflicts = [];
  for (const path of new Set([...local.keys(), ...remote.keys()])) {
    const a = local.get(path);
    const b = remote.get(path);
    const previous = tracked[path];
    const localChanged = Boolean(a) && previous?.localSha256 !== sha256Hex(a.file.data);
    const remoteChanged = Boolean(b) && previous?.remoteSha !== b.file.sha;
    if (!a || !b) {
      const entry = a ?? b;
      if (!previous || localChanged || remoteChanged) merged.set(path, entry);
    } else if (a.file.sha === b.file.sha || JSON.stringify(a.item) === JSON.stringify(b.item)) {
      merged.set(path, a);
    } else if (localChanged && !remoteChanged) {
      merged.set(path, a);
    } else {
      merged.set(path, b);
      if (localChanged && remoteChanged) {
        const copy = conflictCopy(a.item, a.file.sha);
        merged.set('items/' + copy.id + '.enc', { ...a, item: copy, file: null });
        conflicts.push({ originalId: a.item.id, conflictCopyId: copy.id, title: copy.title });
      }
    }
  }
  return { merged, conflicts };
}

function conflictCopy(item, ciphertextSha) {
  const hash = createHash('sha256').update('keym-conflict-v1:').update(ciphertextSha).digest('hex');
  const id = hash.slice(0, 8) + '-' + hash.slice(8, 12) + '-4' + hash.slice(13, 16) + '-8' + hash.slice(17, 20) + '-' + hash.slice(20, 32);
  return { ...item, id, title: item.title + ' (冲突副本 ' + String(item.updatedAt).slice(0, 16).replace('T', ' ') + ')' };
}

/** Reuses compatible ciphertext and encrypts surviving records under the selected data key. */
export function materialize(merged, meta, targetCodec, sources, knownReferences, assertCurrent) {
  const result = new Map([[META_FILE, meta]]);
  const attachedHashes = new Map();
  for (const [path, entry] of merged) {
    assertCurrent();
    result.set(path, entry.file && entry.codec.sameKey(targetCodec) ? entry.file : syncFile(targetCodec.writeItem(entry.item)));
    for (const attachment of entry.item.attachments ?? []) {
      const id = assertUuid(attachment.id, '附件 ID');
      if (attachedHashes.has(id)) {
        if (attachedHashes.get(id) !== attachment.sha256) throw new KeyMError('同一附件有不同内容，已取消同步', { code: 'blob_conflict' });
        continue;
      }
      const sourcePath = blobPath(id);
      const source = entry.files.has(sourcePath) ? entry : sources.find(view => view.files.has(sourcePath));
      const plain = source ? readAttachment(source, attachment) : null;
      if (!plain) throw new KeyMError('合并后的条目缺少附件，已取消同步', { code: 'blob_missing' });
      try {
        result.set(sourcePath, source.codec.sameKey(targetCodec) ? plain.file : syncFile(targetCodec.writeBlob(id, plain.bytes)));
      } finally {
        wipeBuffer(plain.bytes);
      }
      attachedHashes.set(id, attachment.sha256);
    }
  }
  // Older versions could leave an unattached ciphertext after an interrupted upload.
  for (const source of sources) {
    for (const [path, file] of source.files) {
      if (!path.startsWith('blobs/') || result.has(path) || knownReferences.has(path)) continue;
      assertCurrent();
      if (source.codec.sameKey(targetCodec)) {
        result.set(path, file);
      } else {
        const id = path.slice(6, -4);
        const bytes = source.codec.readBlob(id, file.data);
        try { result.set(path, syncFile(targetCodec.writeBlob(id, bytes))); }
        finally { wipeBuffer(bytes); }
      }
    }
  }
  return result;
}

export function diffFiles(current, desired) {
  const changes = [];
  for (const path of new Set([...current.keys(), ...desired.keys()])) {
    const before = current.get(path);
    const after = desired.get(path);
    if (after?.sha !== before?.sha) changes.push([path, after?.data ?? null]);
  }
  return changes;
}
