import { randomUUID } from 'node:crypto';
import { sha256Hex } from './crypto.js';
import { KeyMError, record, stringList, text } from './input.js';
import { parseTotpInput } from './totp.js';

export const ITEM_TYPES = Object.freeze(['password', 'ssh_key', 'recovery', 'note']);
export const MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024;
export const PASSWORD_FIELD_LIMITS = Object.freeze({ url: 2048, username: 1000, password: 2000, notes: 20_000 });

export const itemPath = id => 'items/' + id + '.enc';
export const blobPath = id => 'blobs/' + id + '.enc';
export const fileId = path => path.slice(path.indexOf('/') + 1, -4);

/** Builds the next revision of an entry from validated boundary input. */
export function buildItem(input, existing) {
  const data = record(input, '条目信息');
  const type = existing?.type ?? text(data.type, '条目类型', { max: 32 });
  if (!ITEM_TYPES.includes(type)) throw new KeyMError('不支持的条目类型：' + type);
  const now = new Date().toISOString();
  return {
    id: existing?.id ?? randomUUID(), type,
    title: text(data.title, '标题', { max: 160 }),
    tags: stringList(data.tags, '标签'),
    favorite: typeof data.favorite === 'boolean' ? data.favorite : Boolean(existing?.favorite),
    deletedAt: existing?.deletedAt ?? null,
    createdAt: existing?.createdAt ?? now,
    updatedAt: now,
    revision: (existing?.revision ?? 0) + 1,
    fields: sanitizeFields(type, record(data.fields ?? {}, '字段')),
    attachments: existing?.attachments ?? []
  };
}

export function revise(item, change) {
  return { ...item, ...change, updatedAt: new Date().toISOString(), revision: (item.revision ?? 0) + 1 };
}

/** Decodes an upload and builds the attachment reference stored inside the encrypted entry. */
export function buildAttachment({ filename, mimeType, contentBase64 }) {
  const name = text(filename, '附件文件名', { max: 180 }).replace(/[\\/:*?"<>|]+/g, '_');
  const type = text(mimeType || 'application/octet-stream', '文件类型', { max: 120 });
  const encoded = text(contentBase64, '文件内容', { max: 14 * 1024 * 1024, trim: false });
  const bytes = Buffer.from(encoded, 'base64');
  if (bytes.length === 0 || bytes.length > MAX_ATTACHMENT_BYTES || bytes.toString('base64') !== encoded) {
    bytes.fill(0);
    throw new KeyMError('附件内容无效或单个附件超过 10 MB');
  }
  return { bytes, attachment: {
    id: randomUUID(), filename: name, mimeType: type, size: bytes.length,
    sha256: sha256Hex(bytes), uploadedAt: new Date().toISOString()
  } };
}

export function attachmentIds(items) {
  const ids = new Set();
  for (const item of items) for (const attachment of item.attachments ?? []) ids.add(attachment.id);
  return ids;
}

function sanitizeFields(type, fields) {
  if (type === 'password') {
    const totpSecret = text(fields.totpSecret, 'TOTP 密钥', { optional: true, max: 500 });
    if (totpSecret) parseTotpInput(totpSecret);
    return {
      username: text(fields.username, '用户名', { optional: true, max: PASSWORD_FIELD_LIMITS.username, trim: false }),
      password: text(fields.password, '密码', { optional: true, max: PASSWORD_FIELD_LIMITS.password, trim: false }),
      url: text(fields.url, '网址', { optional: true, max: PASSWORD_FIELD_LIMITS.url, trim: false }),
      totpSecret,
      notes: text(fields.notes, '备注', { optional: true, max: PASSWORD_FIELD_LIMITS.notes, trim: false })
    };
  }
  if (type === 'ssh_key') {
    return {
      alias: text(fields.alias, 'SSH 别名', { optional: true, max: 120 }),
      host: text(fields.host, '主机/用途', { optional: true, max: 300 }),
      username: text(fields.username, 'SSH 用户名', { optional: true, max: 200 }),
      port: text(fields.port, '端口', { optional: true, max: 16 }),
      keyType: text(fields.keyType, '密钥类型', { optional: true, max: 60 }),
      privateKey: text(fields.privateKey, 'SSH 私钥', { optional: true, max: 200_000, trim: false }),
      publicKey: text(fields.publicKey, 'SSH 公钥', { optional: true, max: 50_000, trim: false }),
      passphrase: text(fields.passphrase, '私钥口令', { optional: true, max: 2000, trim: false }),
      notes: text(fields.notes, '备注', { optional: true, max: 20_000, trim: false })
    };
  }
  if (type === 'recovery') {
    const totpSecret = text(fields.totpSecret, 'TOTP 密钥', { optional: true, max: 500 });
    if (totpSecret) parseTotpInput(totpSecret);
    return {
      service: text(fields.service, '所属服务', { optional: true, max: 200 }),
      account: text(fields.account, '账号/邮箱', { optional: true, max: 300 }),
      recoveryCodes: text(fields.recoveryCodes, '2FA 恢复码', { optional: true, max: 50_000, trim: false }),
      totpSecret,
      notes: text(fields.notes, '备注', { optional: true, max: 20_000, trim: false })
    };
  }
  return {
    content: text(fields.content, '安全笔记内容', { optional: true, max: 100_000, trim: false })
  };
}
