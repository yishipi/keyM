import {
  argon2,
  createCipheriv,
  createDecipheriv,
  createHash,
  randomBytes,
  randomUUID
} from 'node:crypto';
import { KeyMError } from './input.js';

export const VAULT_FORMAT = 'keym-vault-v1';
export const BLOB_MAGIC = Buffer.from('KEYMBLB1', 'ascii');
export const DEFAULT_KDF = Object.freeze({
  algorithm: 'argon2id',
  memory: 65536, // 64 MiB
  passes: 4,
  parallelism: 1,
  tagLength: 32
});

/** 使用 Node.js 24 原生 Argon2id 派生 256-bit KEK。 */
export function deriveKek(password, kdf) {
  if (typeof password !== 'string' || password.length === 0) {
    throw new KeyMError('请输入主密码');
  }
  if (!kdf || kdf.algorithm !== 'argon2id') {
    throw new KeyMError('不支持的密钥派生算法', { code: 'unsupported_kdf' });
  }
  const salt = Buffer.from(kdf.salt, 'base64');
  if (salt.length < 16) {
    throw new KeyMError('保险库 Salt 无效', { code: 'corrupt_meta' });
  }
  const memory = Number(kdf.memory);
  const passes = Number(kdf.passes);
  const parallelism = Number(kdf.parallelism);
  const tagLength = Number(kdf.tagLength ?? 32);
  if (!Number.isInteger(memory) || memory < 8192 || memory > 1048576 ||
      !Number.isInteger(passes) || passes < 1 || passes > 20 ||
      !Number.isInteger(parallelism) || parallelism < 1 || parallelism > 16 ||
      tagLength !== 32) {
    throw new KeyMError('保险库 KDF 参数异常', { code: 'corrupt_meta' });
  }
  return new Promise((resolve, reject) => {
    argon2('argon2id', {
      message: Buffer.from(password, 'utf8'),
      nonce: salt,
      memory,
      passes,
      parallelism,
      tagLength
    }, (error, derivedKey) => {
      if (error) reject(error);
      else resolve(derivedKey);
    });
  });
}

/** 安全清零敏感 Buffer，降低内存残留风险。 */
export function wipeBuffer(buffer) {
  if (Buffer.isBuffer(buffer)) buffer.fill(0);
}

/** 计算 Buffer 的 SHA-256 十六进制摘要。 */
export function sha256Hex(data) {
  return createHash('sha256').update(data).digest('hex');
}

/** 计算与 Git 对象一致的 blob SHA-1（用于比对 GitHub 远端文件变更）。 */
export function gitBlobSha(data) {
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(data, 'utf8');
  return createHash('sha1').update(`blob ${buf.length}\0`).update(buf).digest('hex');
}

/** AES-256-GCM 加密（强制随机 96-bit IV + AAD 绑定）。 */
export function encryptAesGcm(key, plaintext, aad) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  if (aad) cipher.setAAD(Buffer.isBuffer(aad) ? aad : Buffer.from(aad, 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { iv, tag, ciphertext };
}

/** AES-256-GCM 解密并校验认证标签与 AAD。 */
export function decryptAesGcm(key, { iv, tag, ciphertext }, aad) {
  if (iv.length !== 12 || tag.length !== 16) {
    throw new KeyMError('密文格式无效', { code: 'corrupt_ciphertext' });
  }
  const decipher = createDecipheriv('aes-256-gcm', key, iv);
  if (aad) decipher.setAAD(Buffer.isBuffer(aad) ? aad : Buffer.from(aad, 'utf8'));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

function dekAad(vaultId) {
  return Buffer.from(`${VAULT_FORMAT}:dek:${vaultId}`, 'utf8');
}

function itemAad(itemId) {
  return Buffer.from(`keym-item-v1:${itemId}`, 'utf8');
}

function blobAad(blobId) {
  return Buffer.from(`keym-blob-v1:${blobId}`, 'utf8');
}

/** 创建全新保险库元数据与随机 DEK。 */
export async function createVaultMeta(password, kdfOptions = DEFAULT_KDF) {
  validateMasterPassword(password);
  const vaultId = randomUUID();
  const dek = randomBytes(32);
  const meta = await wrapDekIntoMeta({ vaultId, dek, password, kdfOptions });
  return { meta, dek };
}

/** 使用指定主密码封装已有 DEK（用于初始化或修改主密码）。 */
export async function wrapDekIntoMeta({ vaultId, dek, password, createdAt, kdfOptions = DEFAULT_KDF }) {
  validateMasterPassword(password);
  const kdf = {
    algorithm: 'argon2id',
    salt: randomBytes(32).toString('base64'),
    memory: kdfOptions.memory ?? DEFAULT_KDF.memory,
    passes: kdfOptions.passes ?? DEFAULT_KDF.passes,
    parallelism: kdfOptions.parallelism ?? DEFAULT_KDF.parallelism,
    tagLength: 32
  };
  const kek = await deriveKek(password, kdf);
  try {
    const { iv, tag, ciphertext } = encryptAesGcm(kek, dek, dekAad(vaultId));
    const now = new Date().toISOString();
    return {
      format: VAULT_FORMAT,
      vaultId,
      createdAt: createdAt ?? now,
      updatedAt: now,
      kdf,
      wrappedDek: {
        algorithm: 'aes-256-gcm',
        iv: iv.toString('base64'),
        tag: tag.toString('base64'),
        ciphertext: ciphertext.toString('base64')
      }
    };
  } finally {
    wipeBuffer(kek);
  }
}

/** 使用主密码解封 vault.meta.json，返回 32 字节 DEK。 */
export async function unwrapDekFromMeta(meta, password) {
  if (!meta || meta.format !== VAULT_FORMAT || !meta.vaultId || !meta.wrappedDek) {
    throw new KeyMError('保险库元数据格式不受支持或已损坏', { code: 'corrupt_meta' });
  }
  const kek = await deriveKek(password, meta.kdf);
  try {
    const dek = decryptAesGcm(kek, {
      iv: Buffer.from(meta.wrappedDek.iv, 'base64'),
      tag: Buffer.from(meta.wrappedDek.tag, 'base64'),
      ciphertext: Buffer.from(meta.wrappedDek.ciphertext, 'base64')
    }, dekAad(meta.vaultId));
    if (dek.length !== 32) {
      wipeBuffer(dek);
      throw new KeyMError('解封后的密钥长度异常', { code: 'corrupt_meta' });
    }
    return dek;
  } catch (error) {
    if (error instanceof KeyMError) throw error;
    throw new KeyMError('主密码错误，或保险库元数据已被篡改', { status: 401, code: 'wrong_password' });
  } finally {
    wipeBuffer(kek);
  }
}

/** 加密单条记录为 JSON 密文信封。 */
export function encryptItem(dek, item) {
  const plaintext = Buffer.from(JSON.stringify(item), 'utf8');
  const { iv, tag, ciphertext } = encryptAesGcm(dek, plaintext, itemAad(item.id));
  return JSON.stringify({
    v: 1,
    kind: 'item',
    id: item.id,
    alg: 'aes-256-gcm',
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    ct: ciphertext.toString('base64')
  });
}

/** 解密单条记录并校验 ID 绑定（防文件调包）。 */
export function decryptItem(dek, rawText, expectedId) {
  let envelope;
  try {
    envelope = JSON.parse(rawText);
  } catch {
    throw new KeyMError('记录密文 JSON 已损坏', { code: 'corrupt_item' });
  }
  if (!envelope || envelope.v !== 1 || envelope.kind !== 'item' || envelope.alg !== 'aes-256-gcm') {
    throw new KeyMError('记录密文格式不受支持', { code: 'corrupt_item' });
  }
  if (expectedId && envelope.id !== expectedId) {
    throw new KeyMError('记录文件名与内部标识不匹配，可能已被篡改', { code: 'tampered_item' });
  }
  try {
    const plaintext = decryptAesGcm(dek, {
      iv: Buffer.from(envelope.iv, 'base64'),
      tag: Buffer.from(envelope.tag, 'base64'),
      ciphertext: Buffer.from(envelope.ct, 'base64')
    }, itemAad(envelope.id));
    return JSON.parse(plaintext.toString('utf8'));
  } catch (error) {
    if (error instanceof KeyMError) throw error;
    throw new KeyMError('无法解密记录（密钥不匹配或密文已损坏）', { code: 'decrypt_failed' });
  }
}

/** 加密二进制附件：KEYMBLB1(8) || IV(12) || TAG(16) || CIPHERTEXT。 */
export function encryptBlob(dek, blobId, buffer) {
  const { iv, tag, ciphertext } = encryptAesGcm(dek, buffer, blobAad(blobId));
  return Buffer.concat([BLOB_MAGIC, iv, tag, ciphertext]);
}

/** 解密二进制附件并校验 blobId 绑定。 */
export function decryptBlob(dek, blobId, encryptedBuffer) {
  if (!Buffer.isBuffer(encryptedBuffer) || encryptedBuffer.length < BLOB_MAGIC.length + 12 + 16) {
    throw new KeyMError('附件密文长度无效', { code: 'corrupt_blob' });
  }
  if (!encryptedBuffer.subarray(0, BLOB_MAGIC.length).equals(BLOB_MAGIC)) {
    throw new KeyMError('附件密文头标识无效', { code: 'corrupt_blob' });
  }
  const offset = BLOB_MAGIC.length;
  const iv = encryptedBuffer.subarray(offset, offset + 12);
  const tag = encryptedBuffer.subarray(offset + 12, offset + 28);
  const ciphertext = encryptedBuffer.subarray(offset + 28);
  try {
    return decryptAesGcm(dek, { iv, tag, ciphertext }, blobAad(blobId));
  } catch (error) {
    if (error instanceof KeyMError) throw error;
    throw new KeyMError('无法解密附件（密钥不匹配或密文已损坏）', { code: 'decrypt_failed' });
  }
}

export function validateMasterPassword(password) {
  if (typeof password !== 'string' || password.length < 10) {
    throw new KeyMError('主密码至少需要 10 个字符（建议使用随机生成的主密码或短语）');
  }
  if (password.length > 512) {
    throw new KeyMError('主密码长度不能超过 512 个字符');
  }
}

export { generatePassword } from './passwords.js';

