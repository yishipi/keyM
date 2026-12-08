#!/usr/bin/env node
import { argon2, createDecipheriv, createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import { chmod, lstat, mkdir, readdir, readFile, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { emitKeypressEvents } from 'node:readline';
import { createInterface } from 'node:readline/promises';
import { pathToFileURL } from 'node:url';
import { promisify } from 'node:util';

const BLOB_MAGIC = Buffer.from('KEYMBLB1', 'ascii');
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const runFile = promisify(execFile);

function deriveKek(password, kdf) {
  const nonce = Buffer.from(kdf.salt, 'base64');
  const { memory, passes, parallelism, tagLength = 32 } = kdf;
  if (kdf.algorithm !== 'argon2id' || nonce.length < 16 ||
      !Number.isInteger(memory) || memory < 8192 || memory > 1048576 ||
      !Number.isInteger(passes) || passes < 1 || passes > 20 ||
      !Number.isInteger(parallelism) || parallelism < 1 || parallelism > 16 || tagLength !== 32) {
    throw new Error('保险库 KDF 参数异常');
  }
  return new Promise((done, fail) => {
    argon2('argon2id', { message: Buffer.from(password, 'utf8'), nonce, memory, passes, parallelism, tagLength },
      (error, key) => error ? fail(error) : done(key));
  });
}

function decrypt(key, iv, tag, data, aad) {
  if (iv.length !== 12 || tag.length !== 16) throw new Error('密文格式无效');
  const decipher = createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAAD(Buffer.from(aad, 'utf8'));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(data), decipher.final()]);
}

function openEnvelope(key, envelope, aad) {
  return decrypt(key, Buffer.from(envelope.iv, 'base64'), Buffer.from(envelope.tag, 'base64'),
    Buffer.from(envelope.ct ?? envelope.ciphertext, 'base64'), aad);
}

/** Creates a private output directory before writing any recovered plaintext. */
async function prepareOutput(path) {
  await mkdir(path, { recursive: true, mode: 0o700 });
  const info = await lstat(path);
  if (!info.isDirectory() || info.isSymbolicLink() || (await readdir(path)).length) {
    throw new Error('请指定新的或空的恢复目录');
  }
  if (process.platform !== 'win32') {
    await chmod(path, 0o700);
    return;
  }
  const path64 = Buffer.from(path, 'utf8').toString('base64');
  const script = [
    "$ErrorActionPreference = 'Stop'",
    "$path = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + path64 + "'))",
    '$owner = [System.Security.Principal.WindowsIdentity]::GetCurrent().User',
    '$acl = [System.Security.AccessControl.DirectorySecurity]::new()',
    '$acl.SetOwner($owner)',
    '$acl.SetAccessRuleProtection($true, $false)',
    "$rule = [System.Security.AccessControl.FileSystemAccessRule]::new($owner, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')",
    '$acl.AddAccessRule($rule)',
    '[System.IO.Directory]::SetAccessControl($path, $acl)',
    '$actual = [System.IO.Directory]::GetAccessControl($path)',
    '$rules = $actual.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])',
    "if (-not $actual.AreAccessRulesProtected -or $rules.Count -ne 1 -or $rules[0].IdentityReference.Value -ne $owner.Value) { throw 'Cannot verify recovery ACL' }"
  ].join('\n');
  try {
    await runFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')],
      { windowsHide: true, timeout: 30000 });
  } catch {
    throw new Error('无法确认恢复目录的 Windows 访问权限，未写入明文');
  }
}

async function entriesAt(directory) {
  try {
    return await readdir(directory, { withFileTypes: true });
  } catch (error) {
    if (error.code === 'ENOENT') return [];
    throw error;
  }
}

function writeJson(path, data) {
  return writeFile(path, JSON.stringify(data, null, 2) + '\n', { mode: 0o600, flag: 'wx' });
}

async function restoreAttachment(source, target, dek, item, attachment) {
  if (!UUID.test(attachment.id)) throw new Error('附件标识无效');
  const enc = await readFile(join(source, 'blobs', attachment.id + '.enc'));
  if (!enc.subarray(0, 8).equals(BLOB_MAGIC)) throw new Error('附件密文头无效');
  const bytes = decrypt(dek, enc.subarray(8, 20), enc.subarray(20, 36), enc.subarray(36), 'keym-blob-v1:' + attachment.id);
  try {
    if (bytes.length !== attachment.size || createHash('sha256').update(bytes).digest('hex') !== attachment.sha256) {
      throw new Error('附件摘要与记录不匹配');
    }
    const safeName = String(attachment.filename).replace(/[^a-zA-Z0-9._\p{L}\p{N}-]/gu, '_');
    const display = [...safeName].slice(0, 40).join('').replace(/\.+$/, '');
    const filename = item.id + '_' + attachment.id + '_' + (display || 'attachment');
    await writeFile(join(target, filename), bytes, { mode: 0o600, flag: 'wx' });
    return 'attachments/' + filename;
  } finally {
    bytes.fill(0);
  }
}

/** Verifies and restores as much of a v1 vault as is readable, with a complete result report. */
export async function recoverVault({ vaultDir, outDir, password }) {
  const source = resolve(vaultDir);
  const target = resolve(outDir);
  const pending = await entriesAt(join(source, '.transaction'));
  if (pending.some(entry => entry.name === 'commit.json')) {
    throw new Error('本地保险库有未完成的写入，请先启动 KeyM 恢复后再导出');
  }
  const meta = JSON.parse(await readFile(join(source, 'vault.meta.json'), 'utf8'));
  if (meta.format !== 'keym-vault-v1' || !UUID.test(meta.vaultId)) throw new Error('不支持的保险库格式');
  const kek = await deriveKek(password, meta.kdf);
  let dek;
  try {
    dek = openEnvelope(kek, meta.wrappedDek, 'keym-vault-v1:dek:' + meta.vaultId);
  } catch (cause) {
    throw new Error('主密码错误或保险库元数据已损坏', { cause });
  } finally {
    kek.fill(0);
  }

  try {
    if (dek.length !== 32) throw new Error('数据密钥长度无效');
    const itemsDir = join(source, 'items');
    const entries = await entriesAt(itemsDir);
    await prepareOutput(target);
    const attachmentsDir = join(target, 'attachments');
    await mkdir(attachmentsDir, { mode: 0o700 });
    const items = [];
    const failures = [];
    let attachmentCount = 0;

    for (const entry of entries) {
      if (!entry.isFile() || !entry.name.endsWith('.enc')) continue;
      const id = entry.name.slice(0, -4);
      let item;
      try {
        const env = JSON.parse(await readFile(join(itemsDir, entry.name), 'utf8'));
        if (!UUID.test(id) || env.id !== id || env.kind !== 'item' || env.v !== 1 || env.alg !== 'aes-256-gcm') {
          throw new Error('条目标识或密文格式无效');
        }
        const plain = openEnvelope(dek, env, 'keym-item-v1:' + id);
        try { item = JSON.parse(plain.toString('utf8')); }
        finally { plain.fill(0); }
        if (item.id !== id || !Array.isArray(item.attachments ?? [])) throw new Error('条目内容格式无效');
        items.push(item);
      } catch (error) {
        failures.push({ file: entry.name, error: error.code ?? error.message });
        continue;
      }

      for (const attachment of item.attachments ?? []) {
        try {
          attachment.recoveredPath = await restoreAttachment(source, attachmentsDir, dek, item, attachment);
          attachmentCount++;
        } catch (error) {
          failures.push({ itemId: id, attachmentId: attachment.id, filename: attachment.filename, error: error.code ?? error.message });
        }
      }
    }

    const result = {
      count: items.length, attachmentCount, outDir: target, failures,
      status: failures.length ? (items.length ? 'partial' : 'failed') : 'complete'
    };
    await writeJson(join(target, 'recovered-items.json'), items);
    await writeJson(join(target, 'recovery-report.json'), result);
    return result;
  } finally {
    dek.fill(0);
  }
}

/** Reads the interactive master password without echoing keystrokes. */
async function readPassword() {
  if (process.env.KEYM_RECOVERY_PASSWORD !== undefined) return process.env.KEYM_RECOVERY_PASSWORD;
  const input = process.stdin;
  if (!input.isTTY) {
    const rl = createInterface({ input, terminal: false });
    try {
      const result = await rl[Symbol.asyncIterator]().next();
      if (!result.done) return result.value;
      throw new Error('未读取到保险库主密码');
    } finally { rl.close(); }
  }
  process.stderr.write('请输入保险库主密码: ');
  const previousRaw = input.isRaw;
  emitKeypressEvents(input);
  let password = '';
  return new Promise((resolvePassword, reject) => {
    function finish(error) {
      input.removeListener('keypress', onKey);
      input.setRawMode(previousRaw);
      input.pause();
      process.stderr.write('\n');
      if (error) reject(error);
      else resolvePassword(password);
    }
    function onKey(value, key = {}) {
      if (key.ctrl && (key.name === 'c' || key.name === 'd')) finish(new Error('恢复已取消'));
      else if (key.name === 'return' || key.name === 'enter') finish();
      else if (key.name === 'backspace') password = [...password].slice(0, -1).join('');
      else if (value && !key.ctrl && !key.meta && !/[\u0000-\u001f\u007f]/.test(value)) password += value;
    }
    input.setRawMode(true);
    input.on('keypress', onKey);
    input.resume();
  });
}

async function main() {
  const [vaultDir, outDir] = process.argv.slice(2);
  if (!vaultDir || !outDir) {
    console.error('用法: node recover.mjs <vault目录路径> <空的导出目录>');
    process.exitCode = 1;
    return;
  }
  try {
    const result = await recoverVault({ vaultDir, outDir, password: await readPassword() });
    const outcome = { complete: '解密完成', partial: '部分恢复', failed: '恢复失败' }[result.status];
    const summary = outcome + '，恢复 ' + result.count + ' 条记录和 ' + result.attachmentCount + ' 个附件，详情见 recovery-report.json';
    if (result.status === 'complete') console.log(summary);
    else {
      console.error(summary);
      process.exitCode = result.status === 'partial' ? 2 : 1;
    }
  } catch (error) {
    console.error('解密失败：' + error.message);
    process.exitCode = 1;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) await main();
