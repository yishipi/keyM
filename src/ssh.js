import { realpathSync } from 'node:fs';
import { mkdir, readFile, stat } from 'node:fs/promises';
import { homedir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { atomicWriteFile } from './file-write.js';
import { writePrivateKey } from './private-file.js';
import { KeyMError, assertUuid, text } from './input.js';

const START_PREFIX = '# >>> KeyM managed: ';
const END_PREFIX = '# <<< KeyM managed: ';
const writeQueues = new Map();

/** Serializes each SSH directory's writes, including its alias and overwrite checks. */
async function withSshWrite(sshDir, work) {
  const targetDir = resolve(sshDir);
  const directory = canonicalDirectory(targetDir);
  const key = process.platform === 'win32' ? directory.toLowerCase() : directory;
  const previous = writeQueues.get(key) ?? Promise.resolve();
  const current = previous.catch(() => {}).then(() => work(targetDir));
  writeQueues.set(key, current);
  try {
    return await current;
  } finally {
    if (writeQueues.get(key) === current) writeQueues.delete(key);
  }
}

function canonicalDirectory(path) {
  try {
    return realpathSync.native(path);
  } catch (error) {
    const parent = dirname(path);
    if (error.code !== 'ENOENT' || parent === path) throw error;
    return join(canonicalDirectory(parent), basename(path));
  }
}

/** 安全导出 SSH 密钥，可选写入同一目录下的托管配置。 */
export async function exportSshKey({
  itemId,
  filename,
  privateKey,
  publicKey = '',
  overwrite = false,
  configureSshConfig = false,
  hostAlias = '',
  hostName = '',
  user = '',
  port = '',
  sshDir = join(homedir(), '.ssh')
}) {
  const safeName = validateSafeFilename(filename);
  const keyText = text(privateKey, 'SSH 私钥内容', { max: 200_000, trim: false });
  const normalizedPrivate = keyText.endsWith('\n') ? keyText : keyText + '\n';
  const normalizedPub = publicKey?.trimEnd();
  const params = configureSshConfig
    ? buildManagedConfigParams({ itemId: assertUuid(itemId, '条目 ID'), hostAlias, hostName, user, port, identityFile: '~/.ssh/' + safeName })
    : null;

  return withSshWrite(sshDir, async targetDir => {
    await mkdir(targetDir, { recursive: true });
    const privatePath = join(targetDir, safeName);
    const publicPath = normalizedPub ? privatePath + '.pub' : null;
    if (!overwrite) {
      await assertDestinationAvailable(privatePath);
      if (publicPath) await assertDestinationAvailable(publicPath);
    }
    const config = params ? await planSshConfigEntry(join(targetDir, 'config'), params) : null;
    await writePrivateKey(privatePath, normalizedPrivate, overwrite);
    if (publicPath) await writePublicKey(publicPath, normalizedPub + '\n', overwrite);
    if (config) await atomicWriteFile(config.result.configPath, config.content, { mode: 0o600 });
    return { privatePath, publicPath, sshConfig: config?.result ?? null };
  });
}

async function assertDestinationAvailable(path) {
  if (await exists(path)) throw destinationExists(path);
}

function destinationExists(path) {
  return new KeyMError('文件 ' + path + ' 已存在，如需覆盖请勾选“允许覆盖”', {
    status: 409, code: 'file_exists'
  });
}

async function writePublicKey(path, content, overwrite) {
  try {
    await atomicWriteFile(path, content, { mode: 0o644, overwrite });
  } catch (error) {
    if (!overwrite && error.code === 'EEXIST') throw destinationExists(path);
    throw error;
  }
}

/** 查询指定条目在 ~/.ssh/config 中的受管配置状态。 */
export async function getSshConfigStatus({ itemId, sshDir = join(homedir(), '.ssh') }) {
  const cleanItemId = assertUuid(itemId, '条目 ID');
  const configPath = join(resolve(sshDir), 'config');
  const content = await readTextIfExists(configPath);
  const range = findManagedBlock(content, cleanItemId);
  if (!range) return { configured: false, configPath, hostAlias: null, block: null };
  const block = content.slice(range.start, range.end);
  const hostMatch = block.match(/^\s*Host\s+(\S+)/m);
  return { configured: true, configPath, hostAlias: hostMatch?.[1] ?? null, block };
}

/** 在同一写队列内更新托管 Host，并保留其他配置。 */
export async function upsertSshConfigEntry({ sshDir = join(homedir(), '.ssh'), ...input }) {
  const params = buildManagedConfigParams({
    user: '', port: '', ...input, itemId: assertUuid(input.itemId, '条目 ID')
  });
  return withSshWrite(sshDir, async targetDir => {
    await mkdir(targetDir, { recursive: true });
    const update = await planSshConfigEntry(join(targetDir, 'config'), params);
    await atomicWriteFile(update.result.configPath, update.content, { mode: 0o600 });
    return update.result;
  });
}

async function planSshConfigEntry(configPath, params) {
  const existing = await readTextIfExists(configPath);
  const range = findManagedBlock(existing, params.itemId);
  const preserved = range ? removeManagedBlock(existing, range) : existing;
  assertAliasAvailable(preserved, params.hostAlias);
  const eol = existing.includes('\r\n') ? '\r\n' : '\n';
  const block = formatManagedBlock(params, eol);
  // Specific options precede defaults. The generated Host * resets the scope.
  return {
    content: block + eol + (preserved ? eol + preserved : ''),
    result: {
      configPath, hostAlias: params.hostAlias, hostName: params.hostName,
      identityFile: params.identityFile, updated: Boolean(range), block
    }
  };
}

/** 在同一写队列内移除指定条目的托管块。 */
export async function removeSshConfigEntry({ itemId, sshDir = join(homedir(), '.ssh') }) {
  const cleanItemId = assertUuid(itemId, '条目 ID');
  return withSshWrite(sshDir, async targetDir => {
    const configPath = join(targetDir, 'config');
    const existing = await readTextIfExists(configPath);
    const range = findManagedBlock(existing, cleanItemId);
    if (!range) return { removed: false, configPath };
    await atomicWriteFile(configPath, removeManagedBlock(existing, range), { mode: 0o600 });
    return { removed: true, configPath };
  });
}

function validateSafeFilename(filename) {
  const safeName = text(filename, '导出文件名', { max: 80 });
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/.test(safeName) || safeName.includes('..') || safeName.endsWith('.') || /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/i.test(safeName)) {
    throw new KeyMError('文件名仅支持字母、数字、点、下划线和连字符，且不能包含路径分隔符');
  }
  return safeName;
}

function validateSshToken(value, label, { optional = false, max = 120 } = {}) {
  const cleaned = text(value, label, { optional, max });
  if (!cleaned) return '';
  if (/[\s\r\n"'`#;\\]/.test(cleaned)) {
    throw new KeyMError(`${label}不能包含空格、换行或特殊控制字符`);
  }
  return cleaned;
}

function buildManagedConfigParams({ itemId, hostAlias, hostName, user, port, identityFile }) {
  const cleanHostName = validateSshToken(hostName, '目标主机 (HostName)', { max: 253 });
  if (!/^[A-Za-z0-9:\[\]][A-Za-z0-9.:_\[\]-]*$/.test(cleanHostName)) throw new KeyMError('目标主机须为有效主机名或 IP');
  const cleanAlias = validateSshToken(hostAlias || cleanHostName, 'SSH 别名 (Host)', { max: 120 });
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(cleanAlias)) {
    throw new KeyMError('SSH 别名 (Host) 仅支持字母、数字、点、下划线和连字符');
  }
  const cleanUser = validateSshToken(user, 'SSH 用户名 (User)', { optional: true, max: 120 });
  if (cleanUser && !/^[A-Za-z0-9_.@-]+$/.test(cleanUser)) throw new KeyMError('SSH 用户名含无效字符');
  const rawPort = text(port, '端口', { optional: true, max: 10 });
  let cleanPort = '';
  if (rawPort) {
    if (!/^\d{1,5}$/.test(rawPort) || Number(rawPort) < 1 || Number(rawPort) > 65535) {
      throw new KeyMError('SSH 端口须为 1 到 65535 之间的数字');
    }
    cleanPort = String(Number(rawPort));
  }
  const cleanIdentity = text(identityFile, '私钥路径 (IdentityFile)', { max: 260 });
  if (/[\r\n]/.test(cleanIdentity)) throw new KeyMError('私钥路径不能包含换行');
  return { itemId, hostAlias: cleanAlias, hostName: cleanHostName, user: cleanUser, port: cleanPort, identityFile: cleanIdentity };
}

function formatManagedBlock({ itemId, hostAlias, hostName, user, port, identityFile }, eol) {
  const lines = [
    `${START_PREFIX}${itemId}`,
    `Host ${hostAlias}`,
    `    HostName ${hostName}`
  ];
  if (user) lines.push(`    User ${user}`);
  if (port) lines.push(`    Port ${port}`);
  lines.push(`    IdentityFile ${identityFile}`);
  lines.push('    IdentitiesOnly yes');
  lines.push('Host *');
  lines.push(`${END_PREFIX}${itemId}`);
  return lines.join(eol);
}

function findManagedBlock(content, itemId) {
  const pattern = new RegExp('^' + START_PREFIX + itemId + '\\r?\\n[\\s\\S]*?^' +
    END_PREFIX + itemId + '(?=\\r?$)', 'm');
  const match = pattern.exec(content);
  return match ? { start: match.index, end: match.index + match[0].length } : null;
}

function removeManagedBlock(content, range) {
  const before = content.slice(0, range.start);
  // Consume the newline and optional blank line written after this block.
  const after = content.slice(range.end).replace(/^(?:\r?\n){1,2}/, '');
  if (after) return before + after;
  // If the previous block is also managed, its separator becomes a final newline.
  return before.replace(/(^|\n)(# <<< KeyM managed: [0-9a-f-]{36})(\r?\n)\r?\n$/, '$1$2$3');
}

function assertAliasAvailable(content, hostAlias) {
  const target = hostAlias.toLowerCase();
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    const match = line.match(/^Host(?:\s+|=)([^#]+)/i);
    if (!match) continue;
    const aliases = match[1].trim().split(/\s+/).map(alias => alias.toLowerCase());
    if (aliases.includes(target)) {
      throw new KeyMError('SSH 别名「' + hostAlias + '」已被占用，请换一个别名', {
        status: 409, code: 'ssh_alias_conflict'
      });
    }
  }
}

async function readTextIfExists(filePath) {
  try {
    return await readFile(filePath, 'utf8');
  } catch (error) {
    if (error.code === 'ENOENT') return '';
    throw error;
  }
}

async function exists(filePath) {
  try {
    await stat(filePath);
    return true;
  } catch (error) {
    if (error.code === 'ENOENT') return false;
    throw error;
  }
}
