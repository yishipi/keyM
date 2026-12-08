import { createHash } from 'node:crypto';
import { createServer as createPipeServer } from 'node:net';
import { mkdir, realpath } from 'node:fs/promises';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { pathToFileURL } from 'node:url';
import { GitHubSyncService } from './github.js';
import { startLocalServer } from './http-server.js';
import { KeyMError, integer } from './input.js';
import { VaultManager } from './vault.js';

/** 启动仅本机 127.0.0.1 可达的 KeyM 控制台服务端。 */
export async function startKeyM({
  root,
  port = 43210,
  kdfOptions,
  dpapi,
  githubOptions,
  sshDir,
  onLockChange
} = {}) {
  const requested = resolve(root || process.env.KEYM_DATA || join(process.env.LOCALAPPDATA ?? homedir(), 'KeyM'));
  await mkdir(requested, { recursive: true });
  const directory = await realpath(requested);
  const releaseLock = await lockDirectory(directory);

  let vault;
  try {
    vault = new VaultManager(directory, { kdfOptions, dpapi, onLockChange });
    await vault.initStorage();
    const syncService = new GitHubSyncService(vault, githubOptions);
    return await startLocalServer({ directory, port, vault, syncService, sshDir, releaseLock });
  } catch (error) {
    vault?.lock('startup_error');
    await releaseLock();
    throw error;
  }
}

/** 同一数据目录仅允许一个 KeyM 宿主进程持有。 */
async function lockDirectory(directory) {
  const key = createHash('sha256').update(directory.toLowerCase()).digest('hex');
  const pipePath = process.platform === 'win32'
    ? `\\\\.\\pipe\\keym-${key}`
    : join(directory, `.keym-${key.slice(0, 16)}.sock`);
  const lock = createPipeServer(socket => socket.destroy());
  try {
    await new Promise((ready, error) => lock.once('error', error).listen(pipePath, ready));
  } catch (error) {
    if (error.code !== 'EADDRINUSE') throw error;
    throw new KeyMError('此数据目录正在由另一个 KeyM 实例使用', { code: 'data_directory_in_use', status: 409 });
  }
  return () => new Promise(done => lock.close(done));
}

async function main() {
  const port = Number(process.env.KEYM_PORT ?? 43210);
  const desktop = process.argv.includes('--desktop');
  const send = message => console.log(JSON.stringify(message));
  const instance = await startKeyM({
    port: integer(port, '本机端口', 0, 65535),
    onLockChange: desktop ? unlocked => send({ type: 'lock', unlocked }) : undefined
  });

  const input = desktop ? createInterface({ input: process.stdin }) : null;
  let closing = false;
  function shutdown() {
    if (closing) return;
    closing = true;
    input?.close();
    if (desktop) process.stdin.destroy();
    instance.close().catch(() => { process.exitCode = 1; });
  }

  if (input) {
    input.on('line', command => {
      if (closing) return;
      if (command === 'open') send({ type: 'console', url: instance.issueLaunchUrl() });
      if (command === 'lock') instance.lockVault('tray');
      if (command === 'exit') shutdown();
    });
    input.on('close', shutdown);
    send({ type: 'ready', unlocked: false });
  } else {
    console.log(`KeyM 本机控制台（一次性授权链接）:\n${instance.launchUrl}`);
  }

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().catch(error => {
    console.error(error.code === 'EADDRINUSE' ? 'KeyM 端口已被占用，请检查已有实例或设置 KEYM_PORT' : error.message);
    process.exitCode = 1;
  });
}

