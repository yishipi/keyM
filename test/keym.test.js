import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import {
  createVaultMeta,
  decryptBlob,
  decryptItem,
  encryptBlob,
  encryptItem,
  generatePassword,
  gitBlobSha,
  unwrapDekFromMeta
} from '../src/crypto.js';
import { protectLocalSecret, unprotectLocalSecret } from '../src/dpapi.js';
import { GitHubSyncService } from '../src/github.js';
import { startKeyM } from '../src/main.js';
import { exportSshKey, getSshConfigStatus, removeSshConfigEntry } from '../src/ssh.js';
import { generateTotp } from '../src/totp.js';
import { VaultManager } from '../src/vault.js';
import { recoverVault } from '../recover.mjs';

// 测试专用轻量 Argon2id 参数（保持同算法，缩短单测耗时）
const FAST_KDF = { algorithm: 'argon2id', memory: 8192, passes: 2, parallelism: 1, tagLength: 32 };

const FAKE_DPAPI = {
  async protectLocalSecret(plain) {
    return { value: Buffer.from(plain, 'utf8').toString('base64'), mode: 'dpapi-current-user' };
  },
  async unprotectLocalSecret(val) {
    return Buffer.from(val, 'base64').toString('utf8');
  }
};

async function makeTempDir(prefix = 'keym-test-') {
  return mkdtemp(join(tmpdir(), prefix));
}

/** Creates a local Git Data API stand-in with branch commits and immutable Git objects. */
async function startMockGitHub({ isPrivate = true, expectedToken = 'github_pat_test_123' } = {}) {
  const blobs = new Map();
  const trees = new Map();
  const commits = new Map();
  const branches = new Map();
  let nextId = 0;
  let repoPrivate = isPrivate;
  let rejectPublish = false;
  const id = () => (++nextId).toString(16).padStart(40, '0');
  const treeObject = files => {
    const sha = id();
    trees.set(sha, new Map(files));
    return sha;
  };
  const commitObject = (tree, parents = []) => {
    const sha = id();
    commits.set(sha, { tree, parents });
    return sha;
  };
  const at = branch => trees.get(commits.get(branches.get(branch))?.tree) ?? new Map();
  const storeBlob = content => {
    const buffer = Buffer.isBuffer(content) ? content : Buffer.from(content, 'base64');
    const sha = gitBlobSha(buffer);
    blobs.set(sha, buffer);
    return sha;
  };

  const server = createServer(async (req, res) => {
    const reply = (status, body) => {
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(body));
    };
    if (req.headers.authorization !== 'Bearer ' + expectedToken) return reply(401, { message: 'Bad credentials' });
    const fullPath = new URL(req.url, 'http://127.0.0.1').pathname;
    if (!fullPath.startsWith('/repos/alice/vault')) return reply(404, {});
    const path = decodeURIComponent(fullPath.slice('/repos/alice/vault'.length));
    if (req.method === 'GET') {
      if (path === '') return reply(200, { private: repoPrivate, default_branch: 'main' });
      if (path.startsWith('/git/ref/heads/')) {
        const sha = branches.get(path.slice('/git/ref/heads/'.length));
        return sha ? reply(200, { object: { sha } }) : reply(404, {});
      }
      if (path.startsWith('/git/commits/')) {
        const commit = commits.get(path.slice('/git/commits/'.length));
        return commit ? reply(200, { tree: { sha: commit.tree } }) : reply(404, {});
      }
      if (path.startsWith('/git/trees/')) {
        const tree = trees.get(path.slice('/git/trees/'.length));
        return tree ? reply(200, {
          truncated: false,
          tree: [...tree].map(([file, sha]) => ({ path: file, type: 'blob', sha, mode: '100644' }))
        }) : reply(404, {});
      }
      if (path.startsWith('/git/blobs/')) {
        const blob = blobs.get(path.slice('/git/blobs/'.length));
        if (!blob) return reply(404, {});
        res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
        return res.end(blob);
      }
      return reply(404, {});
    }

    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    if (req.method === 'PUT' && path === '/contents/.keym-initialized') {
      if (branches.size) return reply(409, {});
      const tree = treeObject([['.keym-initialized', storeBlob(body.content)]]);
      const sha = commitObject(tree);
      branches.set('main', sha);
      return reply(201, { commit: { sha } });
    }
    if (req.method === 'POST' && path === '/git/blobs') return reply(201, { sha: storeBlob(body.content) });
    if (req.method === 'POST' && path === '/git/trees') {
      if (!trees.has(body.base_tree)) return reply(422, {});
      const tree = new Map(trees.get(body.base_tree));
      for (const entry of body.tree) {
        if (entry.sha === null) tree.delete(entry.path);
        else if (!blobs.has(entry.sha)) return reply(422, {});
        else tree.set(entry.path, entry.sha);
      }
      return reply(201, { sha: treeObject(tree) });
    }
    if (req.method === 'POST' && path === '/git/commits') {
      return reply(201, { sha: commitObject(body.tree, body.parents) });
    }
    if (req.method === 'PATCH' && path.startsWith('/git/refs/heads/')) {
      const branch = path.slice('/git/refs/heads/'.length);
      const commit = commits.get(body.sha);
      if (rejectPublish || body.force || !commit?.parents.includes(branches.get(branch))) {
        rejectPublish = false;
        return reply(409, {});
      }
      branches.set(branch, body.sha);
      return reply(200, { object: { sha: body.sha } });
    }
    if (req.method === 'POST' && path === '/git/refs') {
      const branch = body.ref.slice('refs/heads/'.length);
      if (branches.has(branch)) return reply(409, {});
      branches.set(branch, body.sha);
      return reply(201, { object: { sha: body.sha } });
    }
    return reply(404, {});
  });

  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  return {
    apiBase: 'http://127.0.0.1:' + server.address().port,
    get files() {
      return new Map([...at('main')].filter(([path]) => path !== '.keym-initialized')
        .map(([path, sha]) => [path, { sha, buffer: blobs.get(sha) }]));
    },
    get head() { return branches.get('main'); },
    rejectNextPublish() { rejectPublish = true; },
    updateFile(path, bytes) {
      const tree = new Map(at('main'));
      tree.set(path, storeBlob(bytes));
      branches.set('main', commitObject(treeObject(tree), [branches.get('main')]));
    },
    setPrivate(value) { repoPrivate = value; },
    close: () => new Promise(resolve => server.close(resolve))
  };
}
test('加密核心：Argon2id + AES-256-GCM 加解密、防错密、防篡改与 AAD 绑定', async () => {
  const { meta, dek } = await createVaultMeta('correct-horse-battery-staple', FAST_KDF);
  const unwrapped = await unwrapDekFromMeta(meta, 'correct-horse-battery-staple');
  assert.deepEqual(unwrapped, dek);

  await assert.rejects(
    () => unwrapDekFromMeta(meta, 'wrong-password-12345'),
    err => err.code === 'wrong_password' && err.status === 401
  );

  // 条目 AAD 绑定防文件调包
  const item = { id: '11111111-1111-4111-8111-111111111111', type: 'password', title: 'Test' };
  const encItem = encryptItem(dek, item);
  assert.deepEqual(decryptItem(dek, encItem, item.id), item);
  assert.throws(
    () => decryptItem(dek, encItem, '22222222-2222-4222-8222-222222222222'),
    err => err.code === 'tampered_item'
  );

  // 篡改密文 1 字节必然失败
  const parsed = JSON.parse(encItem);
  const ctBuf = Buffer.from(parsed.ct, 'base64');
  ctBuf[0] ^= 0xff;
  parsed.ct = ctBuf.toString('base64');
  assert.throws(() => decryptItem(dek, JSON.stringify(parsed), item.id), err => err.code === 'decrypt_failed');

  // 附件二进制加解密与 blobId AAD 绑定
  const blobId = '33333333-3333-4333-8333-333333333333';
  const rawBlob = Buffer.from('-----BEGIN OPENSSH PRIVATE KEY-----\nsecret-bytes\n', 'utf8');
  const encBlob = encryptBlob(dek, blobId, rawBlob);
  assert.deepEqual(decryptBlob(dek, blobId, encBlob), rawBlob);
  assert.throws(
    () => decryptBlob(dek, '44444444-4444-4444-8444-444444444444', encBlob),
    err => err.code === 'decrypt_failed'
  );

  assert.equal(generatePassword({ mode: 'random', length: 28 }).length, 28);
  assert.match(generatePassword({ mode: 'passphrase', words: 5 }), /^[a-z]+-[a-z]+-[a-z]+-[a-z]+-[a-z]+-\d{2}$/);
});

test('TOTP RFC 6238 标准向量与 otpauth:// 解析', () => {
  // RFC 6238: secret = "12345678901234567890" (Base32: GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ), T=59s -> 287082 (6位)
  const res = generateTotp('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', 59 * 1000);
  assert.equal(res.code, '287082');
  assert.equal(res.period, 30);
  assert.equal(res.remainingSeconds, 1);

  const uriRes = generateTotp('otpauth://totp/Example:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30', 59 * 1000);
  assert.equal(uriRes.code, '94287082');
});

test('Windows DPAPI 本机 PAT 加解密往返验证', { skip: process.platform !== 'win32' }, async () => {
  const samplePat = 'pat_dpapi_roundtrip_test_value_987654321';
  const protectedPat = await protectLocalSecret(samplePat);
  assert.equal(protectedPat.mode, 'dpapi-current-user');
  assert.notEqual(protectedPat.value, samplePat);
  const restored = await unprotectLocalSecret(protectedPat.value, protectedPat.mode);
  assert.equal(restored, samplePat);
});

test('保险库完整生命周期：CRUD、附件、改主密码、DEK 轮换、SSH 导出与锁定保护', async () => {
  const root = await makeTempDir();
  const sshDir = await makeTempDir('keym-ssh-');
  try {
    const vault = new VaultManager(root, { kdfOptions: FAST_KDF, dpapi: FAKE_DPAPI });
    await vault.initStorage();
    await vault.createVault('MasterPass!2026#Alpha');

    const sshItem = await vault.saveItem({
      type: 'ssh_key',
      title: '生产服务器 SSH',
      tags: ['服务器', '生产'],
      fields: {
        host: '10.0.0.10',
        username: 'ubuntu',
        privateKey: '-----BEGIN OPENSSH PRIVATE KEY-----\nabc123\n-----END OPENSSH PRIVATE KEY-----',
        publicKey: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest user@host'
      }
    });

    const rawFile = Buffer.from('recovery-code-001\nrecovery-code-002\n', 'utf8');
    const { attachment } = await vault.addAttachment(sshItem.id, {
      filename: '2fa-backup.txt',
      mimeType: 'text/plain',
      contentBase64: rawFile.toString('base64')
    });
    const decryptedAtt = await vault.readAttachment(sshItem.id, attachment.id);
    assert.deepEqual(decryptedAtt.buffer, rawFile);

    // 导出 SSH 私钥及防覆盖保护
    const exported = await exportSshKey({
      filename: 'id_prod_test',
      privateKey: sshItem.fields.privateKey,
      publicKey: sshItem.fields.publicKey,
      sshDir
    });
    assert.match(await readFile(exported.privatePath, 'utf8'), /BEGIN OPENSSH PRIVATE KEY/);
    await assert.rejects(
      () => exportSshKey({ filename: 'id_prod_test', privateKey: 'x', sshDir }),
      err => err.code === 'file_exists' && err.status === 409
    );

    // 修改主密码（只换 KEK 封装）
    await vault.changeMasterPassword('MasterPass!2026#Alpha', 'NewMasterPass!2026#Beta');
    vault.lock();
    assert.throws(() => vault.listItems(), err => err.code === 'vault_locked' && err.status === 423);
    await assert.rejects(() => vault.unlock('MasterPass!2026#Alpha'), err => err.code === 'wrong_password');
    await vault.unlock('NewMasterPass!2026#Beta');
    assert.equal(vault.listItems().length, 1);

    // 轮换 DEK 并重加密所有记录与附件
    await vault.rotateDek('NewMasterPass!2026#Beta', 'RotatedMaster!2026#Gamma');
    vault.lock();
    await vault.unlock('RotatedMaster!2026#Gamma');
    const afterRotateAtt = await vault.readAttachment(sshItem.id, attachment.id);
    assert.deepEqual(afterRotateAtt.buffer, rawFile);
  } finally {
    await rm(root, { recursive: true, force: true });
    await rm(sshDir, { recursive: true, force: true });
  }
});

test('GitHub REST API 同步：拦截 Public 仓库、新电脑原密码冷恢复、双端冲突副本与 recover.mjs 离线解密', async () => {
  const dirA = await makeTempDir('keym-devA-');
  const dirB = await makeTempDir('keym-devB-');
  const recoverOut = await makeTempDir('keym-recover-');
  const mockGh = await startMockGitHub({ isPrivate: false });

  try {
    const vaultA = new VaultManager(dirA, { kdfOptions: FAST_KDF, dpapi: FAKE_DPAPI });
    await vaultA.initStorage();
    await vaultA.createVault('MyPortableMasterPassword!99');
    await vaultA.saveGitHubConfig({ owner: 'alice', repo: 'vault', branch: 'main', token: 'github_pat_test_123' });

    const syncA = new GitHubSyncService(vaultA, { apiBase: mockGh.apiBase });

    // 1. 公开仓库必须被默认安全拦截
    await assert.rejects(() => syncA.sync(), err => err.code === 'public_repo_blocked' && err.status === 403);

    // 2. 改为 Private 仓库后正常推送，且远端绝不含明文信息
    mockGh.setPrivate(true);
    const pwItem = await vaultA.saveItem({
      type: 'password',
      title: 'GitHub 主账号超级机密',
      fields: { username: 'alice@example.com', password: 'SuperSecretValue#888', notes: '核心资产' }
    });
    const attBytes = Buffer.from([0x89, 0x50, 0x4e, 0x47, 1, 2, 3, 4, 5, 6]);
    await vaultA.addAttachment(pwItem.id, {
      filename: '2fa-qr.png',
      mimeType: 'image/png',
      contentBase64: attBytes.toString('base64')
    });

    const firstSync = await syncA.sync();
    assert.equal(firstSync.pushed, 3); // vault.meta.json + 1 item + 1 blob
    assert.equal(mockGh.files.size, 3);
    for (const [remotePath, { buffer }] of mockGh.files) {
      assert.doesNotMatch(remotePath, /GitHub|2fa-qr/);
      const asText = buffer.toString('utf8');
      assert.equal(asText.includes('SuperSecretValue#888'), false);
      assert.equal(asText.includes('github_pat_test_123'), false);
    }

    // 3. 模拟“换新电脑”：全新空目录 B，仅配置 GitHub + 原主密码解锁全部数据
    const vaultB = new VaultManager(dirB, { kdfOptions: FAST_KDF, dpapi: FAKE_DPAPI });
    await vaultB.initStorage();
    await vaultB.saveGitHubConfig({ owner: 'alice', repo: 'vault', branch: 'main', token: 'github_pat_test_123' });
    const syncB = new GitHubSyncService(vaultB, { apiBase: mockGh.apiBase });

    const coldPull = await syncB.pullRemoteToLocal({ masterPassword: 'MyPortableMasterPassword!99' });
    assert.equal(coldPull.pulled, 3);
    await vaultB.unlock('MyPortableMasterPassword!99');
    const itemsOnB = vaultB.listItems();
    assert.equal(itemsOnB.length, 1);
    assert.equal(itemsOnB[0].fields.password, 'SuperSecretValue#888');
    const restoredAtt = await vaultB.readAttachment(itemsOnB[0].id, itemsOnB[0].attachments[0].id);
    assert.deepEqual(restoredAtt.buffer, attBytes);

    // 4. 双方离线同时修改同一条目 -> 自动保留冲突副本，不丢数据
    await vaultA.saveItem({
      id: pwItem.id,
      title: 'GitHub 主账号（设备 A 修改）',
      fields: { username: 'alice@example.com', password: 'PasswordFromA' }
    });
    await syncA.sync();

    await vaultB.saveItem({
      id: pwItem.id,
      title: 'GitHub 主账号（设备 B 修改）',
      fields: { username: 'alice@example.com', password: 'PasswordFromB' }
    });
    const conflictSync = await syncB.sync();
    assert.equal(conflictSync.conflicts.length, 1);
    const titlesOnB = vaultB.listItems().map(i => i.title);
    assert.ok(titlesOnB.includes('GitHub 主账号（设备 A 修改）'));
    assert.ok(titlesOnB.some(t => t.startsWith('GitHub 主账号（设备 B 修改） (冲突副本')));

    // 5. 彻底删除同步
    const copyId = conflictSync.conflicts[0].conflictCopyId;
    await vaultB.setItemDeleted(copyId, true);
    await vaultB.purgeItem(copyId);
    const purgeSync = await syncB.sync();
    assert.equal(purgeSync.deletedRemote, 1);
    const syncAAfterPurge = await syncA.sync();
    assert.equal(syncAAfterPurge.pulled, 0);
    assert.equal(vaultA.listItems().length, 1);

    // 6. 零依赖应急脚本 recover.mjs 离线解密验证
    const rec = await recoverVault({
      vaultDir: vaultB.vaultDir,
      outDir: recoverOut,
      password: 'MyPortableMasterPassword!99'
    });
    assert.equal(rec.count, 1);
    const recoveredJson = JSON.parse(await readFile(join(recoverOut, 'recovered-items.json'), 'utf8'));
    assert.equal(recoveredJson[0].fields.password, 'PasswordFromA');
    const recoveredPng = await readFile(join(recoverOut, recoveredJson[0].attachments[0].recoveredPath));
    assert.deepEqual(recoveredPng, attBytes);
  } finally {
    await mockGh.close();
    await rm(dirA, { recursive: true, force: true });
    await rm(dirB, { recursive: true, force: true });
    await rm(recoverOut, { recursive: true, force: true });
  }
});

test('本机 HTTP 控制台安全：未授权拦截、一次性令牌、Origin 校验与单实例锁', async () => {
  const root = await makeTempDir('keym-http-');
  const instance = await startKeyM({ root, port: 0, kdfOptions: FAST_KDF, dpapi: FAKE_DPAPI });
  try {
    // 1. 同一目录禁止双开
    await assert.rejects(
      () => startKeyM({ root, port: 0, kdfOptions: FAST_KDF, dpapi: FAKE_DPAPI }),
      err => err.code === 'data_directory_in_use' && err.status === 409
    );

    // 2. 未带 Bearer Token 拦截 401
    const unauth = await fetch(`${instance.origin}/api/status`);
    assert.equal(unauth.status, 401);
    assert.match(unauth.headers.get('content-security-policy'), /default-src 'none'/);

    // 3. 一次性启动令牌换取会话，二次复用失败
    const token = new URL(instance.launchUrl).hash.split('=')[1];
    const okRes = await fetch(`${instance.origin}/api/session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: instance.origin },
      body: JSON.stringify({ token })
    });
    assert.equal(okRes.status, 200);
    const { session } = await okRes.json();

    const replay = await fetch(`${instance.origin}/api/session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: instance.origin },
      body: JSON.stringify({ token })
    });
    assert.equal(replay.status, 401);

    // 4. 伪造外部 Origin 提交 POST 被拦截 403
    const badOrigin = await fetch(`${instance.origin}/api/vault/create`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${session}`,
        'Content-Type': 'application/json',
        Origin: 'https://evil.example'
      },
      body: JSON.stringify({ masterPassword: 'ValidMasterPassword!123' })
    });
    assert.equal(badOrigin.status, 403);

    // 5. 正常初始化与锁定解锁 API 闭环
    const createRes = await fetch(`${instance.origin}/api/vault/create`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${session}`,
        'Content-Type': 'application/json',
        Origin: instance.origin
      },
      body: JSON.stringify({ masterPassword: 'ValidMasterPassword!123' })
    });
    assert.equal(createRes.status, 200);
    const created = await createRes.json();
    assert.equal(created.status.initialized, true);
    assert.equal(created.status.unlocked, true);
    const entry = await instance.vault.saveItem({
      type: 'password', title: '验证后台取码', fields: { totpSecret: 'JBSWY3DPEHPK3PXP' }
    });
    const deadline = instance.vault.session.deadline;
    await new Promise(resolve => setTimeout(resolve, 30));
    const totp = await fetch(instance.origin + '/api/totp/code', {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + session, 'Content-Type': 'application/json', Origin: instance.origin },
      body: JSON.stringify({ itemId: entry.id })
    });
    assert.equal(totp.status, 200);
    assert.equal(instance.vault.session.deadline, deadline);
  } finally {
    await instance.close();
    await rm(root, { recursive: true, force: true });
  }
});

test('SSH config 自动管理：保留手写配置、幂等更新、防别名冲突、防注入与干净移除', async () => {
  const sshDir = await makeTempDir('keym-sshcfg-');
  const configPath = join(sshDir, 'config');
  const itemId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
  const manualHeader = '# 我的原有手写配置\nHost manual-box\n    HostName 192.168.1.5\n    User admin\n';

  try {
    const { writeFile } = await import('node:fs/promises');
    await writeFile(configPath, manualHeader, 'utf8');

    // 1. 禁止覆盖非托管同名 Host
    await assert.rejects(
      () => exportSshKey({
        itemId,
        filename: 'id_conflict',
        privateKey: '-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----',
        configureSshConfig: true,
        hostAlias: 'manual-box',
        hostName: '10.0.0.1',
        sshDir
      }),
      err => err.code === 'ssh_alias_conflict' && err.status === 409
    );

    // 2. 禁止注入换行/额外指令
    await assert.rejects(
      () => exportSshKey({
        itemId,
        filename: 'id_inject',
        privateKey: '-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----',
        configureSshConfig: true,
        hostAlias: 'ok-alias',
        hostName: '10.0.0.1\nProxyCommand calc.exe',
        sshDir
      }),
      err => err.status === 400
    );

    // 3. 首次导出并自动写入 ~/.ssh/config
    const first = await exportSshKey({
      itemId,
      filename: 'id_prod_ed25519',
      privateKey: '-----BEGIN OPENSSH PRIVATE KEY-----\nkey-v1\n-----END OPENSSH PRIVATE KEY-----',
      publicKey: 'ssh-ed25519 AAAATest user@prod',
      configureSshConfig: true,
      hostAlias: 'prod-web',
      hostName: '10.20.30.40',
      user: 'ubuntu',
      port: '2222',
      sshDir
    });
    assert.equal(first.sshConfig.hostAlias, 'prod-web');
    assert.equal(first.sshConfig.updated, false);

    let cfgText = await readFile(configPath, 'utf8');
    assert.ok(cfgText.includes('Host manual-box'));
    assert.ok(cfgText.includes('Host prod-web'));
    assert.ok(cfgText.includes('HostName 10.20.30.40'));
    assert.ok(cfgText.includes('User ubuntu'));
    assert.ok(cfgText.includes('Port 2222'));
    assert.ok(cfgText.includes('IdentityFile ~/.ssh/id_prod_ed25519'));
    assert.ok(cfgText.includes('IdentitiesOnly yes'));

    // 4. 幂等更新同一条目的别名和端口（不产生重复块）
    const second = await exportSshKey({
      itemId,
      filename: 'id_prod_ed25519',
      privateKey: '-----BEGIN OPENSSH PRIVATE KEY-----\nkey-v2\n-----END OPENSSH PRIVATE KEY-----',
      overwrite: true,
      configureSshConfig: true,
      hostAlias: 'prod-web-v2',
      hostName: '10.20.30.41',
      user: 'deploy',
      port: '22',
      sshDir
    });
    assert.equal(second.sshConfig.updated, true);
    cfgText = await readFile(configPath, 'utf8');
    assert.equal(cfgText.split(`# >>> KeyM managed: ${itemId}`).length - 1, 1);
    assert.equal(cfgText.includes('Host prod-web\n'), false);
    assert.ok(cfgText.includes('Host prod-web-v2'));
    assert.equal(cfgText.includes('Port 22\n'), true);

    // 5. 状态查询与干净移除（原有手写配置完好无损）
    const st = await getSshConfigStatus({ itemId, sshDir });
    assert.equal(st.configured, true);
    assert.equal(st.hostAlias, 'prod-web-v2');

    const removed = await removeSshConfigEntry({ itemId, sshDir });
    assert.equal(removed.removed, true);
    cfgText = await readFile(configPath, 'utf8');
    assert.ok(cfgText.includes('Host manual-box'));
    assert.equal(cfgText.includes('KeyM managed'), false);
  } finally {
    await rm(sshDir, { recursive: true, force: true });
  }
});

test('并发附件提交在重启后保留两个引用，锁定使待提交的改密失效', async t => {
  const dir = await makeTempDir('keym-concurrent-');
  t.after(() => rm(dir, { recursive: true, force: true }));
  const vault = new VaultManager(dir, { kdfOptions: FAST_KDF });
  await vault.initStorage();
  const password = 'Temporary Old Password 2026';
  await vault.createVault(password);
  const item = await vault.saveItem({ type: 'note', title: '并发上传' });
  await Promise.all(['one', 'two'].map(whose => vault.addAttachment(item.id, {
    filename: 'notes.txt',
    contentBase64: Buffer.from(whose).toString('base64')
  })));
  vault.lock();
  await vault.unlock(password);
  assert.equal(vault.getItem(item.id).attachments.length, 2);

  const ready = Promise.withResolvers();
  const resume = Promise.withResolvers();
  const commit = vault.store.commit.bind(vault.store);
  vault.store.commit = async (...args) => {
    ready.resolve();
    await resume.promise;
    return commit(...args);
  };
  const change = vault.changeMasterPassword(password, 'Temporary New Password 2026');
  await ready.promise;
  vault.lock();
  resume.resolve();
  await assert.rejects(change, { code: 'vault_locked' });
  await vault.unlock(password);
  assert.equal(vault.getItem(item.id).attachments.length, 2);
  vault.lock();
});

test('数据密钥轮换中断后，新实例按已提交的记录恢复同一代密文', async t => {
  const dir = await makeTempDir('keym-interrupted-');
  t.after(() => rm(dir, { recursive: true, force: true }));
  const firstPassword = 'Before Rotation Password';
  const nextPassword = 'After Rotation Password';
  const vault = new VaultManager(dir, { kdfOptions: FAST_KDF });
  await vault.initStorage();
  await vault.createVault(firstPassword);
  const item = await vault.saveItem({ type: 'note', title: '刚开始替换就中断' });
  const { attachment } = await vault.addAttachment(item.id, {
    filename: 'sample.txt', contentBase64: Buffer.from('sample data').toString('base64')
  });
  const { writeFile } = await import('node:fs/promises');
  vault.store.apply = async ([entry]) => {
    const staged = await readFile(join(vault.store.transaction, entry.stage));
    await writeFile(vault.store.path(entry.file), staged);
    throw new Error('模拟写入中断');
  };
  await assert.rejects(vault.rotateDek(firstPassword, nextPassword), /模拟写入中断/);
  assert.equal(vault.unlocked, false);

  const restarted = new VaultManager(dir, { kdfOptions: FAST_KDF });
  await restarted.initStorage();
  await assert.rejects(restarted.unlock(firstPassword), { code: 'wrong_password' });
  await restarted.unlock(nextPassword);
  assert.equal(restarted.getItem(item.id).title, '刚开始替换就中断');
  const bytes = await restarted.readAttachment(item.id, attachment.id);
  assert.equal(bytes.buffer.toString('utf8'), 'sample data');
  restarted.lock();
});

test('原子推送拒绝后远端完整可读，轮换后的合并保留对方离线条目与附件', async t => {
  const dirs = await Promise.all([makeTempDir('keym-sync-a-'), makeTempDir('keym-sync-b-')]);
  const server = await startMockGitHub();
  t.after(async () => {
    await server.close();
    for (const dir of dirs) await rm(dir, { recursive: true, force: true });
  });
  const [a, b] = dirs.map(dir => new VaultManager(dir, { dpapi: FAKE_DPAPI, kdfOptions: FAST_KDF }));
  const input = { owner: 'alice', repo: 'vault', branch: 'main', token: 'github_pat_test_123' };
  const password = 'Shared Starting Password';
  const newPassword = 'Shared Rotated Password';
  await a.initStorage();
  await b.initStorage();
  const sa = new GitHubSyncService(a, { apiBase: server.apiBase });
  const sb = new GitHubSyncService(b, { apiBase: server.apiBase });
  await a.saveGitHubConfig(input);
  await b.saveGitHubConfig(input);
  await a.createVault(password);
  const entry = await a.saveItem({ type: 'note', title: '两台设备共有的条目' });
  const { attachment } = await a.addAttachment(entry.id, {
    filename: 'memo.txt', contentBase64: Buffer.from('keep this attachment').toString('base64')
  });
  await sa.sync();
  const firstHead = server.head;
  const firstFiles = [...server.files].map(([path, file]) => [path, file.sha]);

  await assert.rejects(sb.pullRemoteToLocal({ masterPassword: 'Incorrect Password 1234' }), { code: 'wrong_password' });
  assert.equal(b.initialized, false);
  await sb.pullRemoteToLocal({ masterPassword: password });
  await b.unlock(password);
  await b.saveItem({ id: entry.id, title: '设备 B 的离线修改', fields: { content: 'Keep B' } });
  const offline = await b.saveItem({ type: 'note', title: '设备 B 的离线新条目' });
  await a.deleteAttachment(entry.id, attachment.id);
  await a.rotateDek(password, newPassword);

  server.rejectNextPublish();
  await assert.rejects(sa.sync(), { code: 'github_conflict' });
  assert.equal(server.head, firstHead);
  assert.deepEqual([...server.files].map(([path, file]) => [path, file.sha]), firstFiles);
  await sa.sync();

  await assert.rejects(sb.sync(), { code: 'remote_password_required' });
  assert.equal(b.getItem(entry.id).title, '设备 B 的离线修改');
  const merged = await sb.sync({ remotePassword: newPassword });
  assert.equal(merged.relockRequired, true);
  assert.equal(merged.conflicts.length, 1);
  await b.unlock(newPassword);
  assert.equal(b.getItem(offline.id).title, '设备 B 的离线新条目');
  const blob = await b.readAttachment(merged.conflicts[0].conflictCopyId, attachment.id);
  assert.equal(blob.buffer.toString('utf8'), 'keep this attachment');

  const currentEntryPath = "items/" + entry.id + ".enc";
  const previousEntry = b.getItem(entry.id);
  server.updateFile(currentEntryPath, Buffer.from("incomplete backup file"));
  await assert.rejects(sb.sync(), { code: "corrupt_item" });
  b.lock();
  await b.unlock(newPassword);
  assert.deepEqual(b.getItem(entry.id), previousEntry);

  await a.saveGitHubConfig({ ...input, branch: 'alternate' });
  assert.equal(a.getStatus().github.lastSyncedAt, null);
  assert.ok(a.getStatus().github.pendingChanges > 0);
  a.lock();
  b.lock();
});

test('独立恢复 CLI 支持含中文和空格的路径，逐一导出同名附件并标识部分失败', async t => {
  const root = await makeTempDir('keym-恢复 验证-');
  t.after(() => rm(root, { recursive: true, force: true }));
  const { execFileSync } = await import('node:child_process');
  const { copyFile, readdir } = await import('node:fs/promises');
  const { fileURLToPath } = await import('node:url');
  const vault = new VaultManager(root, { kdfOptions: FAST_KDF });
  await vault.initStorage();
  const password = 'Recovery Fixture Password';
  await vault.createVault(password);
  const entry = await vault.saveItem({ type: 'note', title: '同名附件' });
  for (const value of ['first', 'second']) {
    await vault.addAttachment(entry.id, { filename: 'same.txt', contentBase64: Buffer.from(value).toString('base64') });
  }
  const cli = join(root, 'recover.mjs');
  await copyFile(fileURLToPath(new URL('../recover.mjs', import.meta.url)), cli);
  const env = { ...process.env, KEYM_RECOVERY_PASSWORD: password };
  const output = join(root, '导出 数据');
  execFileSync(process.execPath, [cli, vault.vaultDir, output], { env, stdio: 'pipe' });
  const wrongOutput = join(root, 'wrong-password');
  assert.throws(() => execFileSync(process.execPath, [cli, vault.vaultDir, wrongOutput], {
    env: { ...env, KEYM_RECOVERY_PASSWORD: 'Wrong Recovery Password' },
    stdio: 'pipe', encoding: 'utf8'
  }), error => error.status === 1 &&
    /解密失败：主密码错误或保险库元数据已损坏/.test(error.stderr) &&
    !error.stderr.includes('unable to authenticate'));
  await assert.rejects(readdir(wrongOutput), { code: 'ENOENT' });
  const exported = await readdir(join(output, 'attachments'));
  assert.equal(exported.length, 2);
  const values = await Promise.all(exported.map(name => readFile(join(output, 'attachments', name), 'utf8')));
  assert.deepEqual(values.sort(), ['first', 'second']);
  await rm(join(vault.vaultDir, 'blobs', vault.getItem(entry.id).attachments[0].id + '.enc'));
  const partial = join(root, 'partial');
  assert.throws(() => execFileSync(process.execPath, [cli, vault.vaultDir, partial], { env, stdio: 'pipe' }),
    error => error.status === 2);
  assert.equal(JSON.parse(await readFile(join(partial, 'recovery-report.json'), 'utf8')).failures.length, 1);
  assert.throws(() => execFileSync(process.execPath, [cli], { env, stdio: 'pipe' }), error => error.status === 1);
  vault.lock();
});

test('OpenSSH 实际解析优先采用托管别名，保留其他主机的通用设置', async t => {
  const { execFileSync } = await import('node:child_process');
  const { writeFile } = await import('node:fs/promises');
  const { upsertSshConfigEntry } = await import('../src/ssh.js');
  try { execFileSync('ssh', ['-V'], { stdio: 'pipe' }); }
  catch (error) { if (error.code === 'ENOENT') { t.skip('OpenSSH unavailable'); return; } throw error; }
  const sshDir = await makeTempDir('keym-ssh-priority-');
  t.after(() => rm(sshDir, { recursive: true, force: true }));
  const config = join(sshDir, 'config');
  await writeFile(config, 'Host *\n    User default-user\n    Port 2200\n');
  await upsertSshConfigEntry({
    sshDir, itemId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
    hostAlias: 'managed', hostName: 'example.invalid', user: 'managed-user', port: '22', identityFile: '~/.ssh/id_managed'
  });
  const readOptions = name => execFileSync('ssh', ['-G', '-F', config, name], { encoding: 'utf8', stdio: 'pipe' });
  assert.match(readOptions('managed'), /^user managed-user\r?$/m);
  assert.match(readOptions('managed'), /^port 22\r?$/m);
  assert.match(readOptions('unrelated'), /^user default-user\r?$/m);
  assert.match(readOptions('unrelated'), /^port 2200\r?$/m);
});

test('SSH 导出和改配串行化，重复更新保留手写配置和空行', async t => {
  const { writeFile, readdir } = await import('node:fs/promises');
  const { upsertSshConfigEntry } = await import('../src/ssh.js');
  const sshDir = await makeTempDir('keym-ssh-queue-');
  t.after(() => rm(sshDir, { recursive: true, force: true }));
  const configPath = join(sshDir, 'config');
  const manual = '\r\n# 手写标注\r\n\r\nHost *\r\n    Port 2200\r\n\r\n';
  await writeFile(configPath, manual);
  const build = (itemId, alias) => ({
    itemId, sshDir, hostAlias: alias, hostName: 'example.invalid', identityFile: '~/.ssh/id_' + alias
  });
  const alpha = build('11111111-1111-4111-8111-111111111111', 'alpha');
  const beta = build('22222222-2222-4222-8222-222222222222', 'beta');
  const gamma = build('33333333-3333-4333-8333-333333333333', 'gamma');
  const exportKey = entry => exportSshKey({
    ...entry, filename: 'id_' + entry.hostAlias, privateKey: 'fixture-only private key',
    publicKey: 'fixture-only public key ' + entry.hostAlias, configureSshConfig: true
  });
  await Promise.all([exportKey(alpha), exportKey(beta)]);
  assert.equal((await getSshConfigStatus(alpha)).hostAlias, 'alpha');
  assert.equal((await getSshConfigStatus(beta)).hostAlias, 'beta');
  assert.match(await readFile(join(sshDir, 'id_beta.pub'), 'utf8'), /public key beta\n$/);

  await upsertSshConfigEntry(gamma);
  const initial = await readFile(configPath, 'utf8');
  assert.ok(initial.endsWith(manual));
  for (let cycle = 0; cycle < 3; cycle++) {
    for (const entry of [alpha, beta, gamma]) await upsertSshConfigEntry(entry);
  }
  assert.equal(await readFile(configPath, 'utf8'), initial);
  await assert.rejects(() => upsertSshConfigEntry({ ...alpha, hostAlias: 'beta' }),
    error => error.code === 'ssh_alias_conflict' && /SSH 别名「beta」已被占用/.test(error.message));

  const [update, removal] = await Promise.all([
    upsertSshConfigEntry({ ...alpha, port: '2222' }),
    removeSshConfigEntry(alpha)
  ]);
  assert.equal(update.updated, true);
  assert.equal(removal.removed, true);
  assert.equal((await getSshConfigStatus(alpha)).configured, false);
  assert.equal((await getSshConfigStatus(beta)).configured, true);
  assert.ok((await readFile(configPath, 'utf8')).endsWith(manual));

  await exportSshKey({
    ...beta, filename: 'id_beta', privateKey: 'replacement private key',
    publicKey: 'replacement public key', overwrite: true, configureSshConfig: true
  });
  assert.equal(await readFile(join(sshDir, 'id_beta.pub'), 'utf8'), 'replacement public key\n');
  assert.ok((await readdir(sshDir)).every(name => !name.includes('.tmp.')));
});

test('原子写入拒绝覆盖或替换失败时保留原内容并清理暂存文件', async t => {
  const { mkdir, readdir, writeFile } = await import('node:fs/promises');
  const { atomicWriteFile } = await import('../src/file-write.js');
  const root = await makeTempDir('keym-file-write-');
  t.after(() => rm(root, { recursive: true, force: true }));
  const publicPath = join(root, 'id_example.pub');
  const configPath = join(root, 'config');
  await writeFile(publicPath, 'original public key');
  await mkdir(configPath);
  await writeFile(join(configPath, 'original.txt'), 'original configuration');
  await assert.rejects(atomicWriteFile(publicPath, 'new key', { overwrite: false }), { code: 'EEXIST' });
  await assert.rejects(atomicWriteFile(configPath, 'new configuration'));
  assert.equal(await readFile(publicPath, 'utf8'), 'original public key');
  assert.equal(await readFile(join(configPath, 'original.txt'), 'utf8'), 'original configuration');
  assert.deepEqual((await readdir(root)).sort(), ['config', 'id_example.pub']);
});

test('Chrome / Edge 密码 CSV 导入：RFC4180 边界、去重、单事务落盘与 HTTP 接口', async t => {
  const { parseChromePasswordsCsv } = await import('../src/chrome-import.js');
  const root = await makeTempDir('keym-chrome-import-');
  const instance = await startKeyM({ root, port: 0, kdfOptions: FAST_KDF, dpapi: FAKE_DPAPI });
  t.after(async () => {
    await instance.close();
    await rm(root, { recursive: true, force: true });
  });

  // 1. 校验非法 CSV 拦截
  assert.throws(() => parseChromePasswordsCsv('foo,bar\n1,2\n'), err => err.status === 400);
  assert.throws(() => parseChromePasswordsCsv('name,url,username,password,note\n"unclosed,a,b,c,d'), err => err.status === 400);

  // 2. 通过 HTTP 控制台解锁并导入含 BOM、逗号、转义引号、多行备注与空标题的 CSV
  const token = new URL(instance.launchUrl).hash.split('=')[1];
  const { session } = await (await fetch(`${instance.origin}/api/session`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Origin: instance.origin },
    body: JSON.stringify({ token })
  })).json();
  const post = (path, body) => fetch(`${instance.origin}${path}`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${session}`, 'Content-Type': 'application/json', Origin: instance.origin },
    body: JSON.stringify(body)
  });

  assert.equal((await post('/api/vault/create', { masterPassword: 'ChromeImportPass!2026' })).status, 200);

  const csv = '\uFEFFname,url,username,password,note\r\n' +
    '"GitHub, Main",https://github.com/login,alice@example.com,"p""w,123","第一行备注\n第二行备注"\r\n' +
    ',https://accounts.google.com/signin,bob@example.com,GooglePass!88,\r\n' +
    '"GitHub, Main",https://github.com/login,alice@example.com,"p""w,123",duplicate-in-same-csv\r\n' +
    ',,,,\r\n';

  const firstRes = await post('/api/items/import-chrome', { csvText: csv, tag: 'Chrome' });
  assert.equal(firstRes.status, 200);
  const first = await firstRes.json();
  assert.equal(first.imported, 2);
  assert.equal(first.skippedDuplicates, 0);
  assert.equal(first.skippedNoteConflicts, 1);
  assert.equal(first.skippedInvalid, 0);
  assert.deepEqual(first.issues.map(({ line, code }) => [line, code]), [[5, 'note_conflict']]);
  assert.equal(first.skippedEmpty, 1);

  const githubItem = first.items.find(i => i.title === 'GitHub, Main');
  const googleItem = first.items.find(i => i.title === 'accounts.google.com');
  assert.ok(githubItem && googleItem);
  assert.equal(githubItem.fields.password, 'p"w,123');
  assert.equal(githubItem.fields.notes, '第一行备注\n第二行备注');
  assert.deepEqual(githubItem.tags, ['Chrome']);

  // 3. 重复导入同一份 CSV 应全部判重跳过
  const secondRes = await post('/api/items/import-chrome', { csvText: csv, tag: 'Chrome' });
  const second = await secondRes.json();
  assert.equal(second.imported, 0);
  assert.equal(second.skippedDuplicates, 2);
  assert.equal(second.skippedNoteConflicts, 1);

  // 4. 锁定后重新解锁，确认批量事务已完整持久化
  await post('/api/vault/lock', {});
  const unlockRes = await (await post('/api/vault/unlock', { masterPassword: 'ChromeImportPass!2026' })).json();
  assert.equal(unlockRes.items.length, 2);
  assert.equal(unlockRes.items.find(item => item.id === githubItem.id).fields.notes, githubItem.fields.notes);

  const header = 'name,url,username,password,note\r\n';
  const credentialUrl = 'https://example.invalid/' + 'a'.repeat(1100);
  const spaced = ' ' + 'u'.repeat(340) + ' ';
  const exactRows = ['clean,' + credentialUrl + ',' + spaced.trim() + ',pw,', 'spaced,' + credentialUrl + ',' + spaced + ',pw,'];
  const exact = await post('/api/items/import-chrome', { csvText: header + exactRows.join('\r\n') });
  assert.equal(exact.status, 200);
  const exactResult = await exact.json();
  assert.equal(exactResult.imported, 2);
  const stored = exactResult.items.find(item => item.title === 'spaced');
  assert.equal(stored.fields.username, spaced);
  assert.equal(stored.fields.url, credentialUrl);

  const escapedPassword = '\\'.repeat(940);
  const escapedNote = '\\'.repeat(900);
  const row = 'escaped,https://escapes.invalid/,fixture,' + escapedPassword + ',' + escapedNote + '\r\n';
  const csvText = header + row.repeat(2000);
  assert.ok(Buffer.byteLength(csvText) < 4 * 1024 * 1024);
  assert.ok(Buffer.byteLength(JSON.stringify({ csvText })) > 5 * 1024 * 1024);
  const large = await post('/api/items/import-chrome', { csvText });
  assert.equal(large.status, 200);
  const largeResult = await large.json();
  assert.equal(largeResult.imported, 1);
  assert.equal(largeResult.skippedDuplicates, 1999);
  assert.equal(largeResult.items.find(item => item.title === 'escaped').fields.password, escapedPassword);
});

test('Chrome CSV 保留凭据原值，逐行报告缺列、空密码及超限字段', async () => {
  const { MAX_CHROME_CSV_BYTES, parseChromePasswordsCsv } = await import('../src/chrome-import.js');
  const header = 'name,url,username,password,note\r\n';
  const url = 'https://long-url.invalid/' + 'a'.repeat(1100);
  const username = ' ' + 'u'.repeat(340) + ' ';
  const password = ' p with spacing ';
  const result = parseChromePasswordsCsv(header + [
    'valid,' + url + ',' + username + ',' + password + ',"first line\r\nsecond line"',
    'missing-password,https://missing.invalid/,login',
    'empty-password,https://empty.invalid/,login,,note',
    'long-password,https://oversize.invalid/,login,' + 'p'.repeat(2001) + ',',
    'empty-url,,login,password,',
    'extra-column,https://extra.invalid/,login,password,note,extra',
    'long-note,https://note.invalid/,login,password,' + 'a'.repeat(20001),
    ',,,,'
  ].join('\r\n'));
  assert.equal(result.records.length, 1);
  assert.equal(result.records[0].line, 2);
  assert.deepEqual(result.records[0].fields, { url, username, password, notes: 'first line\r\nsecond line', totpSecret: '' });
  assert.equal(result.totalRows, 8);
  assert.equal(result.skippedEmpty, 1);
  assert.deepEqual(result.issues.map(issue => issue.line), [4, 5, 6, 7, 8, 9]);
  assert.match(result.issues[0].reason, /列数/);
  assert.match(result.issues[1].reason, /密码为空/);
  assert.match(result.issues[2].reason, /密码超过/);
  assert.match(result.issues[3].reason, /网址为空/);
  assert.match(result.issues[5].reason, /备注超过/);

  const invalidQuotes = header + 'name,https://example.invalid/,login,"password"tail,';
  assert.throws(() => parseChromePasswordsCsv(invalidQuotes), {
    code: 'invalid_csv', message: /第 2 行/
  });
  const tooLarge = header + 'a,https://example.invalid/,u,p,' + '界'.repeat(Math.ceil(MAX_CHROME_CSV_BYTES / 3));
  assert.ok(tooLarge.length < MAX_CHROME_CSV_BYTES);
  assert.throws(() => parseChromePasswordsCsv(tooLarge), { code: 'csv_too_large', status: 413 });
});


test('重新导入经过 textarea 保存的 Windows 备注时按换行等价判重', async t => {
  const root = await makeTempDir('keym-csv-note-eol-');
  t.after(() => rm(root, { recursive: true, force: true }));
  const vault = new VaultManager(root, { kdfOptions: FAST_KDF });
  await vault.initStorage();
  await vault.createVault('CSV note line-ending fixture');

  const header = 'name,url,username,password,note\r\n';
  const row = note => 'Fixture,https://notes.invalid/,login,fixture-password,"' + note + '"\r\n';
  const windowsCsv = header + row('first line\r\nsecond line');
  const created = await vault.importChromeCsv(windowsCsv + row('first line\nsecond line'));
  assert.equal(created.imported, 1);
  assert.equal(created.skippedDuplicates, 1);
  assert.equal(created.skippedNoteConflicts, 0);
  const [original] = vault.listItems();
  assert.equal(original.fields.notes, 'first line\r\nsecond line');

  await vault.saveItem({
    id: original.id, title: 'Renamed fixture', tags: original.tags,
    fields: { ...original.fields, notes: 'first line\nsecond line' }
  });
  const repeated = await vault.importChromeCsv(windowsCsv + row('first line\rsecond line'));
  assert.equal(repeated.imported, 0);
  assert.equal(repeated.skippedDuplicates, 2);
  assert.equal(repeated.skippedNoteConflicts, 0);
  assert.deepEqual(repeated.issues, []);
  assert.equal(vault.getItem(original.id).fields.notes, 'first line\nsecond line');

  const changed = await vault.importChromeCsv(header + row('first line\r\nchanged line'));
  assert.equal(changed.skippedNoteConflicts, 1);
  assert.equal(vault.getItem(original.id).fields.notes, 'first line\nsecond line');
  vault.lock();
});
