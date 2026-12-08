import { generatePassword } from './passwords.js';
import { KeyMError, text } from './input.js';
import { exportSshKey, getSshConfigStatus, removeSshConfigEntry } from './ssh.js';
import { generateTotp } from './totp.js';

/** Adapts validated HTTP requests to application operations. */
export function createApiMap({ vault, syncService, sshDir }) {
  return new Map([
    ['/api/vault/create', async input => {
      const password = text(input.masterPassword, '主密码', { max: 512, trim: false });
      return { status: await vault.createVault(password) };
    }],
    ['/api/vault/unlock', async input => {
      const password = text(input.masterPassword, '主密码', { max: 512, trim: false });
      const status = await vault.unlock(password);
      return { status, items: vault.listItems({ includeDeleted: true }) };
    }],
    ['/api/vault/lock', async () => {
      vault.lock('manual');
      return { status: await vault.getStatus() };
    }],
    ['/api/vault/password', async input => {
      const currentPassword = text(input.currentPassword, '当前主密码', { max: 512, trim: false });
      const newPassword = text(input.newPassword, '新主密码', { max: 512, trim: false });
      const rotate = Boolean(input.rotateDek);
      const status = rotate
        ? await vault.rotateDek(currentPassword, newPassword)
        : await vault.changeMasterPassword(currentPassword, newPassword);
      return { status, rotatedDek: rotate };
    }],
    ['/api/settings/save', async input => ({
      status: await vault.saveSettings({ autoLockMinutes: input.autoLockMinutes })
    })],
    ['/api/items/save', async input => ({
      item: await vault.saveItem(input),
      status: await vault.getStatus()
    })],
    ['/api/items/import-chrome', async input => {
      const result = await vault.importChromeCsv(input.csvText, { tag: input.tag ?? 'Chrome' });
      return {
        ...result,
        items: vault.listItems({ includeDeleted: true })
      };
    }],
    ['/api/items/delete', async input => ({
      item: await vault.setItemDeleted(input.id, Boolean(input.deleted)),
      status: await vault.getStatus()
    })],
    ['/api/items/purge', async input => ({
      ...(await vault.purgeItem(input.id)),
      status: await vault.getStatus()
    })],
    ['/api/attachments/upload', async input => ({
      ...(await vault.addAttachment(input.itemId, {
        filename: input.filename,
        mimeType: input.mimeType,
        contentBase64: input.contentBase64
      })),
      status: await vault.getStatus()
    })],
    ['/api/attachments/download', async input => {
      const { meta, buffer } = await vault.readAttachment(input.itemId, input.blobId);
      const contentBase64 = buffer.toString('base64');
      buffer.fill(0);
      return { meta, contentBase64 };
    }],
    ['/api/attachments/delete', async input => ({
      item: await vault.deleteAttachment(input.itemId, input.blobId),
      status: await vault.getStatus()
    })],
    ['/api/activity', async () => {
      vault.touchActivity();
      return {};
    }],
    ['/api/totp/code', async input => {
      vault.requireUnlocked();
      const item = vault.getItem(input.itemId);
      const secret = item.fields?.totpSecret;
      if (!secret) throw new KeyMError('该条目未配置 TOTP 密钥', { status: 400, code: 'no_totp' });
      return generateTotp(secret);
    }],
    ['/api/password/generate', async input => ({
      password: generatePassword({
        mode: input.mode === 'passphrase' ? 'passphrase' : 'random',
        length: input.length,
        symbols: input.symbols !== false,
        words: input.words
      })
    })],
    ['/api/ssh/export', async input => {
      vault.requireUnlocked();
      const item = vault.getItem(input.itemId);
      if (item.type !== 'ssh_key') throw new KeyMError('仅 SSH 密钥条目支持导出到 ~/.ssh/');
      return exportSshKey({
        itemId: item.id,
        filename: input.filename,
        privateKey: item.fields?.privateKey,
        publicKey: item.fields?.publicKey,
        overwrite: Boolean(input.overwrite),
        configureSshConfig: Boolean(input.configureSshConfig),
        hostAlias: input.hostAlias ?? item.fields?.alias ?? item.fields?.host ?? '',
        hostName: input.hostName ?? item.fields?.host ?? '',
        user: input.user ?? item.fields?.username ?? '',
        port: input.port ?? item.fields?.port ?? '',
        sshDir
      });
    }],
    ['/api/ssh/config/status', async input => {
      vault.requireUnlocked();
      const item = vault.getItem(input.itemId);
      if (item.type !== 'ssh_key') throw new KeyMError('仅 SSH 密钥条目支持查询 ~/.ssh/config 状态');
      return getSshConfigStatus({ itemId: item.id, sshDir });
    }],
    ['/api/ssh/config/remove', async input => {
      vault.requireUnlocked();
      const item = vault.getItem(input.itemId);
      if (item.type !== 'ssh_key') throw new KeyMError('仅 SSH 密钥条目支持管理 ~/.ssh/config');
      return removeSshConfigEntry({ itemId: item.id, sshDir });
    }],
    ['/api/github/config', async input => ({
      status: await vault.saveGitHubConfig({
        owner: input.owner,
        repo: input.repo,
        branch: input.branch,
        token: input.token,
        allowPublicRepo: input.allowPublicRepo
      })
    })],
    ['/api/github/clear-token', async () => ({
      status: await vault.clearGitHubToken()
    })],
    ['/api/github/test', async input => syncService.testConnection(input)],
    ['/api/github/pull-remote', async input => {
      const result = await syncService.pullRemoteToLocal(input);
      if (input.saveConfig === true) {
        try {
          const status = await vault.saveGitHubConfig(input);
          return { ...result, status };
        } catch {
          return { ...result, configurationWarning: '保险库已恢复，GitHub PAT 仍需在设置中保存' };
        }
      }
      return result;
    }],
    ['/api/github/sync', async input => {
      const result = await syncService.sync(input);
      return {
        ...result,
        items: vault.unlocked ? vault.listItems({ includeDeleted: true }) : null
      };
    }]
  ]);
}
