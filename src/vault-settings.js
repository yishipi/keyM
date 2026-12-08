import { join } from 'node:path';
import { protectLocalSecret, unprotectLocalSecret } from './dpapi.js';
import { KeyMError, integer, text } from './input.js';
import { atomicWriteFile, readOptional } from './vault-store.js';

export function repoKey({ owner, repo, branch }) {
  return owner.toLowerCase() + '/' + repo.toLowerCase() + '@' + branch;
}

function repository(input) {
  const owner = text(input.owner, 'GitHub 用户名/组织', { max: 100 });
  const repo = text(input.repo, 'GitHub 仓库名', { max: 100 });
  const branch = text(input.branch || 'main', '分支名', { max: 100 });
  if (!/^[A-Za-z0-9._-]+$/.test(owner) || !/^[A-Za-z0-9._-]+$/.test(repo) ||
      ['.', '..'].includes(owner) || ['.', '..'].includes(repo)) {
    throw new KeyMError('GitHub 用户名或仓库名包含非法字符');
  }
  if (!/^[A-Za-z0-9._/-]+$/.test(branch) || branch.includes('..')) {
    throw new KeyMError('GitHub 分支名格式无效');
  }
  return { owner, repo, branch };
}

/** Owns machine-specific preferences and the protected GitHub token. */
export class VaultSettings {
  constructor(root, dpapi = { protectLocalSecret, unprotectLocalSecret }) {
    this.path = join(root, 'config.json');
    this.dpapi = dpapi;
    this.autoLockMinutes = 10;
    this.github = { owner: '', repo: '', branch: 'main', allowPublicRepo: false, tokenProtected: '', tokenProtection: 'none' };
  }

  async load() {
    const bytes = await readOptional(this.path);
    if (!bytes) return;
    const data = JSON.parse(bytes.toString('utf8'));
    if (Number.isInteger(data.autoLockMinutes) && data.autoLockMinutes >= 0 && data.autoLockMinutes <= 1440) {
      this.autoLockMinutes = data.autoLockMinutes;
    }
    for (const [key, fallback] of Object.entries(this.github)) {
      if (typeof data.github?.[key] === typeof fallback) this.github[key] = data.github[key];
    }
  }

  async save(autoLockMinutes, github) {
    await atomicWriteFile(this.path, JSON.stringify({ autoLockMinutes, github }, null, 2) + '\n');
    this.autoLockMinutes = autoLockMinutes;
    this.github = github;
  }

  setAutoLock(minutes) {
    return this.save(integer(minutes, '自动锁定分钟数', 0, 1440), this.github);
  }

  async setGitHub(input) {
    const github = { ...this.github, ...repository(input), allowPublicRepo: input.allowPublicRepo === true };
    if (typeof input.token === 'string' && input.token.trim()) {
      const protectedToken = await this.dpapi.protectLocalSecret(input.token.trim());
      github.tokenProtected = protectedToken.value;
      github.tokenProtection = protectedToken.mode;
    } else if (!github.tokenProtected) {
      throw new KeyMError('请填写 GitHub Fine-grained PAT');
    }
    await this.save(this.autoLockMinutes, github);
  }

  clearToken() {
    return this.save(this.autoLockMinutes, { ...this.github, tokenProtected: '', tokenProtection: 'none' });
  }

  async credentials(override = {}) {
    const source = { ...this.github, ...Object.fromEntries(Object.entries(override).filter(([, value]) => value != null && value !== '')) };
    if (!source.owner || !source.repo) throw new KeyMError('请先配置 GitHub 仓库与 Fine-grained PAT', { code: 'github_not_configured' });
    const token = typeof override.token === 'string' && override.token.trim()
      ? override.token.trim()
      : await this.dpapi.unprotectLocalSecret(this.github.tokenProtected, this.github.tokenProtection);
    if (!token) throw new KeyMError('请先配置 GitHub 仓库与 Fine-grained PAT', { code: 'github_not_configured' });
    return { ...repository(source), token, allowPublicRepo: source.allowPublicRepo === true };
  }
}
