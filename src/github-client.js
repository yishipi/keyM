import { gitBlobSha } from './crypto.js';
import { KeyMError } from './input.js';
import { isVaultFile } from './vault-store.js';

const DEFAULT_API_BASE = 'https://api.github.com';
const pathSegments = path => path.split('/').map(encodeURIComponent).join('/');

/** Reads GitHub snapshots and publishes one commit without force-updating the branch. */
export class GitHubClient {
  constructor({ apiBase = DEFAULT_API_BASE, fetchImpl = globalThis.fetch } = {}) {
    this.apiBase = apiBase.replace(/\/+$/, '');
    this.fetch = fetchImpl;
  }

  repo(creds) {
    return '/repos/' + encodeURIComponent(creds.owner) + '/' + encodeURIComponent(creds.repo);
  }

  async request(creds, method, path, { body, raw = false, allowed = [] } = {}) {
    const headers = {
      Authorization: 'Bearer ' + creds.token,
      Accept: raw ? 'application/vnd.github.raw+json' : 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
      'User-Agent': 'KeyM/1.0'
    };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    let response;
    try {
      response = await this.fetch(this.apiBase + this.repo(creds) + path, {
        method, headers, body: body === undefined ? undefined : JSON.stringify(body),
        signal: AbortSignal.timeout(60000)
      });
    } catch {
      throw new KeyMError('无法连接 GitHub API，请检查网络和代理后重试', { status: 502, code: 'github_network_error' });
    }
    if (response.ok || allowed.includes(response.status)) return response;
    if (response.status === 401) throw new KeyMError('GitHub PAT 无效或已过期', { status: 401, code: 'github_auth_failed' });
    if (response.status === 403) throw new KeyMError('GitHub 拒绝访问，请检查 Contents 读写权限、分支规则或限流', { status: 403, code: 'github_forbidden' });
    if (response.status === 409 || response.status === 422) {
      throw new KeyMError('GitHub 拒绝本次提交，请检查分支设置或重新同步', { status: 409, code: 'github_conflict' });
    }
    throw new KeyMError('GitHub API 请求失败（HTTP ' + response.status + '）', {
      status: response.status === 404 ? 404 : 502, code: 'github_api_error'
    });
  }

  async repoInfo(creds, requirePrivate = false) {
    const info = await (await this.request(creds, 'GET', '')).json();
    if (requirePrivate && !info.private && !creds.allowPublicRepo) {
      throw new KeyMError('目标仓库是 Public，请先将其改为 Private', { status: 403, code: 'public_repo_blocked' });
    }
    return info;
  }

  async readSnapshot(creds, branch = creds.branch) {
    const ref = await this.request(creds, 'GET', '/git/ref/heads/' + pathSegments(branch), { allowed: [404, 409] });
    if (ref.status === 404 || ref.status === 409) return { head: null, tree: null, files: new Map() };
    const head = (await ref.json()).object?.sha;
    if (!head) throw new KeyMError('无法读取 GitHub 分支的提交标识', { status: 502, code: 'github_snapshot_failed' });
    const commit = await (await this.request(creds, 'GET', '/git/commits/' + encodeURIComponent(head))).json();
    const tree = commit.tree.sha;
    const payload = await (await this.request(creds, 'GET', '/git/trees/' + encodeURIComponent(tree) + '?recursive=1')).json();
    if (payload.truncated || !Array.isArray(payload.tree)) {
      throw new KeyMError('GitHub 文件清单不完整，已取消同步以保护本地保险库', { status: 502, code: 'github_tree_incomplete' });
    }
    const files = new Map();
    for (const node of payload.tree) {
      if (!isVaultFile(node.path)) continue;
      if (node.type !== 'blob' || !['100644', '100755'].includes(node.mode)) {
        throw new KeyMError('GitHub 保险库路径包含非普通文件', { status: 409, code: 'github_invalid_file' });
      }
      files.set(node.path, node.sha);
    }
    return { head, tree, files };
  }

  async download(creds, sha) {
    const response = await this.request(creds, 'GET', '/git/blobs/' + encodeURIComponent(sha), { raw: true });
    const bytes = Buffer.from(await response.arrayBuffer());
    if (gitBlobSha(bytes) !== sha) throw new KeyMError('GitHub 文件摘要不匹配', { code: 'github_blob_mismatch' });
    return bytes;
  }

  /** Creates Git objects first. Only updating a branch makes the whole snapshot visible. */
  async publish(creds, info, remote, desired, assertCurrent) {
    if (!hasChanges(remote.files, desired)) return;
    const base = remote.head ? remote : await this.bootstrapBase(creds, info, assertCurrent);
    const entries = [];
    for (const path of new Set([...base.files.keys(), ...desired.keys()])) {
      assertCurrent();
      const file = desired.get(path);
      const old = base.files.get(path);
      if (file?.sha === old) continue;
      let sha = null;
      if (file) {
        const created = await this.request(creds, 'POST', '/git/blobs', {
          body: { content: file.data.toString('base64'), encoding: 'base64' }
        });
        sha = (await created.json()).sha;
        if (sha !== file.sha) throw new KeyMError('GitHub 写入后的文件摘要不匹配', { code: 'github_blob_mismatch' });
      }
      entries.push({ path, mode: '100644', type: 'blob', sha });
    }
    let commitSha = base.head;
    if (entries.length) {
      const tree = await (await this.request(creds, 'POST', '/git/trees', {
        body: { base_tree: base.tree, tree: entries }
      })).json();
      const commit = await (await this.request(creds, 'POST', '/git/commits', {
        body: { message: 'KeyM vault sync', tree: tree.sha, parents: [base.head] }
      })).json();
      commitSha = commit.sha;
    }
    assertCurrent();
    const current = await this.readHead(creds, creds.branch);
    if (current !== remote.head && (remote.head || !base.initialized || current !== base.head)) {
      throw new KeyMError('GitHub 分支已更新，请重新同步', { status: 409, code: 'github_conflict' });
    }
    assertCurrent();
    if (current) {
      await this.request(creds, 'PATCH', '/git/refs/heads/' + pathSegments(creds.branch), {
        body: { sha: commitSha, force: false }
      });
    } else {
      await this.request(creds, 'POST', '/git/refs', { body: { ref: 'refs/heads/' + creds.branch, sha: commitSha } });
    }
  }

  async readHead(creds, branch) {
    const ref = await this.request(creds, 'GET', '/git/ref/heads/' + pathSegments(branch), { allowed: [404, 409] });
    return ref.ok ? (await ref.json()).object.sha : null;
  }

  async bootstrapBase(creds, info, assertCurrent) {
    const defaultBranch = info.default_branch || 'main';
    const base = await this.readSnapshot(creds, defaultBranch);
    if (base.head) return base;
    assertCurrent();
    // The Contents endpoint can initialize a repository that has no Git refs yet.
    const initial = await this.request(creds, 'PUT', '/contents/.keym-initialized', {
      body: { message: 'Initialize KeyM vault repository', content: Buffer.from('KeyM\n').toString('base64') }
    });
    const head = (await initial.json()).commit.sha;
    const initialized = await this.readSnapshot(creds, defaultBranch);
    if (initialized.head !== head || initialized.files.size) {
      throw new KeyMError('GitHub 空仓库已被其他设备初始化，请重新同步', { status: 409, code: 'github_conflict' });
    }
    return { ...initialized, initialized: true };
  }
}

function hasChanges(current, next) {
  if (current.size !== next.size) return true;
  return [...next].some(([path, file]) => current.get(path) !== file.sha);
}
