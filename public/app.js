import { $, api, invalidateRequests, sessionEvents, setSession, showToast, state } from './api.js';
import { bindItemEvents, renderDetail, renderSidebar, resetItemsView } from './items.js';
import { bindSettingsEvents, closeSettings } from './settings.js';

let statusPollTimer;
let lastActivity = 0;

function showView(viewId) {
  for (const id of ['view-auth-error', 'view-setup', 'view-unlock', 'view-app']) {
    $(id).classList.toggle('hidden', id !== viewId);
  }
}

/** Drops pending results and all visible or hidden credential fields on lock. */
function clearUnlockedView() {
  clearInterval(statusPollTimer);
  statusPollTimer = null;
  invalidateRequests();
  resetItemsView();
  closeSettings();
  $("form-unlock").reset();
  $("unlock-pw").type = "password";
  $("btn-unlock-toggle-pw").textContent = "显示";
}

function showAuthError(message) {
  clearUnlockedView();
  state.status = null;
  $("auth-error-msg").textContent = message;
  showView("view-auth-error");
}

function showLocked(status = state.status) {
  state.status = status ? { ...status, unlocked: false } : null;
  clearUnlockedView();
  const chip = $("unlock-repo-chip");
  const github = state.status?.github;
  chip.classList.toggle("hidden", !github?.configured);
  chip.textContent = github?.configured ? "GitHub: " + github.owner + "/" + github.repo : "";
  showView("view-unlock");
  $("unlock-pw").focus();
}

async function bootstrap() {
  const hash = new URLSearchParams(window.location.hash.replace(/^#/, ''));
  const launchToken = hash.get('session');
  if (launchToken) {
    history.replaceState(null, '', window.location.pathname);
    try {
      const res = await fetch('/api/session', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: launchToken })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || '授权链接已失效');
      setSession(data.session);
    } catch (error) {
      showAuthError(error.message);
      return;
    }
  }
  if (!state.session) {
    showAuthError('请通过 KeyM 托盘图标或启动终端输出的一次性链接打开控制台。');
    return;
  }
  await refreshStatus();
}

async function refreshStatus(nextStatus) {
  try {
    state.status = nextStatus ?? await api("/api/status");
    if (!state.status.initialized) {
      clearUnlockedView();
      showView("view-setup");
      return;
    }
    if (!state.status.unlocked) { showLocked(state.status); return; }
    const result = await api("/api/items?includeDeleted=1");
    state.items = result.items;
    showView("view-app");
    renderTopBar();
    renderSidebar();
    renderDetail();
    startStatusPolling();
  } catch (error) {
    if (state.session && error.name !== "AbortError") showToast(error.message, "err");
  }
}

async function pollStatus() {
  if (!state.status?.unlocked) return;
  try {
    const next = await api("/api/status");
    if (!next.unlocked) showLocked(next);
    else { state.status = next; renderTopBar(); }
  } catch { /* Authentication and lock responses are handled in api(). */ }
}

function startStatusPolling() {
  clearInterval(statusPollTimer);
  statusPollTimer = setInterval(pollStatus, 2000);
}

function recordActivity(event) {
  const now = Date.now();
  if (!event.isTrusted || !state.status?.unlocked || now - lastActivity < 5000) return;
  lastActivity = now;
  void api("/api/activity", {}).catch(() => {});
}

function renderTopBar() {
  const gh = state.status?.github;
  const pill = $('top-sync-pill');
  if (!gh?.configured) {
    pill.textContent = '未配置 GitHub 同步';
    pill.className = 'pill pill-muted';
  } else if (gh.pendingChanges > 0 || !gh.lastSyncedAt) {
    const statusText = gh.pendingChanges > 0 ? gh.pendingChanges + ' 处待同步' : '尚未同步';
    pill.textContent = gh.owner + '/' + gh.repo + ' · ' + statusText;
    pill.className = 'pill pill-warn';
  } else {
    pill.textContent = `${gh.owner}/${gh.repo} · 已同步`;
    pill.className = 'pill pill-ok';
  }

  const lockPill = $('top-lock-countdown');
  if (state.status?.autoLockRemainingSec != null) {
    const mins = Math.ceil(state.status.autoLockRemainingSec / 60);
    lockPill.textContent = `约 ${mins} 分钟后自动锁定`;
    lockPill.classList.remove('hidden');
  } else {
    lockPill.classList.add('hidden');
  }
}

/** Hooks up the local console and feature modules. */
function bindEvents() {
  $('btn-retry-auth').addEventListener('click', bootstrap);

  // 初始化页 Tab 切换
  $('tab-setup-create').addEventListener('click', () => {
    $('tab-setup-create').classList.add('active');
    $('tab-setup-restore').classList.remove('active');
    $('form-setup-create').classList.remove('hidden');
    $('form-setup-restore').classList.add('hidden');
  });
  $('tab-setup-restore').addEventListener('click', () => {
    $('tab-setup-restore').classList.add('active');
    $('tab-setup-create').classList.remove('active');
    $('form-setup-restore').classList.remove('hidden');
    $('form-setup-create').classList.add('hidden');
  });

  $('btn-setup-toggle-pw').addEventListener('click', () => {
    const show = $('setup-pw').type === 'password';
    $('setup-pw').type = show ? 'text' : 'password';
    $('setup-pw-confirm').type = show ? 'text' : 'password';
    $('btn-setup-toggle-pw').textContent = show ? '隐藏' : '显示';
  });

  $('btn-setup-gen-pw').addEventListener('click', async () => {
    try {
      const res = await api('/api/password/generate', { mode: 'passphrase', words: 10 });
      $('setup-pw').type = 'text';
      $('setup-pw-confirm').type = 'text';
      $('btn-setup-toggle-pw').textContent = '隐藏';
      $('setup-pw').value = res.password;
      $('setup-pw-confirm').value = res.password;
      showToast('已生成 10 词随机短语，请妥善保存');
    } catch (error) {
      showToast(error.message, 'err');
    }
  });

  $('form-setup-create').addEventListener('submit', async e => {
    e.preventDefault();
    const pw = $('setup-pw').value;
    if (pw !== $('setup-pw-confirm').value) {
      showToast('两次输入的主密码不一致', 'err');
      return;
    }
    try {
      await api('/api/vault/create', { masterPassword: pw });
      $('setup-pw').value = '';
      $('setup-pw-confirm').value = '';
      showToast('保险库已创建并解锁');
      await refreshStatus();
    } catch (error) {
      showToast(error.message, 'err');
    }
  });

  $('btn-restore-test').addEventListener('click', async () => {
    const box = $('restore-test-result');
    box.className = 'status-box';
    box.textContent = '正在测试连接 GitHub...';
    box.classList.remove('hidden');
    try {
      const res = await api('/api/github/test', {
        owner: $('restore-owner').value,
        repo: $('restore-repo').value,
        branch: $('restore-branch').value,
        token: $('restore-token').value
      });
      box.className = 'status-box ok';
      box.textContent = `连接成功（${res.private ? 'Private 仓库' : '⚠ Public 仓库'}），远端${res.remoteHasVault ? `已有保险库（${res.remoteItemCount} 条记录 / ${res.remoteBlobCount} 个附件）` : '尚未初始化 vault.meta.json'}`;
    } catch (error) {
      box.className = 'status-box err';
      box.textContent = error.message;
    }
  });

  $('form-setup-restore').addEventListener('submit', async e => {
    e.preventDefault();
    const masterPassword = $('restore-master-password').value;
    $('restore-master-password').value = '';
    try {
      const res = await api('/api/github/pull-remote', {
        owner: $('restore-owner').value,
        repo: $('restore-repo').value,
        branch: $('restore-branch').value,
        token: $('restore-token').value,
        masterPassword,
        saveConfig: true
      });
      $('restore-token').value = '';
      if (res.configurationWarning) showToast(res.configurationWarning, 'err');
      showToast(`已拉取 ${res.pulled} 个加密文件，请输入原主密码解锁`);
      await refreshStatus();
    } catch (error) {
      showToast(error.message, 'err');
    }
  });

  // 解锁表单
  $('btn-unlock-toggle-pw').addEventListener('click', () => {
    const show = $('unlock-pw').type === 'password';
    $('unlock-pw').type = show ? 'text' : 'password';
    $('btn-unlock-toggle-pw').textContent = show ? '隐藏' : '显示';
  });

  $('form-unlock').addEventListener('submit', async e => {
    e.preventDefault();
    try {
      const pw = $('unlock-pw').value;
      $('unlock-pw').value = '';
      const res = await api('/api/vault/unlock', { masterPassword: pw });
      state.status = res.status;
      state.items = res.items;
      showView('view-app');
      renderTopBar();
      renderSidebar();
      renderDetail();
      startStatusPolling();
      showToast('保险库已解锁');
    } catch (error) {
      showToast(error.message, 'err');
    }
  });
  $("btn-lock-now").addEventListener("click", async () => {
    try { const result = await api("/api/vault/lock", {}); showLocked(result.status); }
    catch (error) { if (error.name !== "AbortError") showToast(error.message, "err"); }
  });
  document.addEventListener("pointerdown", recordActivity);
  document.addEventListener("keydown", recordActivity);
  document.addEventListener("visibilitychange", () => { if (!document.hidden) void pollStatus(); });
  bindItemEvents(renderTopBar);
  bindSettingsEvents({ renderTopBar, refreshStatus, renderSidebar, renderItems: () => { renderSidebar(); renderDetail(); } });
}

sessionEvents.onLocked = showLocked;
sessionEvents.onUnauthorized = showAuthError;
bindEvents();
void bootstrap();
