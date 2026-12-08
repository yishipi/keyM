import { $, api, showToast, state } from './api.js';

/** Clears unsaved credentials in the settings and synchronization dialogs. */
export function closeSettings() {
  $("modal-settings").classList.add("hidden");
  $("form-github-config").reset();
  $("form-change-password").reset();
  $("file-chrome-csv").value = "";
  $("chrome-import-result").classList.add("hidden");
  $("chrome-import-result").textContent = "";
  if ($("remote-password-dialog").open) $("remote-password-dialog").close();
  resetRemotePasswordForm();
}

function setRemotePasswordError(message = "") {
  const error = $("remote-password-error");
  error.classList.toggle("hidden", !message);
  error.textContent = message;
}

function resetRemotePasswordForm() {
  $("remote-password-form").reset();
  setRemotePasswordError();
}

/** Binds only synchronization and vault preference controls. */
export function bindSettingsEvents({ renderTopBar, renderItems, refreshStatus }) {
  const syncButton = $("btn-sync-now");
  const dialog = $("remote-password-dialog");
  const passwordForm = $("remote-password-form");
  const passwordSubmit = $("btn-remote-password-submit");
  async function synchronize(remotePassword) {
    if (!state.status?.github?.configured) {
      openSettingsModal();
      showToast("请先配置 GitHub Private 仓库和 Fine-grained PAT", "err");
      return;
    }
    syncButton.disabled = true;
    syncButton.textContent = "同步中...";
    passwordSubmit.disabled = true;
    passwordSubmit.textContent = "验证中…";
    try {
      const result = await api("/api/github/sync", { remotePassword });
      if (dialog.open) dialog.close();
      if (!result.status.unlocked) {
        await refreshStatus(result.status);
        if (result.relockRequired) showToast("已合并更新，请用远端主密码解锁");
        return;
      }
      if (result.items) state.items = result.items;
      state.status = result.status;
      renderTopBar();
      renderItems();
      const changes = ["pushed", "pulled", "deletedRemote", "deletedLocal"].reduce((sum, key) => sum + result[key], 0);
      const conflicts = result.conflicts?.length ?? 0;
      showToast(changes ? "同步完成，处理 " + changes + " 处变更" + (conflicts ? "，保留 " + conflicts + " 份冲突副本" : "") : "本地与远端已一致");
    } catch (error) {
      if (error.name === "AbortError") return;
      if (dialog.open) {
        setRemotePasswordError(error.message);
      } else if (error.code === "remote_password_required" && remotePassword === undefined) {
        resetRemotePasswordForm();
        dialog.showModal();
      } else {
        showToast(error.message, "err");
      }
    } finally {
      syncButton.disabled = false;
      syncButton.textContent = "同步 GitHub";
      passwordSubmit.disabled = false;
      passwordSubmit.textContent = "验证并合并";
    }
  }
  syncButton.addEventListener("click", () => synchronize());
  $("btn-open-settings").addEventListener("click", openSettingsModal);
  $("btn-close-settings").addEventListener("click", closeSettings);
  $("btn-remote-password-cancel").addEventListener("click", () => dialog.close());
  dialog.addEventListener("close", resetRemotePasswordForm);
  passwordForm.addEventListener("submit", event => {
    event.preventDefault();
    if (syncButton.disabled) return;
    const password = $("remote-master-password").value;
    resetRemotePasswordForm();
    void synchronize(password);
  });
  // 设置弹窗表单
  $('btn-gh-test').addEventListener('click', async () => {
    const box = $('gh-test-result');
    box.className = 'status-box';
    box.textContent = '正在测试连接 GitHub...';
    box.classList.remove('hidden');
    try {
      const res = await api('/api/github/test', {
        owner: $('gh-owner').value,
        repo: $('gh-repo').value,
        branch: $('gh-branch').value,
        token: $('gh-token').value || undefined
      });
      box.className = 'status-box ok';
      box.textContent = `连接成功（${res.private ? 'Private 仓库' : '⚠ Public 仓库'}），远端 ${res.remoteItemCount} 条记录 / ${res.remoteBlobCount} 个附件`;
    } catch (error) {
      box.className = 'status-box err';
      box.textContent = error.message;
    }
  });

  $('form-github-config').addEventListener('submit', async e => {
    e.preventDefault();
    try {
      const res = await api('/api/github/config', {
        owner: $('gh-owner').value,
        repo: $('gh-repo').value,
        branch: $('gh-branch').value,
        token: $('gh-token').value || undefined
      });
      state.status = res.status;
      $('gh-token').value = '';
      renderTopBar();
      showToast('GitHub 同步配置已加密保存（DPAPI）');
    } catch (error) {
      showToast(error.message, 'err');
    }
  });

  $('btn-gh-clear-token').addEventListener('click', async () => {
    if (!confirm('确定清除本机保存的 GitHub PAT 吗？')) return;
    try {
      const res = await api('/api/github/clear-token', {});
      state.status = res.status;
      renderTopBar();
      showToast('已清除本机缓存的 GitHub PAT');
    } catch (error) {
      showToast(error.message, 'err');
    }
  });

  $('btn-import-chrome').addEventListener('click', () => $('file-chrome-csv').click());
  $('file-chrome-csv').addEventListener('change', async e => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    const btn = $('btn-import-chrome');
    const box = $('chrome-import-result');
    btn.disabled = true;
    btn.textContent = '导入中...';
    box.className = 'status-box';
    box.textContent = `正在解析并加密导入 ${file.name}...`;
    box.classList.remove('hidden');
    try {
      const csvText = await file.text();
      const tag = $('import-chrome-tag').value.trim();
      const res = await api('/api/items/import-chrome', { csvText, tag });
      if (res.items) state.items = res.items;
      state.status = res.status;
      renderTopBar();
      renderItems();
      box.className = 'status-box ok';
      box.textContent = `导入完成：新增 ${res.imported} 条，跳过重复 ${res.skippedDuplicates} 条。请点击右上角“同步 GitHub”，并立即 Shift + Delete 彻底删除本地明文 CSV 文件。`;
      showToast(res.imported > 0 ? `成功导入 ${res.imported} 条 Chrome 密码` : '未发现新密码（已跳过全部重复项）');
    } catch (error) {
      if (error.name === 'AbortError') return;
      box.className = 'status-box err';
      box.textContent = error.message;
      showToast(error.message, 'err');
    } finally {
      btn.disabled = false;
      btn.textContent = '选择 CSV 并导入';
    }
  });

  $('form-auto-lock').addEventListener('submit', async e => {
    e.preventDefault();
    try {
      const res = await api('/api/settings/save', { autoLockMinutes: Number($('setting-autolock').value) });
      state.status = res.status;
      renderTopBar();
      showToast('自动锁定策略已更新');
    } catch (error) {
      showToast(error.message, 'err');
    }
  });

  $('form-change-password').addEventListener('submit', async e => {
    e.preventDefault();
    const next = $('cp-new').value;
    if (next !== $('cp-confirm').value) {
      showToast('两次输入的新主密码不一致', 'err');
      return;
    }
    try {
      const res = await api('/api/vault/password', {
        currentPassword: $('cp-current').value,
        newPassword: next,
        rotateDek: $('cp-rotate-dek').checked
      });
      state.status = res.status;
      $('cp-current').value = '';
      $('cp-new').value = '';
      $('cp-confirm').value = '';
      $('cp-rotate-dek').checked = false;
      renderTopBar();
      showToast(res.rotatedDek ? '已完成主密码更新与全量 DEK 轮换，请立即同步 GitHub' : '主密码已更新，请同步 GitHub');
    } catch (error) {
      showToast(error.message, 'err');
    }
  });
}

function openSettingsModal() {
  const gh = state.status?.github ?? {};
  $('gh-owner').value = gh.owner || '';
  $('gh-repo').value = gh.repo || '';
  $('gh-branch').value = gh.branch || 'main';
  $('gh-token').value = '';
  $('gh-test-result').classList.add('hidden');
  $('chrome-import-result').classList.add('hidden');
  $('setting-autolock').value = String(state.status?.autoLockMinutes ?? 10);
  $('modal-settings').classList.remove('hidden');
}
