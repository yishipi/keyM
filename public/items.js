import { $, api, showToast, state } from './api.js';

let renderStatus = () => {};
const view = {
  filter: 'all', search: '', selectedId: null, draftType: null,
  draftFavorite: false, totpTimer: null, previewObjectUrl: null
};

const TYPE_LABELS = {
  password: '登录密码',
  ssh_key: 'SSH 密钥',
  recovery: '2FA 恢复',
  note: '安全笔记'
};

function filteredItems() {
  const keyword = view.search.trim().toLowerCase();
  return state.items.filter(item => {
    const inTrash = Boolean(item.deletedAt);
    if (view.filter === 'trash') {
      if (!inTrash) return false;
    } else {
      if (inTrash) return false;
      if (view.filter === 'favorite' && !item.favorite) return false;
      if (['password', 'ssh_key', 'recovery', 'note'].includes(view.filter) && item.type !== view.filter) return false;
    }
    if (!keyword) return true;
    const hay = [
      item.title,
      ...(item.tags ?? []),
      item.fields?.username,
      item.fields?.url,
      item.fields?.host,
      item.fields?.service,
      item.fields?.account
    ].filter(Boolean).join(' ').toLowerCase();
    return hay.includes(keyword);
  });
}

export function renderSidebar() {
  const active = state.items.filter(i => !i.deletedAt);
  const trash = state.items.filter(i => Boolean(i.deletedAt));
  $('cnt-all').textContent = String(active.length);
  $('cnt-favorite').textContent = String(active.filter(i => i.favorite).length);
  $('cnt-password').textContent = String(active.filter(i => i.type === 'password').length);
  $('cnt-ssh_key').textContent = String(active.filter(i => i.type === 'ssh_key').length);
  $('cnt-recovery').textContent = String(active.filter(i => i.type === 'recovery').length);
  $('cnt-note').textContent = String(active.filter(i => i.type === 'note').length);
  $('cnt-trash').textContent = String(trash.length);

  for (const btn of $('category-nav').querySelectorAll('.cat-btn')) {
    btn.classList.toggle('active', btn.dataset.filter === view.filter);
  }

  const listEl = $('item-list');
  listEl.replaceChildren();
  const rows = filteredItems();
  if (rows.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'muted small';
    empty.textContent = view.search ? '没有匹配的条目' : '当前分类暂无条目';
    listEl.appendChild(empty);
    return;
  }

  for (const item of rows) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `item-row${item.id === view.selectedId ? ' selected' : ''}`;
    btn.addEventListener('click', () => {
      view.selectedId = item.id;
      view.draftType = null;
      renderSidebar();
      renderDetail();
    });

    const top = document.createElement('div');
    top.className = 'item-row-top';
    const title = document.createElement('span');
    title.className = 'item-row-title';
    title.textContent = `${item.favorite ? '★ ' : ''}${item.title}`;
    const tag = document.createElement('span');
    tag.className = 'chip';
    tag.textContent = TYPE_LABELS[item.type] || item.type;
    top.append(title, tag);

    const sub = document.createElement('div');
    sub.className = 'item-row-sub';
    const attCount = (item.attachments ?? []).length;
    const subParts = [itemSubtitle(item)];
    if (attCount > 0) subParts.push(`${attCount} 个附件`);
    sub.textContent = subParts.filter(Boolean).join(' · ') || '—';

    btn.append(top, sub);
    listEl.appendChild(btn);
  }
}

function itemSubtitle(item) {
  if (item.type === 'password') return item.fields?.username || item.fields?.url || '';
  if (item.type === 'ssh_key') {
    const endpoint = [item.fields?.username, item.fields?.host].filter(Boolean).join('@');
    return item.fields?.alias ? `${item.fields.alias} (${endpoint || 'SSH'})` : endpoint;
  }
  if (item.type === 'recovery') return [item.fields?.service, item.fields?.account].filter(Boolean).join(' · ');
  return (item.fields?.content || '').slice(0, 48);
}

function currentItem() {
  return view.selectedId ? state.items.find(i => i.id === view.selectedId) ?? null : null;
}

function syncTypeFields(isDraft, type) {
  $('detail-type-badge').textContent = isDraft ? `新建 · ${TYPE_LABELS[type]}` : TYPE_LABELS[type];
  $('draft-type-picker').classList.toggle('hidden', !isDraft);
  $('btn-cancel-draft').classList.toggle('hidden', !isDraft);
  for (const btn of $('draft-type-picker').querySelectorAll('[data-draft-type]')) {
    const active = btn.dataset.draftType === type;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-pressed', String(active));
  }
  for (const t of Object.keys(TYPE_LABELS)) {
    $(`fields-${t}`).classList.toggle('hidden', t !== type);
  }
}

export function renderDetail() {
  clearTotpTimer();
  const item = currentItem();
  const type = item ? item.type : view.draftType;
  if (!type) {
    $('empty-detail').classList.remove('hidden');
    $('item-detail').classList.add('hidden');
    return;
  }

  $('empty-detail').classList.add('hidden');
  $('item-detail').classList.remove('hidden');
  syncTypeFields(!item, type);

  const inTrash = Boolean(item?.deletedAt);
  $('detail-trash-badge').classList.toggle('hidden', !inTrash);
  $('btn-trash-item').classList.toggle('hidden', !item || inTrash);
  $('btn-restore-item').classList.toggle('hidden', !item || !inTrash);
  $('btn-purge-item').classList.toggle('hidden', !item || !inTrash);

  view.draftFavorite = item ? Boolean(item.favorite) : false;
  $('btn-toggle-fav').textContent = view.draftFavorite ? '★ 已收藏' : '☆ 收藏';

  $('item-title').value = item?.title ?? '';
  $('item-tags').value = (item?.tags ?? []).join(', ');
  $('detail-updated-at').textContent = item ? `上次更新：${new Date(item.updatedAt).toLocaleString()}` : '保存后即可上传加密附件或导出 SSH';

  for (const button of document.querySelectorAll('[data-toggle-secret]')) setSecretVisibility(button, false);

  const f = item?.fields ?? {};
  $('pw-username').value = f.username ?? '';
  $('pw-url').value = f.url ?? '';
  $('pw-password').value = f.password ?? '';
  $('pw-totp').value = f.totpSecret ?? '';
  $('pw-notes').value = f.notes ?? '';

  $('ssh-alias').value = f.alias ?? '';
  $('ssh-host').value = f.host ?? '';
  $('ssh-username').value = f.username ?? '';
  $('ssh-port').value = f.port ?? '';
  $('ssh-type').value = f.keyType ?? '';
  $('ssh-private').value = f.privateKey ?? '';
  $('ssh-public').value = f.publicKey ?? '';
  $('ssh-passphrase').value = f.passphrase ?? '';
  $('ssh-notes').value = f.notes ?? '';

  $('rec-service').value = f.service ?? '';
  $('rec-account').value = f.account ?? '';
  $('rec-codes').value = f.recoveryCodes ?? '';
  $('rec-totp').value = f.totpSecret ?? '';
  $('rec-notes').value = f.notes ?? '';

  $('note-content').value = f.content ?? '';

  // TOTP 实时卡片
  const hasTotp = Boolean(item && (type === 'password' || type === 'recovery') && f.totpSecret);
  $('totp-box').classList.toggle('hidden', !hasTotp);
  if (hasTotp) startTotpLoop(item.id);

  // SSH 导出与 ~/.ssh/config 状态卡片
  const canExportSsh = Boolean(item && type === 'ssh_key' && f.privateKey);
  $('ssh-export-box').classList.toggle('hidden', !canExportSsh);
  if (canExportSsh) {
    const fallbackName = (f.alias || item.title).replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^_+|_+$/g, '') || 'id_keym';
    $('ssh-export-name').value = fallbackName.startsWith('id_') ? fallbackName : `id_${fallbackName}`;
    $('ssh-export-alias').value = f.alias || f.host || fallbackName;
    $('ssh-export-config').checked = Boolean(f.host);
    refreshSshConfigStatus(item.id);
  }

  // 附件卡片（条目保存后可用）
  $('attachments-box').classList.toggle('hidden', !item);
  if (item) renderAttachments(item);
}

function renderAttachments(item) {
  const container = $('attachments-list');
  container.replaceChildren();
  const list = item.attachments ?? [];
  if (list.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'muted small';
    empty.textContent = '暂无加密附件。可点击右上角上传本地 .pem / .ppk / 2FA 恢复文件 / 二维码图片。';
    container.appendChild(empty);
    return;
  }
  for (const att of list) {
    const row = document.createElement('div');
    row.className = 'attachment-row';

    const info = document.createElement('div');
    info.className = 'attachment-info';
    const name = document.createElement('span');
    name.className = 'attachment-name';
    name.textContent = att.filename;
    const meta = document.createElement('span');
    meta.className = 'muted small';
    meta.textContent = `${formatBytes(att.size)} · SHA256 ${att.sha256.slice(0, 10)}…`;
    info.append(name, meta);

    const actions = document.createElement('div');
    actions.className = 'action-row';

    if (canPreview(att)) {
      const btnPreview = document.createElement('button');
      btnPreview.type = 'button';
      btnPreview.className = 'btn btn-ghost';
      btnPreview.textContent = '预览';
      btnPreview.addEventListener('click', () => previewAttachment(item.id, att));
      actions.appendChild(btnPreview);
    }

    const btnDownload = document.createElement('button');
    btnDownload.type = 'button';
    btnDownload.className = 'btn btn-secondary';
    btnDownload.textContent = '解密下载';
    btnDownload.addEventListener('click', () => downloadAttachment(item.id, att));

    const btnDel = document.createElement('button');
    btnDel.type = 'button';
    btnDel.className = 'btn btn-danger-ghost';
    btnDel.textContent = '删除';
    btnDel.addEventListener('click', () => deleteAttachment(item.id, att));

    actions.append(btnDownload, btnDel);
    row.append(info, actions);
    container.appendChild(row);
  }
}

function canPreview(att) {
  if (/^image\/(png|jpeg|gif|webp)$/i.test(att.mimeType)) return true;
  if (/^text\//i.test(att.mimeType)) return true;
  return /\.(txt|json|pem|pub|ppk|key|md|csv|log|ini|cfg)$/i.test(att.filename);
}

function formatBytes(size) {
  if (size < 1024) return `${size} B`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`;
  return `${(size / (1024 * 1024)).toFixed(2)} MB`;
}

function base64ToUint8Array(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

async function arrayBufferToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

async function downloadAttachment(itemId, att) {
  try {
    const res = await api('/api/attachments/download', { itemId, blobId: att.id });
    const bytes = base64ToUint8Array(res.contentBase64);
    const blob = new Blob([bytes], { type: att.mimeType || 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = att.filename;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    showToast(`已解密下载 ${att.filename}`);
  } catch (error) {
    showToast(error.message, 'err');
  }
}

async function previewAttachment(itemId, att) {
  try {
    const res = await api('/api/attachments/download', { itemId, blobId: att.id });
    const bytes = base64ToUint8Array(res.contentBase64);
    const body = $('preview-body');
    body.replaceChildren();
    $('preview-title').textContent = `解密预览 · ${att.filename}`;
    if (view.previewObjectUrl) {
      URL.revokeObjectURL(view.previewObjectUrl);
      view.previewObjectUrl = null;
    }
    if (/^image\//i.test(att.mimeType)) {
      const blob = new Blob([bytes], { type: att.mimeType });
      view.previewObjectUrl = URL.createObjectURL(blob);
      const img = document.createElement('img');
      img.className = 'preview-image';
      img.src = view.previewObjectUrl;
      img.alt = att.filename;
      body.appendChild(img);
    } else {
      const pre = document.createElement('pre');
      pre.className = 'preview-text';
      pre.textContent = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
      body.appendChild(pre);
    }
    $('modal-preview').classList.remove('hidden');
  } catch (error) {
    showToast(error.message, 'err');
  }
}

async function deleteAttachment(itemId, att) {
  if (!confirm(`确定删除加密附件「${att.filename}」吗？删除后需同步 GitHub 生效。`)) return;
  try {
    const res = await api('/api/attachments/delete', { itemId, blobId: att.id });
    upsertLocalItem(res.item);
    state.status = res.status;
    renderStatus();
    renderSidebar();
    renderDetail();
    showToast('附件已删除');
  } catch (error) {
    showToast(error.message, 'err');
  }
}

async function refreshSshConfigStatus(itemId) {
  const box = $('ssh-config-status');
  const copyBtn = $('btn-ssh-copy-cmd');
  const removeBtn = $('btn-ssh-remove-config');
  box.classList.add('hidden');
  copyBtn.classList.add('hidden');
  removeBtn.classList.add('hidden');
  try {
    const res = await api('/api/ssh/config/status', { itemId });
    if (view.selectedId !== itemId) return;
    if (res.configured && res.hostAlias) {
      copyBtn.dataset.alias = res.hostAlias;
      copyBtn.textContent = `复制 ssh ${res.hostAlias}`;
      copyBtn.classList.remove('hidden');
      removeBtn.classList.remove('hidden');
      box.className = 'status-box ok mono';
      box.textContent = `已写入 ${res.configPath}\n${res.block}`;
      box.classList.remove('hidden');
    }
  } catch { /* ignore */ }
}

let totpRequest = 0;

function clearTotpTimer() {
  totpRequest++;
  clearInterval(view.totpTimer);
  view.totpTimer = null;
  $("totp-code").textContent = "------";
  $("totp-timer").textContent = "";
}

/** Keeps a single countdown for the selected record. */
function startTotpLoop(itemId) {
  const request = ++totpRequest;
  let expires = 0;
  let busy = false;
  const update = async () => {
    if (request !== totpRequest || busy) return;
    if (Date.now() >= expires) {
      busy = true;
      try {
        const result = await api("/api/totp/code", { itemId });
        if (request !== totpRequest) return;
        $("totp-code").textContent = result.code;
        expires = Date.now() + result.remainingSeconds * 1000;
      } catch {
        if (request === totpRequest) clearTotpTimer();
        return;
      } finally {
        busy = false;
      }
    }
    $("totp-timer").textContent = Math.max(0, Math.ceil((expires - Date.now()) / 1000)) + "s";
  };
  view.totpTimer = setInterval(update, 1000);
  void update();
}

function upsertLocalItem(item) {
  const idx = state.items.findIndex(i => i.id === item.id);
  if (idx >= 0) state.items[idx] = item;
  else state.items.unshift(item);
}

function collectFieldsForType(type) {
  if (type === 'password') {
    return {
      username: $('pw-username').value,
      url: $('pw-url').value,
      password: $('pw-password').value,
      totpSecret: $('pw-totp').value,
      notes: $('pw-notes').value
    };
  }
  if (type === 'ssh_key') {
    return {
      alias: $('ssh-alias').value,
      host: $('ssh-host').value,
      username: $('ssh-username').value,
      port: $('ssh-port').value,
      keyType: $('ssh-type').value,
      privateKey: $('ssh-private').value,
      publicKey: $('ssh-public').value,
      passphrase: $('ssh-passphrase').value,
      notes: $('ssh-notes').value
    };
  }
  if (type === 'recovery') {
    return {
      service: $('rec-service').value,
      account: $('rec-account').value,
      recoveryCodes: $('rec-codes').value,
      totpSecret: $('rec-totp').value,
      notes: $('rec-notes').value
    };
  }
  return { content: $('note-content').value };
}

function setSecretVisibility(button, visible) {
  $(button.dataset.toggleSecret).type = visible ? 'text' : 'password';
  button.textContent = visible ? '隐藏' : '显示';
}

async function copyText(value, label = '内容') {
  if (!value) {
    showToast(`${label}为空`, 'err');
    return;
  }
  try {
    await navigator.clipboard.writeText(value);
    showToast(`已复制${label}`);
  } catch {
    showToast('浏览器拒绝写入剪贴板，请手动复制', 'err');
  }
}

/** Clears all record inputs, rendered secrets and the decrypted attachment preview. */
export function resetItemsView() {
  clearTotpTimer();
  closePreview();
  $("form-item").reset();
  $("item-list").replaceChildren();
  $("attachments-list").replaceChildren();
  $("ssh-config-status").textContent = "";
  state.items = [];
  view.search = '';
  $('search-input').value = '';
  view.selectedId = null;
  view.draftType = null;
}

function closePreview() {
  $("modal-preview").classList.add("hidden");
  $("preview-body").replaceChildren();
  $("preview-title").textContent = "文件预览";
  if (view.previewObjectUrl) URL.revokeObjectURL(view.previewObjectUrl);
  view.previewObjectUrl = null;
}

/** Binds the record, attachment, SSH export and search controls. */
export function bindItemEvents(onStatus) {
  renderStatus = onStatus;
  $("btn-close-preview").addEventListener("click", closePreview);
  // 侧边栏搜索与分类
  $('search-input').addEventListener('input', e => {
    view.search = e.target.value;
    renderSidebar();
  });

  $('category-nav').addEventListener('click', e => {
    const btn = e.target.closest('.cat-btn');
    if (!btn) return;
    view.filter = btn.dataset.filter;
    renderSidebar();
  });

  $('btn-new-item').addEventListener('click', () => {
    const defaultType = ['password', 'ssh_key', 'recovery', 'note'].includes(view.filter) ? view.filter : 'password';
    view.selectedId = null;
    view.draftType = defaultType;
    $('ssh-export-name').value = '';
    renderSidebar();
    renderDetail();
    $('item-title').focus();
  });

  for (const card of document.querySelectorAll('[data-quick-type]')) {
    card.addEventListener('click', () => {
      view.selectedId = null;
      view.draftType = card.dataset.quickType;
      $('ssh-export-name').value = '';
      renderSidebar();
      renderDetail();
      $('item-title').focus();
    });
  }

  // 详情页交互
  $('draft-type-picker').addEventListener('click', e => {
    const btn = e.target.closest('[data-draft-type]');
    if (!btn || currentItem()) return;
    const nextType = btn.dataset.draftType;
    if (!Object.hasOwn(TYPE_LABELS, nextType) || nextType === view.draftType) return;
    view.draftType = nextType;
    syncTypeFields(true, nextType);
  });

  $('btn-cancel-draft').addEventListener('click', () => {
    if (currentItem()) return;
    view.draftType = null;
    $('form-item').reset();
    renderSidebar();
    renderDetail();
  });

  $('btn-toggle-fav').addEventListener('click', () => {
    view.draftFavorite = !view.draftFavorite;
    $('btn-toggle-fav').textContent = view.draftFavorite ? '★ 已收藏' : '☆ 收藏';
  });

  $('form-item').addEventListener('submit', async e => {
    e.preventDefault();
    const item = currentItem();
    const type = item ? item.type : view.draftType;
    const tags = $('item-tags').value.split(/[,，]/).map(s => s.trim()).filter(Boolean);
    try {
      const res = await api('/api/items/save', {
        id: item?.id,
        type,
        title: $('item-title').value,
        tags,
        favorite: view.draftFavorite,
        fields: collectFieldsForType(type)
      });
      upsertLocalItem(res.item);
      view.selectedId = res.item.id;
      view.draftType = null;
      state.status = res.status;
      renderStatus();
      renderSidebar();
      renderDetail();
      showToast('条目已加密保存（点击右上角“同步 GitHub”上传密文）');
    } catch (error) {
      showToast(error.message, 'err');
    }
  });

  $('btn-trash-item').addEventListener('click', async () => {
    const item = currentItem();
    if (!item) return;
    try {
      const res = await api('/api/items/delete', { id: item.id, deleted: true });
      upsertLocalItem(res.item);
      state.status = res.status;
      renderStatus();
      renderSidebar();
      renderDetail();
      showToast('已移入回收站');
    } catch (error) {
      showToast(error.message, 'err');
    }
  });

  $('btn-restore-item').addEventListener('click', async () => {
    const item = currentItem();
    if (!item) return;
    try {
      const res = await api('/api/items/delete', { id: item.id, deleted: false });
      upsertLocalItem(res.item);
      state.status = res.status;
      renderStatus();
      renderSidebar();
      renderDetail();
      showToast('已从回收站恢复');
    } catch (error) {
      showToast(error.message, 'err');
    }
  });

  $('btn-purge-item').addEventListener('click', async () => {
    const item = currentItem();
    if (!item) return;
    if (!confirm(`确定彻底删除「${item.title}」及其全部加密附件吗？同步将清理远端当前版本，GitHub 历史仍保有旧密文。`)) return;
    try {
      const res = await api('/api/items/purge', { id: item.id });
      state.items = state.items.filter(i => i.id !== item.id);
      view.selectedId = null;
      state.status = res.status;
      renderStatus();
      renderSidebar();
      renderDetail();
      showToast('已彻底删除本地密文，同步后将清理远端副本');
    } catch (error) {
      showToast(error.message, 'err');
    }
  });

  // 密码生成 / 显示隐藏 / 复制
  $('btn-gen-item-pw').addEventListener('click', async () => {
    try {
      const res = await api('/api/password/generate', { mode: 'random', length: 24, symbols: true });
      $('pw-password').value = res.password;
      setSecretVisibility(document.querySelector('[data-toggle-secret="pw-password"]'), true);
      showToast('已生成 24 位高熵密码');
    } catch (error) {
      showToast(error.message, 'err');
    }
  });

  for (const btn of document.querySelectorAll('[data-toggle-secret]')) {
    btn.addEventListener('click', () => {
      setSecretVisibility(btn, $(btn.dataset.toggleSecret).type === 'password');
    });
  }

  for (const btn of document.querySelectorAll('[data-copy-target]')) {
    btn.addEventListener('click', () => copyText($(btn.dataset.copyTarget).value));
  }

  $('btn-copy-totp').addEventListener('click', () => {
    copyText($('totp-code').textContent.replace(/\s+/g, ''), 'TOTP 验证码');
  });

  // 从本地文件读取 SSH 私钥或恢复码文本
  $('btn-load-ssh-file').addEventListener('click', () => $('file-ssh-loader').click());
  $('file-ssh-loader').addEventListener('change', async e => {
    const file = e.target.files?.[0];
    if (!file) return;
    $('ssh-private').value = await file.text();
    if (!$('item-title').value) $('item-title').value = file.name;
    e.target.value = '';
    showToast(`已读取 ${file.name} 到私钥框（记得点击保存）`);
  });

  $('btn-load-recovery-file').addEventListener('click', () => $('file-recovery-loader').click());
  $('file-recovery-loader').addEventListener('change', async e => {
    const file = e.target.files?.[0];
    if (!file) return;
    $('rec-codes').value = await file.text();
    e.target.value = '';
    showToast(`已读取 ${file.name} 到恢复码框（记得点击保存）`);
  });

  // 导出 SSH 到 ~/.ssh/ 并自动维护 ~/.ssh/config
  $('btn-ssh-export').addEventListener('click', async () => {
    const item = currentItem();
    if (!item) return;
    try {
      const configureSshConfig = $('ssh-export-config').checked;
      const res = await api('/api/ssh/export', {
        itemId: item.id,
        filename: $('ssh-export-name').value,
        overwrite: $('ssh-export-overwrite').checked,
        configureSshConfig,
        hostAlias: $('ssh-export-alias').value,
        hostName: $('ssh-host').value,
        user: $('ssh-username').value,
        port: $('ssh-port').value
      });
      if (res.sshConfig) {
        showToast(`已导出私钥并写入 ~/.ssh/config，可直接执行：ssh ${res.sshConfig.hostAlias}`);
        await refreshSshConfigStatus(item.id);
      } else {
        showToast(`已安全导出私钥至 ${res.privatePath}`);
      }
    } catch (error) {
      showToast(error.message, 'err');
    }
  });

  $('btn-ssh-copy-cmd').addEventListener('click', () => {
    const alias = $('btn-ssh-copy-cmd').dataset.alias || $('ssh-export-alias').value;
    copyText(`ssh ${alias}`, 'ssh 命令');
  });

  $('btn-ssh-remove-config').addEventListener('click', async () => {
    const item = currentItem();
    if (!item) return;
    try {
      const res = await api('/api/ssh/config/remove', { itemId: item.id });
      showToast(res.removed ? '已从 ~/.ssh/config 移除该托管配置' : '~/.ssh/config 中未找到该托管块');
      await refreshSshConfigStatus(item.id);
    } catch (error) {
      showToast(error.message, 'err');
    }
  });

  // 上传加密附件
  $('btn-upload-attachment').addEventListener('click', () => $('file-attachment-input').click());
  $('file-attachment-input').addEventListener('change', async e => {
    const item = currentItem();
    if (!item) return;
    const files = [...(e.target.files ?? [])];
    e.target.value = '';
    for (const file of files) {
      try {
        const contentBase64 = await arrayBufferToBase64(await file.arrayBuffer());
        const res = await api('/api/attachments/upload', {
          itemId: item.id,
          filename: file.name,
          mimeType: file.type || 'application/octet-stream',
          contentBase64
        });
        upsertLocalItem(res.item);
        state.status = res.status;
        renderStatus();
        renderSidebar();
        renderDetail();
        showToast(`已加密保存附件：${file.name}`);
      } catch (error) {
        showToast(`上传 ${file.name} 失败：${error.message}`, 'err');
      }
    }
  });
}
