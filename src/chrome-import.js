import { KeyMError, text } from './input.js';

export const MAX_CHROME_CSV_BYTES = 4 * 1024 * 1024; // 4 MiB
export const MAX_CHROME_CSV_ROWS = 5000;

/**
 * 零依赖 RFC 4180 CSV 解析器，支持 UTF-8 BOM、引号内逗号、转义双引号和跨行字段。
 */
export function parseCsv(rawText) {
  const input = String(rawText ?? '').replace(/^\uFEFF/, '');
  if (!input.trim()) throw new KeyMError('CSV 文件内容为空');

  const rows = [];
  let row = [];
  let field = '';
  let inQuotes = false;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (inQuotes) {
      if (ch === '"') {
        if (input[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }

    if (ch === '"') {
      if (field.length === 0) {
        inQuotes = true;
      } else {
        field += ch;
      }
    } else if (ch === ',') {
      row.push(field);
      field = '';
    } else if (ch === '\r' || ch === '\n') {
      if (ch === '\r' && input[i + 1] === '\n') i++;
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
    } else {
      field += ch;
    }
  }

  if (inQuotes) throw new KeyMError('CSV 格式无效：存在未闭合的双引号');
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows;
}

/**
 * 解析 Chrome / Edge 导出的密码 CSV（name,url,username,password,note），
 * 输出可直接交给 buildItem('password') 的规范条目数组。
 */
export function parseChromePasswordsCsv(csvText, { tag = 'Chrome' } = {}) {
  const raw = text(csvText, 'CSV 文件内容', { max: MAX_CHROME_CSV_BYTES, trim: false });
  const cleanTag = text(tag, '导入标签', { optional: true, max: 40 });
  const rows = parseCsv(raw);
  if (rows.length < 2) throw new KeyMError('CSV 中未找到可导入的密码记录');

  const headers = rows[0].map(h => h.trim().toLowerCase());
  const col = name => headers.indexOf(name);
  const idxName = col('name');
  const idxUrl = col('url');
  const idxUser = col('username');
  const idxPass = col('password');
  const idxNote = col('note') !== -1 ? col('note') : col('notes');

  if (idxUrl === -1 || idxUser === -1 || idxPass === -1) {
    throw new KeyMError('不是有效的 Chrome / Edge 密码 CSV（表头需包含 url、username、password 列）');
  }

  const dataRows = rows.slice(1);
  if (dataRows.length > MAX_CHROME_CSV_ROWS) {
    throw new KeyMError(`单次最多导入 ${MAX_CHROME_CSV_ROWS} 条记录`);
  }

  const records = [];
  let skippedEmpty = 0;

  for (const cells of dataRows) {
    const name = (idxName >= 0 ? cells[idxName] ?? '' : '').trim();
    const url = (cells[idxUrl] ?? '').trim();
    const username = (cells[idxUser] ?? '').trim();
    const password = cells[idxPass] ?? '';
    const notes = idxNote >= 0 ? (cells[idxNote] ?? '') : '';

    if (!name && !url && !username && !password) {
      skippedEmpty++;
      continue;
    }

    const title = deriveTitle(name, url, username);
    records.push({
      type: 'password',
      title,
      tags: cleanTag ? [cleanTag] : [],
      favorite: false,
      fields: {
        username: username.slice(0, 300),
        password: password.slice(0, 2000),
        url: url.slice(0, 1000),
        totpSecret: '',
        notes: notes.slice(0, 20_000)
      }
    });
  }

  return { records, skippedEmpty, totalRows: dataRows.length };
}

/** 生成用于密码导入判重的指纹键（按 url + username + password）。 */
export function passwordFingerprint(fields) {
  const url = String(fields?.url ?? '').trim();
  const username = String(fields?.username ?? '').trim();
  const password = String(fields?.password ?? '');
  return `${url}\0${username}\0${password}`;
}

function deriveTitle(name, url, username) {
  if (name) return name.slice(0, 160);
  if (url) {
    try {
      const host = new URL(url).hostname;
      if (host) return host.slice(0, 160);
    } catch { /* fallback below */ }
    return url.slice(0, 160);
  }
  if (username) return username.slice(0, 160);
  return '未命名密码';
}
