import { KeyMError, text } from './input.js';
import { PASSWORD_FIELD_LIMITS } from './vault-records.js';

export const MAX_CHROME_CSV_BYTES = 4 * 1024 * 1024;
export const MAX_CHROME_CSV_ROWS = 5000;
// A JSON string can encode an input byte as a six-byte escape. Budget separately for the envelope.
export const MAX_CHROME_CSV_REQUEST_BYTES = MAX_CHROME_CSV_BYTES * 6 + 1024;

const CREDENTIAL_LABELS = {
  url: '网址', username: '用户名', password: '密码', notes: '备注'
};

/** Parses CSV fields with strict quote boundaries and tracks physical line numbers. */
function* readCsvRows(input) {
  let cells = [];
  let field = '';
  let state = 'start';
  let line = 1;
  let rowStart = 1;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    const lineBreak = getLineBreak(ch, input[i + 1]);
    if (state === 'quoted') {
      if (ch === '"' && input[i + 1] === '"') {
        field += '"';
        i++;
      } else if (ch === '"') {
        state = 'closed';
      } else if (lineBreak) {
        field += lineBreak;
        i += lineBreak.length - 1;
        line++;
      } else {
        field += ch;
      }
    } else if (ch === ',') {
      cells.push(field);
      field = '';
      state = 'start';
    } else if (lineBreak) {
      cells.push(field);
      yield { line: rowStart, cells };
      cells = [];
      field = '';
      state = 'start';
      i += lineBreak.length - 1;
      rowStart = ++line;
    } else if (state === 'closed') {
      throw csvFormatError(line, '结束引号后应为逗号或换行');
    } else if (ch === '"') {
      if (state !== 'start') throw csvFormatError(line, '未加引号的字段中存在双引号');
      state = 'quoted';
    } else {
      field += ch;
      state = 'plain';
    }
  }

  if (state === 'quoted') throw csvFormatError(rowStart, '存在未闭合的双引号');
  if (state !== 'start' || cells.length) {
    cells.push(field);
    yield { line: rowStart, cells };
  }
}

function getLineBreak(ch, next) {
  if (ch === '\r' && next === '\n') return '\r\n';
  if (ch === '\r' || ch === '\n') return ch;
  return '';
}

function csvFormatError(line, message) {
  return new KeyMError('CSV 第 ' + line + ' 行格式无效：' + message, { code: 'invalid_csv' });
}

/** Parses CSV into field arrays for callers that do not need source line numbers. */
export function parseCsv(rawText) {
  const input = csvContent(rawText);
  return [...readCsvRows(input)].map(row => row.cells);
}

function csvContent(rawText) {
  if (typeof rawText !== 'string') throw new KeyMError('CSV 文件内容格式无效');
  if (Buffer.byteLength(rawText, 'utf8') > MAX_CHROME_CSV_BYTES) {
    throw new KeyMError('CSV 文件不能超过 4 MiB', { status: 413, code: 'csv_too_large' });
  }
  const input = rawText.replace(/^\uFEFF/, '');
  if (!input.trim()) throw new KeyMError('CSV 文件内容为空');
  return input;
}

/** Validates browser-exported records without changing their credential values. */
export function parseChromePasswordsCsv(csvText, { tag = 'Chrome' } = {}) {
  const cleanTag = text(tag, '导入标签', { optional: true, max: 40 });
  const rows = readCsvRows(csvContent(csvText));
  const headers = rows.next().value.cells.map(name => name.trim().toLowerCase());
  const columns = getColumns(headers);
  const records = [];
  const issues = [];
  let skippedEmpty = 0;
  let totalRows = 0;

  for (const { line, cells } of rows) {
    totalRows++;
    if (totalRows > MAX_CHROME_CSV_ROWS) {
      throw new KeyMError('单次最多导入 ' + MAX_CHROME_CSV_ROWS + ' 条记录', { code: 'csv_too_many_rows' });
    }
    if (cells.every(cell => cell === '')) {
      skippedEmpty++;
      continue;
    }

    const fields = {
      url: cells[columns.url] ?? '',
      username: cells[columns.username] ?? '',
      password: cells[columns.password] ?? '',
      notes: cells[columns.notes] ?? '',
      totpSecret: ''
    };
    const problem = cells.length === headers.length
      ? getFieldProblem(fields)
      : '列数与表头不一致（应为 ' + headers.length + ' 列，实际为 ' + cells.length + ' 列）';
    if (problem) {
      issues.push({ line, code: 'invalid_row', reason: problem });
      continue;
    }

    records.push({
      line, type: 'password', title: deriveTitle(cells[columns.name], fields.url),
      tags: cleanTag ? [cleanTag] : [], favorite: false, fields
    });
  }
  return { records, issues, skippedEmpty, totalRows };
}

function getColumns(headers) {
  const names = headers.filter(Boolean);
  if (new Set(names).size !== names.length || (names.includes('note') && names.includes('notes'))) {
    throw new KeyMError('CSV 表头包含重复列或两个备注列');
  }
  const columns = {
    name: headers.indexOf('name'), url: headers.indexOf('url'), username: headers.indexOf('username'),
    password: headers.indexOf('password'), notes: headers.indexOf(names.includes('note') ? 'note' : 'notes')
  };
  if ([columns.url, columns.username, columns.password].includes(-1)) {
    throw new KeyMError('不是有效的 Chrome / Edge 密码 CSV（表头需包含 url、username、password 列）');
  }
  return columns;
}

function getFieldProblem(fields) {
  if (!fields.url.trim()) return '网址为空';
  if (fields.password === '') return '密码为空';
  for (const [field, label] of Object.entries(CREDENTIAL_LABELS)) {
    const limit = PASSWORD_FIELD_LIMITS[field];
    if (fields[field].length > limit) return label + '超过 ' + limit + ' 个字符';
    if (field !== 'notes' && /[\r\n]/.test(fields[field])) return label + '包含换行，无法在条目中原样显示';
  }
  return null;
}

function deriveTitle(name, url) {
  if (name?.trim()) return name.trim().slice(0, 160);
  try {
    const host = new URL(url).hostname;
    if (host) return host.slice(0, 160);
  } catch { /* The imported URL is still kept verbatim. */ }
  return url.trim().slice(0, 160);
}

/** Builds the duplicate key from the exact stored credential tuple. */
export function passwordFingerprint(fields) {
  return JSON.stringify([fields?.url ?? '', fields?.username ?? '', fields?.password ?? '']);
}
