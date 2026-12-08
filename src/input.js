/** KeyM 统一业务错误类型，带 HTTP 状态码和语义化错误码。 */
export class KeyMError extends Error {
  constructor(message, { status = 400, code = 'invalid_input' } = {}) {
    super(message);
    this.name = 'KeyMError';
    this.status = status;
    this.code = code;
  }
}

export function record(value, label = '请求体') {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new KeyMError(`${label}须为 JSON 对象`);
  }
  return value;
}

export function text(value, label, { optional = false, max = 4000, trim = true } = {}) {
  if (value == null || value === '') {
    if (optional) return '';
    throw new KeyMError(`请填写${label}`);
  }
  if (typeof value !== 'string') throw new KeyMError(`${label}格式无效`);
  const normalized = trim ? value.trim() : value;
  if (!normalized) {
    if (optional) return '';
    throw new KeyMError(`请填写${label}`);
  }
  if (normalized.length > max) {
    throw new KeyMError(`${label}长度不能超过 ${max} 个字符`);
  }
  return normalized;
}

export function integer(value, label, min, max) {
  const num = typeof value === 'string' && /^-?\d+$/.test(value.trim()) ? Number(value.trim()) : value;
  if (typeof num !== 'number' || !Number.isInteger(num) || num < min || num > max) {
    throw new KeyMError(`${label}须为 ${min} 到 ${max} 之间的整数`);
  }
  return num;
}

export function stringList(value, label, { maxItems = 30, maxLength = 40 } = {}) {
  if (value == null) return [];
  if (!Array.isArray(value)) throw new KeyMError(`${label}须为列表`);
  const unique = [];
  const seen = new Set();
  for (const entry of value) {
    if (typeof entry !== 'string') throw new KeyMError(`${label}包含无效项`);
    const cleaned = entry.trim();
    if (!cleaned) continue;
    if (cleaned.length > maxLength) throw new KeyMError(`${label}单条不能超过 ${maxLength} 个字符`);
    const key = cleaned.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      unique.push(cleaned);
    }
    if (unique.length > maxItems) throw new KeyMError(`${label}不能超过 ${maxItems} 项`);
  }
  return unique;
}

export function mustFind(value, label) {
  if (value == null) throw new KeyMError(`未找到${label}`, { status: 404, code: 'not_found' });
  return value;
}

export function assertUuid(value, label = '标识') {
  const cleaned = text(value, label, { max: 64 });
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(cleaned)) {
    throw new KeyMError(`${label}格式无效`);
  }
  return cleaned.toLowerCase();
}
