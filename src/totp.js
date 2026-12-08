import { createHmac } from 'node:crypto';
import { KeyMError } from './input.js';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** 解析 Base32 密钥或 otpauth://totp/... URI。 */
export function parseTotpInput(raw) {
  const trimmed = String(raw ?? '').trim();
  if (!trimmed) return null;
  if (/^otpauth:\/\/totp\//i.test(trimmed)) {
    let url;
    try {
      url = new URL(trimmed);
    } catch {
      throw new KeyMError('otpauth URI 格式无效');
    }
    const secret = url.searchParams.get('secret') ?? '';
    const digits = Number(url.searchParams.get('digits') ?? 6);
    const period = Number(url.searchParams.get('period') ?? 30);
    const algorithm = (url.searchParams.get('algorithm') ?? 'SHA1').toUpperCase();
    return normalizeTotpConfig({ secret, digits, period, algorithm });
  }
  return normalizeTotpConfig({ secret: trimmed, digits: 6, period: 30, algorithm: 'SHA1' });
}

function normalizeTotpConfig({ secret, digits, period, algorithm }) {
  const cleanedSecret = String(secret).replace(/[\s-]+/g, '').toUpperCase().replace(/=+$/, '');
  if (!cleanedSecret || !/^[A-Z2-7]+$/.test(cleanedSecret)) {
    throw new KeyMError('TOTP 密钥须为有效的 Base32 字符串或 otpauth://totp/ 链接');
  }
  if (![6, 7, 8].includes(digits)) throw new KeyMError('TOTP 位数仅支持 6、7 或 8 位');
  if (!Number.isInteger(period) || period < 10 || period > 300) throw new KeyMError('TOTP 周期无效');
  const algMap = { SHA1: 'sha1', SHA256: 'sha256', SHA512: 'sha512' };
  if (!Object.hasOwn(algMap, algorithm)) throw new KeyMError('TOTP 算法仅支持 SHA1/SHA256/SHA512');
  return { secret: cleanedSecret, digits, period, algorithm: algMap[algorithm] };
}

export function decodeBase32(input) {
  let bits = 0;
  let value = 0;
  const output = [];
  for (const ch of input) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) throw new KeyMError('TOTP Base32 密钥包含非法字符');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(output);
}

/** 计算当前或指定时间点的 RFC 6238 TOTP 动态码。 */
export function generateTotp(raw, nowMs = Date.now()) {
  const config = parseTotpInput(raw);
  if (!config) return null;
  const key = decodeBase32(config.secret);
  const epochSeconds = Math.floor(nowMs / 1000);
  const counter = BigInt(Math.floor(epochSeconds / config.period));
  const counterBuffer = Buffer.alloc(8);
  counterBuffer.writeBigUInt64BE(counter, 0);
  const hmac = createHmac(config.algorithm, key).update(counterBuffer).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  const code = String(binary % 10 ** config.digits).padStart(config.digits, '0');
  const remainingSeconds = config.period - (epochSeconds % config.period);
  return { code, period: config.period, remainingSeconds };
}
