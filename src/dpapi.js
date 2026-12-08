import { spawn } from 'node:child_process';
import { KeyMError } from './input.js';

const ENTROPY_B64 = Buffer.from('KeyM-GitHub-PAT-DPAPI-v1', 'utf8').toString('base64');

/**
 * 使用 Windows DPAPI (CurrentUser) 加密本地缓存的 GitHub PAT。
 * 仅用于保护本机配置文件中的访问令牌，不影响跨电脑解密 GitHub 密文。
 * 明文通过 stdin 传入 PowerShell，绝不出现在进程命令行参数中。
 */
export async function protectLocalSecret(plaintext) {
  if (!plaintext) return { value: '', mode: 'none' };
  if (process.platform !== 'win32') {
    throw new KeyMError('当前仅支持在 Windows 上通过 DPAPI 缓存 PAT', { status: 501, code: 'unsupported_platform' });
  }
  const script = `
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
$plain = [Console]::In.ReadToEnd()
$bytes = [System.Text.Encoding]::UTF8.GetBytes($plain)
$entropy = [Convert]::FromBase64String('${ENTROPY_B64}')
$protected = [System.Security.Cryptography.ProtectedData]::Protect($bytes, $entropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
[Console]::Out.Write([Convert]::ToBase64String($protected))
`;
  const protectedB64 = await runPowerShell(script, plaintext);
  return { value: protectedB64.trim(), mode: 'dpapi-current-user' };
}

/** 解密由本机 Windows DPAPI 保护的 GitHub PAT。 */
export async function unprotectLocalSecret(protectedB64, mode) {
  if (!protectedB64 || mode === 'none') return '';
  if (mode !== 'dpapi-current-user') {
    throw new KeyMError('不支持的本地令牌保护模式', { code: 'unsupported_dpapi' });
  }
  if (process.platform !== 'win32') {
    throw new KeyMError('无法在非 Windows 环境解密 DPAPI 缓存令牌', { status: 501, code: 'unsupported_platform' });
  }
  const script = `
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
$b64 = ([Console]::In.ReadToEnd()).Trim()
$protected = [Convert]::FromBase64String($b64)
$entropy = [Convert]::FromBase64String('${ENTROPY_B64}')
$bytes = [System.Security.Cryptography.ProtectedData]::Unprotect($protected, $entropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
[Console]::Out.Write([System.Text.Encoding]::UTF8.GetString($bytes))
`;
  try {
    return await runPowerShell(script, protectedB64);
  } catch {
    throw new KeyMError('无法解封本机缓存的 GitHub PAT（可能是更换了系统用户或电脑），请在同步设置中重新填入 PAT', {
      status: 400,
      code: 'dpapi_unprotect_failed'
    });
  }
}

function runPowerShell(script, stdinText) {
  return new Promise((resolve, reject) => {
    const encoded = Buffer.from(script, 'utf16le').toString('base64');
    const child = spawn('powershell.exe', [
      '-NoProfile',
      '-NonInteractive',
      '-ExecutionPolicy', 'Bypass',
      '-EncodedCommand', encoded
    ], { windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });

    const out = [];
    const err = [];
    child.stdout.on('data', chunk => out.push(chunk));
    child.stderr.on('data', chunk => err.push(chunk));
    child.on('error', reject);
    child.on('close', code => {
      if (code === 0) resolve(Buffer.concat(out).toString('utf8'));
      else reject(new Error(Buffer.concat(err).toString('utf8').trim() || `PowerShell exited with ${code}`));
    });
    child.stdin.end(stdinText, 'utf8');
  });
}
