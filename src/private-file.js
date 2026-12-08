import { randomUUID } from 'node:crypto';
import { link, rename, rm, writeFile } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import { KeyMError } from './input.js';

const OWNER_ACL = [
  "$ErrorActionPreference = 'Stop'",
  "[Console]::InputEncoding = [System.Text.Encoding]::UTF8",
  "$path = [Console]::In.ReadToEnd()",
  "$owner = [System.Security.Principal.WindowsIdentity]::GetCurrent().User",
  "$acl = [System.Security.AccessControl.FileSecurity]::new()",
  "$acl.SetOwner($owner)",
  "$acl.SetAccessRuleProtection($true, $false)",
  "$rule = [System.Security.AccessControl.FileSystemAccessRule]::new($owner, 'FullControl', 'Allow')",
  "$acl.AddAccessRule($rule)",
  "[System.IO.File]::SetAccessControl($path, $acl)",
  "$actual = [System.IO.File]::GetAccessControl($path)",
  "$rules = $actual.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])",
  "if (-not $actual.AreAccessRulesProtected -or $rules.Count -ne 1 -or $rules[0].IdentityReference.Value -ne $owner.Value) {",
  "  throw 'Private key ACL verification failed'",
  "}"
].join('\n');

function secureWindowsAcl(path) {
  const cmd = Buffer.from(OWNER_ACL, 'utf16le').toString('base64');
  return new Promise((resolve, reject) => {
    const child = spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand', cmd], {
      windowsHide: true, stdio: ['pipe', 'ignore', 'ignore']
    });
    const failure = () => reject(new KeyMError('无法设置或验证私钥访问权限，私钥未导出', { status: 500, code: 'ssh_acl_failed' }));
    child.on('error', failure);
    child.on('close', code => { if (code === 0) resolve(); else failure(); });
    child.stdin.on('error', failure);
    child.stdin.end(path, 'utf8');
  });
}

/** Places private material on disk only after an owner-only staging file exists. */
export async function writePrivateKey(path, contents, overwrite) {
  const stage = path + '.keym-' + randomUUID();
  try {
    await writeFile(stage, '', { mode: 0o600, flag: 'wx' });
    if (process.platform === 'win32') await secureWindowsAcl(stage);
    await writeFile(stage, contents, { encoding: 'utf8', flush: true });
    if (overwrite) await rename(stage, path);
    else await link(stage, path);
  } catch (error) {
    if (error.code === 'EEXIST') throw new KeyMError('同名私钥已存在，请确认是否覆盖', { status: 409, code: 'file_exists' });
    throw error;
  } finally {
    await rm(stage, { force: true });
  }
}
