# KeyM · 个人加密密钥管理器

零第三方加密依赖的本地加密密钥保险库，通过 GitHub REST API（Fine-grained PAT）将密文同步到你的 GitHub Private 仓库，提供 Windows 系统托盘版 `KeyM.exe` 和跨平台应急解密脚本 `recover.mjs`。

## 核心安全设计

- **强加密零依赖**：完全基于 Node.js 24 原生 `node:crypto`（`Argon2id` 64 MiB / 4 passes + `AES-256-GCM` + AAD 绑定），无任何第三方 npm 包。
- **双层密钥封装（KEK / DEK）**：随机 256-bit DEK 加密每条记录与附件；主密码派生的 KEK 封装 DEK 存入 `vault.meta.json`。支持快速修改主密码，也支持应急全量轮换 DEK。
- **元数据隐身与低冲突同步**：
  - `vault.meta.json`：格式版本、KDF 参数、Salt、加密后的 DEK；
  - `items/<uuid>.enc`：每条记录一个随机 UUID 密文，不暴露网站名或用途；
  - `blobs/<uuid>.enc`：每个加密附件（`.pem`/`.ppk`/2FA 恢复文件/二维码截图）独立密文存储；
  - 双向同步先验证远端密文，再合并条目与附件。条目冲突时保留远端版本及本地冲突副本，完整快照通过一次 Git 提交发布。
- **仅本机可达 + 自动锁定**：仅监听 `127.0.0.1`，严格 CSP，一次性授权链接；支持闲置自动锁定、Windows 锁屏（`Win + L`）自动锁定、托盘一键锁定，锁定即清零内存 DEK。
- **SSH 私钥导出与 `~/.ssh/config` 自动维护**：导出私钥到 `~/.ssh/` 时自动收紧 Windows `icacls` 权限，并可一键向 `~/.ssh/config` 幂等写入/更新受管 `Host` 块（自动带 `IdentitiesOnly yes`，保留手写配置并防别名冲突），供 `ssh`、`git`、VS Code Remote-SSH 等软件直接调用。
- **Chrome / Edge 密码 CSV 批量导入**：在「同步与安全设置」中支持导入浏览器导出的标准密码 CSV，支持 UTF-8 CSV（最多 4 MiB、5,000 行），按原始网址、用户名和密码去重。有效的新条目在同一事务中加密写入，无效记录或备注冲突会显示行号和原因。
- **换新电脑恢复**：DPAPI 仅保护缓存在本机的 GitHub PAT。换电脑后使用新 PAT 和原主密码，验证完整的远端快照后再写入本机保险库。

## 快速开始

### 1. 直接使用 Windows 托盘版（推荐）

打包生成独立可运行的托盘程序（需 Windows x64 Node.js 24.7.0 或更高的 24.x 版本与 .NET 10 SDK）：

```powershell
powershell -ExecutionPolicy Bypass -File scripts/publish-windows.ps1
```

双击 `artifacts\windows-x64\KeyM.exe` 即可驻留系统托盘并自动打开本机控制台。

### 2. 开发 / 命令行启动

```powershell
npm start
```

默认数据目录为 `%LOCALAPPDATA%\KeyM`（可通过环境变量 `KEYM_DATA` 覆盖，端口可通过 `KEYM_PORT` 覆盖）。

## 配置 GitHub Private 仓库同步

1. 在 GitHub 新建一个 **Private** 仓库（例如 `my-keym-vault`）。
2. 前往 GitHub **Settings → Developer settings → Personal access tokens → Fine-grained tokens**，新建令牌：
   - **Repository access**：仅选择你的这一个 Private 仓库；
   - **Repository permissions → Contents**：设为 **Read and write**（其余权限全部无需开启）。
3. 在 KeyM 控制台点击「同步与安全设置」，填入 `用户名/组织`、`仓库名`、`分支` 与 PAT，先点「测试连接」，确认显示 Private 仓库后保存即可一键双向同步。

## 应急离线恢复（不依赖 KeyM 界面）

即使将来更换操作系统（Windows / macOS / Linux），直接从 GitHub 网页 Download ZIP 解压后，运行：

```bash
node recover.mjs <解压后的仓库目录> <导出目录>
```

使用新建或空的导出目录。输入对应快照的主密码，脚本会分别导出条目、附件和恢复报告。完整恢复返回 0，部分恢复返回 2，失败返回 1。导出的文件为明文，输出目录仅授权当前用户访问。

## 改密与 GitHub 历史

普通改主密码仅重新封装现有数据密钥。轮换数据密钥会重加密当前保险库；GitHub 的旧提交仍可能保留旧密文与旧密钥封装。删除操作只清理远端分支当前版本。如果站点密码、令牌或 SSH 私钥已经泄露，需要在对应服务侧撤销或轮换。

## 运行测试

```powershell
npm test
```

## 安全说明与开源协议

- 本项目为个人自用加密密钥管理工具，未经第三方专业安全机构审计；在存放重要凭据前请自行评估风险，并务必做好 GitHub 账号与 2FA 恢复码的离线备份。
- 请务必将**源码仓库（可 Public）**与**密文数据仓库（必须 Private）**分开存放。
- 本项目基于 [MIT License](LICENSE) 开源。
