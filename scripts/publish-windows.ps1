$ErrorActionPreference = 'Stop'
$projectDirectory = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$publishDirectory = Join-Path $projectDirectory 'artifacts\windows-x64'
$appDirectory = Join-Path $publishDirectory 'app'
$runtimeDirectory = Join-Path $publishDirectory 'runtime'

$engine = (Get-Content -LiteralPath (Join-Path $projectDirectory 'package.json') -Raw -Encoding UTF8 | ConvertFrom-Json).engines.node
if ($engine -notmatch '^>=(\d+\.\d+\.\d+)$') { throw 'package.json 的 Node.js 最低版本格式无效。' }
$minimumNode = [version]$Matches[1]
$nodePath = (Get-Command node.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
$nodeHost = & $nodePath -p '[process.arch, process.versions.node].join(String.fromCharCode(32))'
if ($LASTEXITCODE -ne 0 -or $nodeHost -notmatch '^x64 (24\.\d+\.\d+)$' -or [version]$Matches[1] -lt $minimumNode) {
    throw "请使用 Windows x64 版 Node.js 24，最低 $minimumNode。"
}

Push-Location -LiteralPath $projectDirectory
try {
    dotnet publish 'desktop/KeyM.Desktop.csproj' -c Release -r win-x64 --self-contained true `
        -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=None -o $publishDirectory
    if ($LASTEXITCODE -ne 0) { throw 'Windows 托盘启动器构建失败。' }

    if (Test-Path -LiteralPath $appDirectory) {
        $existingApp = Get-Item -LiteralPath $appDirectory
        $expectedApp = [System.IO.Path]::GetFullPath($appDirectory)
        if ($existingApp.FullName -ne $expectedApp -or !$existingApp.PSIsContainer -or
            (@($existingApp, $existingApp.Parent, $existingApp.Parent.Parent) |
                Where-Object { $_.Attributes -band [System.IO.FileAttributes]::ReparsePoint })) {
            throw '发布目录不在预期位置。'
        }
        Remove-Item -LiteralPath $existingApp.FullName -Recurse -Force
    }
    New-Item -ItemType Directory -Force -Path $appDirectory,$runtimeDirectory | Out-Null
    Copy-Item -LiteralPath 'src','public','package.json','recover.mjs' -Destination $appDirectory -Recurse -Force
    Copy-Item -LiteralPath 'recover.mjs' -Destination (Join-Path $publishDirectory 'recover.mjs') -Force
    Copy-Item -LiteralPath $nodePath -Destination (Join-Path $runtimeDirectory 'node.exe') -Force

    Write-Output (Join-Path $publishDirectory 'KeyM.exe')
} finally {
    Pop-Location
}

