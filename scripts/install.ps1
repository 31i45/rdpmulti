<#
.SYNOPSIS
    安装 rdpmulti 为 SYSTEM 开机任务。用 -Uninstall 完全卸载。

.DESCRIPTION
    复制 rdpmulti.exe 与 plan.json 到 C:\Program Files\rdpmulti，
    收紧 ACL，注册开机任务（SYSTEM，启动后延迟 30 秒执行 apply）。

.EXAMPLE
    .\install.ps1
    .\install.ps1 -RunNow
    .\install.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [switch]$Uninstall,
    [switch]$RunNow,
    [switch]$Yes,
    [string]$ExePath,
    [string]$PlanPath,
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'rdpmulti'),
    [string]$TaskName = 'rdpmulti'
)

$ErrorActionPreference = 'Stop'

function Show-Disclaimer {
    Write-Host ''
    Write-Host '免责声明（完整内容见 DISCLAIMER.md）'
    Write-Host '  · 本脚本会创建计划任务、写入 C:\Program Files\rdpmulti 并修改系统 ACL。'
    Write-Host '  · 仅限你自有或已获明确授权的设备使用；风险与后果由使用者承担。'
    Write-Host ''
    if (-not $Yes) {
        Read-Host '继续请按 Enter，取消请按 Ctrl+C' | Out-Null
    }
}

# PowerShell 5.1 在 param 默认值求值时可能还没有 $PSScriptRoot，统一放到脚本体内解析
if (-not $ExePath) {
    $ExePath = Join-Path $PSScriptRoot '..\target\release\rdpmulti.exe'
    # 发布包布局：rdpmulti.exe 与 scripts 同级
    if (-not (Test-Path $ExePath)) {
        $ExePath = Join-Path $PSScriptRoot '..\rdpmulti.exe'
    }
}
if (-not $PlanPath) {
    $PlanPath = Join-Path $PSScriptRoot '..\plan.json'
}

function Assert-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw '需要管理员权限：请在“以管理员身份运行”的 PowerShell 中执行。'
    }
}

Assert-Admin

if ($Uninstall) {
    Show-Disclaimer
    Write-Host '== 卸载 =='
    $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($task) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Host "已删除计划任务 $TaskName"
    }
    if (Test-Path $InstallDir) {
        Remove-Item $InstallDir -Recurse -Force
        Write-Host "已删除目录 $InstallDir"
    }
    Write-Host '完成。重启后不再自动应用补丁。'
    Write-Host '提示：当前 TermService 进程中的内存补丁仍在，执行 Restart-Service TermService 可立即清除。'
    return
}

$exe = Resolve-Path $ExePath -ErrorAction SilentlyContinue
$plan = Resolve-Path $PlanPath -ErrorAction SilentlyContinue

if (-not $exe -or -not $plan) {
    throw "缺少 $ExePath 或 $PlanPath。请先 cargo build --release 并运行 rdpmulti resolve。"
}
$exe = $exe.Path
$plan = $plan.Path

Write-Host '== 安装 =='
Show-Disclaimer
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item $exe (Join-Path $InstallDir 'rdpmulti.exe') -Force
Copy-Item $plan (Join-Path $InstallDir 'plan.json') -Force
Write-Host "已复制到 $InstallDir"

# 关闭继承，按 SID 授权，避免本地化组名问题
& icacls $InstallDir /inheritance:r /grant:r `
    '*S-1-5-18:(OI)(CI)F' `
    '*S-1-5-32-544:(OI)(CI)F' `
    '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
Write-Host 'ACL 已收紧：SYSTEM/Administrators 完全控制，Users 只读'

$installedExe = Join-Path $InstallDir 'rdpmulti.exe'
$installedPlan = Join-Path $InstallDir 'plan.json'

$action = New-ScheduledTaskAction -Execute $installedExe -Argument "apply --plan `"$installedPlan`""
$trigger = New-ScheduledTaskTrigger -AtStartup
$trigger.Delay = 'PT30S'
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 5)

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Write-Host "已注册开机任务 $TaskName（SYSTEM，延迟 30 秒）"

if ($RunNow) {
    Write-Host ''
    Write-Host '== 立即应用 =='
    Start-ScheduledTask -TaskName $TaskName
    $deadline = (Get-Date).AddSeconds(120)
    while ((Get-Date) -lt $deadline) {
        $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        if ($null -eq $task -or $task.State -ne 'Running') { break }
        Start-Sleep -Milliseconds 500
    }
    Start-Sleep -Seconds 1

    # 重定向到文件后按 UTF-8 显式解码：不改动控制台代码页，
    # PowerShell 5.1 与 7 的结果完全一致。
    $outFile = Join-Path $env:TEMP ('rdpmulti-check-' + [guid]::NewGuid().ToString('N') + '.out')
    $errFile = $outFile + '.err'
    try {
        $proc = Start-Process -FilePath $installedExe -ArgumentList 'check' -NoNewWindow -Wait -PassThru `
            -RedirectStandardOutput $outFile -RedirectStandardError $errFile
        $code = $proc.ExitCode
        $utf8 = New-Object System.Text.UTF8Encoding($false)
        $text = [IO.File]::ReadAllText($outFile, $utf8) + [IO.File]::ReadAllText($errFile, $utf8)
        if ($text) { Write-Host $text.TrimEnd() }
    }
    finally {
        Remove-Item $outFile, $errFile -Force -ErrorAction SilentlyContinue
    }
    Write-Host "check exit=$code"
    if ($code -eq 0) {
        Write-Host '应用成功，补丁已生效。TermService 重启后由开机任务自动重新应用。'
    }
    else {
        Write-Host '未生效。若提示二进制已变化或缺少计划，请先运行 rdpmulti resolve 生成当前系统的计划，再重跑 install.ps1。'
    }
}
else {
    Write-Host ''
    Write-Host '下一步（管理员 PowerShell）：'
    Write-Host "  Start-ScheduledTask -TaskName $TaskName      # 立即应用，无需重启"
    Write-Host "  & '$installedExe' check                     # 期望 4 项已应用、退出码 0"
    Write-Host '  qwinsta                                     # 连入后应看到两个「运行中」'
}
