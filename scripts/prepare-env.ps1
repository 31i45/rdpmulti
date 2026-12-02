<#
.SYNOPSIS
    环境准备：启用 RDP、放通防火墙、创建/登记远程桌面账户。用 -Remove 完整回退。

.DESCRIPTION
    只做系统设置，不碰 termsrv.dll。所有改动都记录在
    C:\ProgramData\rdpmulti\prepare-state.json，-Remove 时按原值还原。
    账户名可用 -TestUser 指定，未指定时交互输入，直接回车使用 rdp_test。

.EXAMPLE
    .\prepare-env.ps1
    .\prepare-env.ps1 -TestUser alice
    .\prepare-env.ps1 -Remove
    .\prepare-env.ps1 -Remove -Yes
#>
[CmdletBinding()]
param(
    [switch]$Remove,
    [string]$TestUser,
    [switch]$Yes
)

$ErrorActionPreference = 'Stop'

function Assert-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw '需要管理员权限：请在“以管理员身份运行”的 PowerShell 中执行。'
    }
}

function Show-Disclaimer {
    param([switch]$NoPrompt)
    Write-Host ''
    Write-Host '免责声明（完整内容见 DISCLAIMER.md）'
    Write-Host '  · 本脚本会修改系统设置：RDP 开关、防火墙规则、本地账户与组成员、TermService 状态。'
    Write-Host '  · 仅限你自有或已获明确授权的设备使用；风险与后果由使用者承担。'
    Write-Host '  · 回退只覆盖脚本记录的项目，不包含你之后的手工改动。'
    Write-Host ''
    if (-not $NoPrompt -and -not $Yes) {
        Read-Host '继续请按 Enter，取消请按 Ctrl+C' | Out-Null
    }
}

function Test-UserName {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return '账户名不能为空' }
    if ($Name.Length -gt 20) { return '账户名最长 20 个字符' }
    if ($Name.IndexOfAny([char[]]'\/[]:;|=,+*?<>@') -ge 0) { return '账户名不能包含 \ / [ ] : ; | = , + * ? < > @ 等字符' }
    if ($Name.EndsWith('.')) { return '账户名不能以句点结尾' }
    if ($Name -ne $Name.Trim()) { return '账户名首尾不能有空格' }
    return $null
}

function Read-AccountName {
    while ($true) {
        $answer = Read-Host '远程桌面账户名（直接回车使用 rdp_test）'
        $name = if ([string]::IsNullOrWhiteSpace($answer)) { 'rdp_test' } else { $answer.Trim() }
        $err = Test-UserName $name
        if (-not $err) { return $name }
        Write-Warning $err
    }
}

$StateDir = Join-Path $env:ProgramData 'rdpmulti'
$StateFile = Join-Path $StateDir 'prepare-state.json'
$TsKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$RdpRules = @('RemoteDesktop-UserMode-In-TCP', 'RemoteDesktop-UserMode-In-UDP')
$RdpUsersSid = 'S-1-5-32-555'
$AccountDescription = 'RDP 多开验证账户'

function Get-RuleState {
    $map = @{}
    foreach ($ruleName in $RdpRules) {
        $rule = Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue
        $map[$ruleName] = if ($null -eq $rule) { $null } else { [string]$rule.Enabled }
    }
    return $map
}

Assert-Admin
New-Item -ItemType Directory -Force -Path $StateDir | Out-Null

$state = $null
$stateBroken = $false
if (Test-Path $StateFile) {
    try { $state = Get-Content $StateFile -Raw | ConvertFrom-Json }
    catch {
        $stateBroken = $true
        Write-Warning "状态文件无法解析：$StateFile"
    }
}

# 账户名优先级：-TestUser 参数 > 状态文件记录 > 交互输入/默认值
$boundUser = if ($PSBoundParameters.ContainsKey('TestUser') -and $TestUser) { $TestUser.Trim() } else { $null }
function Get-RecordedUser {
    if ($boundUser) { return $boundUser }
    if ($state -and $state.PSObject.Properties['testUser'] -and $state.testUser) { return [string]$state.testUser }
    return $null
}

if ($Remove) {
    Show-Disclaimer -NoPrompt
    Write-Host '== 回退环境 =='

    $name = Get-RecordedUser
    if (-not $name) { $name = 'rdp_test' }

    $user = Get-LocalUser -Name $name -ErrorAction SilentlyContinue
    $userSid = if ($user) { $user.SID.Value } else { $null }
    $profileDir = Join-Path $env:SystemDrive "Users\$name"

    # 只有脚本创建的账户才删除；用户自己的账户一律保留
    $created = $false
    if ($state -and $state.PSObject.Properties['createdUser']) {
        $created = [bool]$state.createdUser
    }
    elseif ($user -and $user.Description -eq $AccountDescription) {
        $created = $true
    }

    Write-Host ''
    Write-Host "清理目标：$name"
    if ($created) {
        Write-Host '  · 删除账户、用户配置文件、ProfileList 注册表项、Remote Desktop Users 组成员关系'
        Write-Host '  · 注销该账户的所有会话'
    }
    else {
        Write-Host '  · 该账户不是本脚本创建的：保留账户本身，只还原系统开关'
    }
    Write-Host '  · 防火墙规则与 fDenyTSConnections 还原为首次记录的值'
    if (-not $Yes) {
        Read-Host '确认执行请按 Enter，取消请按 Ctrl+C' | Out-Null
    }

    if ($created) {
        # 1) 注销该账户的所有会话：活动会话会锁住配置文件，必须先退出
        $out = (qwinsta 2>$null | Out-String)
        foreach ($m in [regex]::Matches($out, [regex]::Escape($name) + '\s+(\d+)\s')) {
            $sessionId = $m.Groups[1].Value
            & logoff.exe $sessionId 2>$null | Out-Null
            Write-Host "已注销 $name 的会话 $sessionId"
        }
        $deadline = (Get-Date).AddSeconds(20)
        while ((Get-Date) -lt $deadline) {
            if ((qwinsta 2>$null | Out-String) -notmatch [regex]::Escape($name)) { break }
            Start-Sleep -Milliseconds 500
        }

        # 2) 删除用户配置文件（同时清理 C:\Users\<用户> 与 ProfileList 注册表项）
        if ($userSid) {
            $prof = Get-CimInstance Win32_UserProfile -Filter "SID='$userSid'" -ErrorAction SilentlyContinue
            if ($prof) {
                try {
                    $prof | Remove-CimInstance -Confirm:$false -ErrorAction Stop
                    Write-Host "已删除用户配置文件 $($prof.LocalPath) 及其注册表项"
                }
                catch {
                    Start-Sleep -Seconds 2
                    $prof = Get-CimInstance Win32_UserProfile -Filter "SID='$userSid'" -ErrorAction SilentlyContinue
                    if ($prof) { $prof | Remove-CimInstance -Confirm:$false | Out-Null }
                    Write-Host '已删除用户配置文件（重试一次）'
                }
            }
        }

        # 3) 删除本地账户（SAM 条目、组成员关系、LSA 凭据随账户一并清除）
        if ($user) {
            Remove-LocalUser -Name $name
            Write-Host "已删除账户 $name"
        }

        # 4) 兜底清理：配置文件目录与 ProfileList 残留
        if (Test-Path $profileDir) {
            Remove-Item -LiteralPath $profileDir -Recurse -Force -ErrorAction SilentlyContinue
        }
        if ($userSid) {
            $plKey = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$userSid"
            if (Test-Path $plKey) { Remove-Item -Path $plKey -Recurse -Force }
        }
    }

    # 5) 还原 RDP 开关与防火墙，并按原始开关决定服务状态
    if ($null -ne $state) {
        foreach ($ruleName in $RdpRules) {
            $original = $state.firewall.$ruleName
            if ($null -ne $original) {
                Set-NetFirewallRule -Name $ruleName -Enabled $original
                Write-Host "防火墙规则 $ruleName 还原为 $original"
            }
        }
        Set-ItemProperty -Path $TsKey -Name fDenyTSConnections -Value $state.denyTs -Type DWord
        Write-Host "fDenyTSConnections 还原为 $($state.denyTs)"
        Remove-Item $StateFile -Force
    }
    else {
        Write-Warning "找不到状态文件 $StateFile，防火墙与 RDP 开关未改动。"
    }

    $svc = Get-Service TermService
    if ($null -ne $state -and [int]$state.denyTs -ne 0) {
        if ($svc.Status -ne 'Stopped') {
            Stop-Service TermService -Force
            Write-Host 'TermService 已停止（RDP 恢复为禁用）'
        }
    }
    elseif ($svc.Status -ne 'Running') {
        Start-Service TermService
        Write-Host 'TermService 已启动（原始状态为允许 RDP）'
    }

    # 6) 校验：账户、配置文件、注册表、会话、组成员
    $left = @()
    if ($created -and (Get-LocalUser -Name $name -ErrorAction SilentlyContinue)) { $left += '账户仍存在' }
    if ($created -and (Test-Path $profileDir)) { $left += '配置文件目录仍存在' }
    if ($created -and $userSid -and (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$userSid")) { $left += 'ProfileList 项仍存在' }
    if ($created -and ((qwinsta 2>$null | Out-String) -match [regex]::Escape($name))) { $left += '仍有会话残留' }
    $rdpGroup = Get-LocalGroup -SID $RdpUsersSid -ErrorAction SilentlyContinue
    if ($created -and $rdpGroup -and (Get-LocalGroupMember -Group $rdpGroup -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "*\$name" })) { $left += '仍属于 Remote Desktop Users' }

    if ($left.Count -gt 0) {
        Write-Warning ("仍有残留：" + ($left -join '、'))
    }
    elseif ($created) {
        Write-Host '清理校验：账户、配置文件、注册表项、组成员关系、会话均已清除'
    }
    else {
        Write-Host '清理校验：系统开关已还原；账户按约定保留'
    }
    Write-Host '系统事件日志（登录/注销审计记录）无法也不应删除。'
    Write-Host '完成。'
    return
}

# ===== 准备环境 =====
Show-Disclaimer
Write-Host '== 准备环境 =='

$name = Get-RecordedUser
if (-not $name) { $name = Read-AccountName }
$err = Test-UserName $name
if ($err) { throw "账户名不合法：$err" }

# 账户先准备好，再改系统开关；这样中途失败不会留下“开关改了但没有账号”的状态
$user = Get-LocalUser -Name $name -ErrorAction SilentlyContinue
$createdNow = $false
if (-not $user) {
    do {
        $secure = Read-Host -AsSecureString "为新账户 $name 设置密码（不能为空）"
    } while ($secure.Length -eq 0)
    try {
        New-LocalUser -Name $name -Password $secure -PasswordNeverExpires -Description $AccountDescription | Out-Null
    }
    catch {
        throw "创建账户失败（常见原因：密码不满足本地密码策略）：$($_.Exception.Message)"
    }
    $createdNow = $true
    Write-Host "已创建本地账户 $name"
}
else {
    Write-Host "账户 $name 已存在，将直接使用（清理时不会删除它）"
}

$rdpGroup = Get-LocalGroup -SID $RdpUsersSid
Add-LocalGroupMember -Group $rdpGroup -Member $name -ErrorAction SilentlyContinue
$member = Get-LocalGroupMember -Group $rdpGroup -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "*\$name" }
if (-not $member) {
    throw "无法将 $name 加入 $($rdpGroup.Name)，请检查账户状态或系统策略。"
}
Write-Host "已将 $name 加入 $($rdpGroup.Name)"

# 记录原始状态，供 -Remove 还原；已存在则保留首次记录的原始值，避免重跑覆盖
$prevCreated = $null
if ($state -and $state.PSObject.Properties['createdUser']) { $prevCreated = [bool]$state.createdUser }
$isOurs = $user -and $user.Description -eq $AccountDescription
$sameAsRecorded = $prevCreated -eq $true -and $state.PSObject.Properties['testUser'] -and [string]$state.testUser -eq $name
$created = $createdNow -or $isOurs -or $sameAsRecorded

if ($null -eq $state) {
    if ($stateBroken) {
        throw "状态文件 $StateFile 存在但无法解析。为避免覆盖原始记录，请先备份并删除它后重试。"
    }
    $state = [pscustomobject]@{
        denyTs   = (Get-ItemProperty -Path $TsKey -Name fDenyTSConnections).fDenyTSConnections
        firewall = Get-RuleState
    }
    Write-Host "已记录原始状态到 $StateFile"
}
else {
    Write-Host "沿用已有状态文件 $StateFile（保留首次记录的原始值）"
}
$state | Add-Member -NotePropertyName testUser -NotePropertyValue $name -Force
$state | Add-Member -NotePropertyName createdUser -NotePropertyValue $created -Force
$state | ConvertTo-Json -Depth 4 | Set-Content -Path $StateFile -Encoding utf8

Set-ItemProperty -Path $TsKey -Name fDenyTSConnections -Value 0 -Type DWord
Write-Host 'fDenyTSConnections = 0'

foreach ($ruleName in $RdpRules) {
    Enable-NetFirewallRule -Name $ruleName
    Write-Host "已启用防火墙规则 $ruleName"
}

# RDP 端口可能被改过，以注册表为准
$RdpPort = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name PortNumber -ErrorAction SilentlyContinue).PortNumber
if (-not $RdpPort) { $RdpPort = 3389 }
Write-Host "RDP 端口 = $RdpPort"

# RDP 开关只在服务启动时生效；监听器已在则不要重启服务（重启会让内存补丁失效）
function Test-RdpListening {
    if (Get-NetTCPConnection -LocalPort $RdpPort -State Listen -ErrorAction SilentlyContinue) { return $true }
    $q = (qwinsta 2>$null | Out-String)
    return ($q -match 'rdp-tcp\s+65536')
}

if (-not (Test-RdpListening)) {
    $svc = Get-Service TermService
    if ($svc.Status -eq 'Running') {
        Restart-Service TermService -Force
        Write-Host 'TermService 已重启（使 fDenyTSConnections 生效；此前的内存补丁随之失效，需重新 apply）'
    }
    else {
        Start-Service TermService
        Write-Host 'TermService 已启动'
    }
    $deadline = (Get-Date).AddSeconds(60)
    while ((Get-Date) -lt $deadline) {
        if (Test-RdpListening) { break }
        Start-Sleep -Milliseconds 500
    }
}
if (-not (Test-RdpListening)) {
    throw "RDP 端口 $RdpPort 未进入监听状态，请先检查 TermService 与防火墙。"
}
Write-Host "RDP 端口 $RdpPort 已在监听（rdp-tcp 侦听）"

Write-Host ''
Write-Host '当前会话（基线应为单个 Active）：'
qwinsta

$ips = Get-NetIPAddress -AddressFamily IPv4 |
    Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } |
    Select-Object -ExpandProperty IPAddress
Write-Host ''
$targets = ($ips | ForEach-Object { "$_`:$RdpPort" }) -join ' 或 '
Write-Host "下一步：从另一台设备连接 $targets（不要用 localhost），账户 $name"
if ($created) {
    Write-Host '完成后可运行 .\prepare-env.ps1 -Remove 删除该账户并还原系统开关。'
}
else {
    Write-Host '该账户为既有账户，-Remove 只还原系统开关，不会删除账户。'
}
