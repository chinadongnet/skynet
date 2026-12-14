# Run with Invoke-Command -VMName ... -FilePath from the host after a checkpoint.
# Dedicated test guest only. The installed service is temporarily stopped.
# Never changes its binaries, rules, settings or machine certificates.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Stage,
    [Parameter(Mandatory = $true)][string]$ServiceHash,
    [Parameter(Mandatory = $true)][string]$AppHash,
    [Parameter(Mandatory = $true)][string]$CallHash
)
$ErrorActionPreference = 'Stop'
if ((Get-CimInstance Win32_ComputerSystem).Model -notmatch 'Virtual Machine') { throw 'Requires a Hyper-V guest' }
$Stage = (Resolve-Path -LiteralPath $Stage).ProviderPath
if ((Split-Path $Stage -Parent) -ne $env:ProgramFiles -or
    (Split-Path $Stage -Leaf) -notmatch '^Skynet-PR[a-z0-9-]+$' -or
    ((Get-Item -LiteralPath $Stage).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Use a dedicated Skynet-PR... folder directly under Program Files'
}
$serviceExe = Join-Path $Stage 'skynet-service.exe'
$appExe = Join-Path $Stage 'skynet-app.exe'
$call = Join-Path $Stage 'skynet-call.ps1'
if ((Get-FileHash -LiteralPath $serviceExe).Hash -ne $ServiceHash -or
    (Get-FileHash -LiteralPath $appExe).Hash -ne $AppHash -or
    (Get-FileHash -LiteralPath $call).Hash -ne $CallHash) { throw 'Staging hash mismatch' }
$run = 'skynet-pr-' + [guid]::NewGuid().ToString('N')
$data = Join-Path $Stage $run
$pipePath = '\\.\pipe\' + $run

function Assert-Result([bool]$Ok, [string]$Label) {
    if (-not $Ok) { throw "FAIL $Label" }
    Write-Output "PASS $Label"
}

function Invoke-Candidate([string]$Method, $Body) {
    if ($null -eq $Body) { return & $call $Method -Pipe $run -TimeoutSeconds 10 }
    $json = ConvertTo-Json -InputObject $Body -Depth 12 -Compress
    & $call $Method $json -Pipe $run -TimeoutSeconds 10
}

function Assert-Rejected([string]$Method, $Body, [string]$Code, [string]$Label) {
    try { $null = Invoke-Candidate $Method $Body }
    catch {
        if (-not $_.Exception.Message.Contains("[$Code]")) { throw }
        Write-Output "PASS $Label [$Code]"
        return
    }
    throw "FAIL $Label accepted"
}

function Wait-Driver([string]$PipeName) {
    $deadline = (Get-Date).AddSeconds(35)
    do {
        try {
            $s = & $call get_status -Pipe $PipeName -TimeoutSeconds 5
            if ($s.backend -eq 'driver' -and $s.driver_connected) { return $s }
        } catch { $lastError = $_.Exception.Message }
        Start-Sleep -Milliseconds 400
    } while ((Get-Date) -lt $deadline)
    throw "No driver on pipe $PipeName. $lastError"
}

function Start-Candidate {
    Start-Process -FilePath $serviceExe -ArgumentList @('run','--data-dir',('"' + $data + '"'),'--pipe',$pipePath) -WindowStyle Hidden -PassThru
}

function Stop-Candidate($Process) {
    if ($Process -and -not $Process.HasExited) {
        $Process.Kill()
        if (-not $Process.WaitForExit(10000)) { throw 'Candidate process did not exit' }
    }
}

function Get-RuleSnapshot {
    # Counters and last-hit times may change while the installed service is running.
    $rules = @(& $call list_rules | Select-Object -Property * -ExcludeProperty hits,last_hit_at)
    ConvertTo-Json -InputObject $rules -Depth 10 -Compress
}

$before = Wait-Driver 'skynet-service'
$original = & $call get_settings
$settingsSnapshot = $original | ConvertTo-Json -Depth 12 -Compress
$ruleSnapshot = Get-RuleSnapshot
if ($before.mode -ne 'monitor' -or $before.pending_prompts -or $original.offline_policy -ne 'allow' -or
    (Get-Service SkynetService).Status -ne 'Running') { throw 'Guest not ready for a temporary service handoff' }
Write-Output "Guest OS $([Environment]::OSVersion.Version) / driver $($before.driver_version) / run $run"
$worker = $null
$ui = $null
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$desktops = @(Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" | Where-Object {
    (Invoke-CimMethod -InputObject $_ -MethodName GetOwnerSid).Sid -eq $identity.User.Value
})
if ($desktops.Count -ne 1) { throw 'Requires a single desktop owned by the test account' }
$interactive = $identity.Name
if ((Get-Process skynet-app -ErrorAction SilentlyContinue | Where-Object Path -eq $appExe)) {
    throw 'Candidate already running'
}
$registered = $false
try {
    Stop-Service -Name SkynetService -ErrorAction Stop
    $worker = Start-Candidate
    $status = Wait-Driver $run
    Assert-Result ($status.mode -eq 'monitor' -and $status.driver_version -eq $before.driver_version -and
        $status.flushed_revision -eq 0 -and !$status.apply_error -and !$status.tls.active) 'candidate on real driver, fresh data'
    $settings = Invoke-Candidate get_settings
    $settings.report_loopback = $true
    $null = Invoke-Candidate set_settings $settings
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
    $client = [Net.Sockets.TcpClient]::new()
    $peer = $null
    try {
        $listener.Start()
        $port = $listener.LocalEndpoint.Port
        $client.Connect('127.0.0.1',$port)
        $peer = $listener.AcceptTcpClient()
        $client.GetStream().WriteByte(42)
        $peer.ReceiveTimeout = 3000
        Assert-Result ($peer.GetStream().ReadByte() -eq 42) 'guest TCP loopback payload'
        for ($i=0; $i -lt 20; $i++) {
            $flows = @(Invoke-Candidate list_active_flows | Where-Object { $_.remote_port -eq $port -and $_.pid -eq $PID })
            if ($flows.Count) { break }
            Start-Sleep -Milliseconds 250
        }
        Assert-Result ($flows.Count -gt 0) 'real WFP flow attributed to guest process and target port'
    } finally {
        if ($peer) { $peer.Dispose() }
        $client.Dispose()
        $listener.Stop()
    }

    $invalidRule = @{name='pr-test'; enabled=$true; action='allow'; from_prompt=$true; app_path=''}
    Assert-Rejected save_rule $invalidRule 'bad_request' 'P01 empty remembered identity'
    $invalidRule.app_path = 'C:\apps\*.exe'
    Assert-Rejected save_rule $invalidRule 'bad_request' 'P01 wildcard remembered identity'

    $bad = Invoke-Candidate get_settings
    $bad.tls.enabled = $true
    $bad.tls.scope = 'only'
    $bad.tls.apps = @('Z:\absent\example.exe')
    if (Test-Path 'Z:\') { throw 'Test requires an absent Z: volume' }
    Assert-Rejected set_settings $bad 'bad_request' 'P02 missing volume in only mode'
    Assert-Result (!(Invoke-Candidate get_settings).tls.enabled) 'P02 previous settings preserved'
    $bad.tls.scope = 'all_except'
    $bad.tls.ports = @(1..17)
    Assert-Rejected set_settings $bad 'bad_request' 'P02 oversized port list'
    $bad.tls.ports = @(443)
    $bad.tls.apps = @($appExe, 'Z:\absent\example.exe')
    $null = Invoke-Candidate set_settings $bad
    $s = Invoke-Candidate get_status
    Assert-Result ($s.apply_error -match 'absent' -and !$s.tls.active -and !$s.tls.redirect_uncertain -and
        $s.redirect_receipt.confirmed_at -gt 0 -and $null -eq $s.redirect_receipt.scope) 'P02 incomplete exclusions, driver confirmed redirect off'
    $null = Invoke-Candidate set_settings $settings
    Assert-Result (!(Invoke-Candidate get_status).apply_error) 'P02 valid configuration recovery'

    $rule = @{name='pr-scope'; enabled=$true; action='block'; from_prompt=$true; app_path=$appExe}
    $file = [IO.File]::Open((Join-Path $data 'rules.tmp'), 'CreateNew', 'Write', 'None')
    try {
        Assert-Rejected save_rule $rule 'internal' 'P03 contested temporary file'
        Assert-Result ((Invoke-Candidate get_status).rules_revision -eq 0 -and
            @(Invoke-Candidate list_rules | Where-Object { !$_.builtin }).Count -eq 0) 'P03 no publication on failure'
    } finally { $file.Dispose() }
    $saved = Invoke-Candidate save_rule $rule
    $s = Invoke-Candidate get_status
    Assert-Result ($saved.id -ge 1000 -and $s.rules_revision -eq 1 -and $s.flushed_revision -eq 1 -and
        !$s.cache_pending) 'P03 retry published and cache flushed'
    $session = Invoke-Candidate save_rule @{name='pr-session';session_only=$true;app_path=$appExe;action='allow'}
    Assert-Result ($session.session_only -and $session.id -ne $saved.id) 'P03 session rule created'
    Stop-Candidate $worker
    $worker = Start-Candidate
    $null = Wait-Driver $run
    $rows = @(Invoke-Candidate list_rules | Where-Object { !$_.builtin })
    Assert-Result ($rows.Count -eq 1 -and $rows[0].id -eq $saved.id -and $rows[0].from_prompt -and
        $rows[0].app_path -eq $appExe) 'P03 restart kept only durable scoped rule'
    $null = Invoke-Candidate delete_rule @{id=$saved.id}
    Assert-Result (@(Invoke-Candidate list_rules | Where-Object { !$_.builtin }).Count -eq 0) 'P03 delete after restart'
    # PowerShell Direct runs in session 0. Start the release UI in the logged-in
    # test user's desktop. No trigger, password or change to the installed app.
    $launch = Join-Path $data 'launch.ps1'
    $desktopScript = {
        $ErrorActionPreference = 'Stop'
        $env:SKYNET_PIPE = '\\.\pipe\' + (Split-Path $PSScriptRoot -Leaf)
        $env:WEBVIEW2_USER_DATA_FOLDER = Join-Path $env:LOCALAPPDATA (Split-Path $PSScriptRoot -Leaf)
        $env:WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS = '--force-renderer-accessibility'
        $exe = Join-Path (Split-Path $PSScriptRoot -Parent) 'skynet-app.exe'
        $p = Start-Process -FilePath $exe -WorkingDirectory $PSScriptRoot -WindowStyle Hidden -PassThru -RedirectStandardError (Join-Path $PSScriptRoot 'ui.err')
        Set-Content -LiteralPath (Join-Path $PSScriptRoot 'ui.pid') -Value $p.Id
        Add-Type -AssemblyName UIAutomationClient
        $until = (Get-Date).AddSeconds(90)
        $observed = $false
        while (!$p.HasExited -and (Get-Date) -lt $until) {
            Start-Sleep -Milliseconds 600
            $p.Refresh()
            if (!$p.MainWindowHandle) { continue }
            $window = [Windows.Automation.AutomationElement]::FromHandle($p.MainWindowHandle)
            if (!$window) { continue }
            $items = $window.FindAll([Windows.Automation.TreeScope]::Descendants, [Windows.Automation.Condition]::TrueCondition)
            $hasIssue = $false
            $hasVersion = $false
            foreach ($item in $items) {
                if ($item.Current.Name -match '本次决定涉及\s*2\s*条连接') {
                    Set-Content -LiteralPath (Join-Path $PSScriptRoot 'ui.group') -Value 'visible'
                }
                if ($item.Current.Name -like '*absent\example.exe*') { $hasIssue = $true }
                if ($item.Current.Name -match 'v[0-9]+\.[0-9]+') {
                    $hasVersion = $true
                    Add-Content -LiteralPath (Join-Path $PSScriptRoot 'ui.versions') -Value $Matches[0]
                }
            }
            if ($hasVersion -and $hasIssue -and !$observed) {
                Set-Content -LiteralPath (Join-Path $PSScriptRoot 'ui.issue') -Value 'visible'
                $observed = $true
            } elseif ($hasVersion -and !$hasIssue -and $observed) {
                Set-Content -LiteralPath (Join-Path $PSScriptRoot 'ui.recovered') -Value 'cleared'
                break
            }
        }
        function Wait-Element([string]$Label, [bool]$Link=$false) {
            $until = (Get-Date).AddSeconds(7)
            $byName = [Windows.Automation.PropertyCondition]::new([Windows.Automation.AutomationElement]::NameProperty,$Label)
            do {
                $p.Refresh()
                $window = [Windows.Automation.AutomationElement]::FromHandle($p.MainWindowHandle)
                $found = $window.FindAll([Windows.Automation.TreeScope]::Descendants,$byName)
                foreach ($node in $found) {
                    if (!$Link -or $node.Current.ControlType -eq [Windows.Automation.ControlType]::Hyperlink) {return $node}
                }
                Start-Sleep -Milliseconds 200
            } while ((Get-Date) -lt $until)
            throw "Missing UI element $Label"
        }
        function Invoke-Element([string]$Label, [bool]$Link=$false) {
            $button = Wait-Element $Label $Link
            if ($button.Current.ControlType -eq [Windows.Automation.ControlType]::TabItem) {
                $button.GetCurrentPattern([Windows.Automation.SelectionItemPattern]::Pattern).Select()
            } else {
                $button.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke()
            }
        }
        try {
            if (!(Test-Path -LiteralPath (Join-Path $PSScriptRoot 'ui.recovered'))) { throw 'No warning recovery' }
            foreach ($page in @(
                @('实时连接','过滤实时连接'), @('拦截询问','最近的结果'), @('规则','新建规则'),
                @('历史与统计','按程序过滤'), @('明文流量','全文检索'), @('设置','服务与驱动')
            )) {
                Invoke-Element $page[0] $true
                $null = Wait-Element $page[1]
                if ($page[0] -eq '实时连接') {
                    Invoke-Element '暂停'
                    Invoke-Element '继续'
                    $null = Wait-Element '暂停'
                }
                if ($page[0] -eq '规则') {
                    Invoke-Element '新建规则'
                    Invoke-Element '取消'
                }
                if ($page[0] -eq '历史与统计') {
                    Invoke-Element '分组统计'
                    $null = Wait-Element '点一行查看该组的精确匹配记录'
                }
                Add-Content -LiteralPath (Join-Path $PSScriptRoot 'ui.pages') -Value $page[0] -Encoding UTF8
            }
        } catch {
            Set-Content -LiteralPath (Join-Path $PSScriptRoot 'ui.failure') -Value $_.Exception.Message -Encoding UTF8
        }
        $p.WaitForExit()
        Set-Content -LiteralPath (Join-Path $PSScriptRoot 'ui.log') -Value "UI exit $($p.ExitCode)"
    }
    Set-Content -LiteralPath $launch -Value $desktopScript.ToString() -Encoding UTF8
    $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument ('-NonInteractive -NoProfile -WindowStyle Hidden -File "' + $launch + '"')
    $principal = New-ScheduledTaskPrincipal -UserId $interactive -LogonType Interactive -RunLevel Highest
    $null = Register-ScheduledTask -TaskName $run -Action $action -Principal $principal
    $registered = $true
    Start-ScheduledTask -TaskName $run
    $deadline = (Get-Date).AddSeconds(30)
    $versions = Join-Path $data 'ui.versions'
    do {
        Start-Sleep -Milliseconds 500
        $ui = Get-Process skynet-app -ErrorAction SilentlyContinue | Where-Object Path -eq $appExe | Select-Object -First 1
        if ($ui -and (Test-Path -LiteralPath $versions)) { break }
        if (Test-Path -LiteralPath (Join-Path $data 'ui.log')) { break }
    } while ((Get-Date) -lt $deadline)
    if (!$ui) { throw "UI startup failed, task result $((Get-ScheduledTaskInfo $run).LastTaskResult)" }
    $webview = Get-CimInstance Win32_Process -Filter "ParentProcessId=$($ui.Id) AND Name='msedgewebview2.exe'"
    Assert-Result ($ui.SessionId -gt 0 -and [bool]$webview) 'candidate desktop process and WebView2 startup'
    Assert-Result ((Test-Path -LiteralPath $versions) -and
        @(Get-Content -LiteralPath $versions) -contains "v$($status.driver_version)") 'desktop reports connected driver version'
    function Wait-TestPrompt([int]$Port, [int]$Count) {
        $until = (Get-Date).AddSeconds(4)
        do {
            $pending = @(Invoke-Candidate list_prompts | Where-Object { $_.remote_port -eq $Port -and $_.pid -eq $PID })
            if ($pending.Count -eq 1 -and $pending[0].request_count -eq $Count) { return $pending[0] }
            Start-Sleep -Milliseconds 100
        } while ((Get-Date) -lt $until)
        throw "Expected a prompt for $Count request(s) on TCP $Port, found $($pending.Count) prompt(s)"
    }

    # Keep other guest traffic allowed. Ask only about this loopback listener.
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
    $clients = @()
    $fallback = $ask = $null
    try {
        $listener.Start()
        $port = $listener.LocalEndpoint.Port
        $fallback = Invoke-Candidate save_rule @{name='pr-other';enabled=$true;action='allow';priority=-101;session_only=$true}
        $ask = Invoke-Candidate save_rule @{name='pr-ask';enabled=$true;action='ask';priority=100;session_only=$true
            direction='outbound';protocol='tcp';remote_ip='127.0.0.1';remote_ports=[string]$port}
        $block = Invoke-Candidate get_settings
        $block.mode = 'block'
        $block.pend_timeout_secs = 15
        $null = Invoke-Candidate set_settings $block
        $clients += [Net.Sockets.TcpClient]::new()
        $first = $clients[0].ConnectAsync('127.0.0.1',$port)
        $one = Wait-TestPrompt $port 1
        Assert-Result (!$first.IsCompleted -and $one.revision -eq 0) 'P05 loopback Ask holds the first connection'
        $clients += [Net.Sockets.TcpClient]::new()
        $second = $clients[1].ConnectAsync('127.0.0.1',$port)
        $two = Wait-TestPrompt $port 2
        Assert-Result ($two.prompt_id -eq $one.prompt_id -and $two.revision -gt $one.revision -and
            $two.members.Count -eq 2) 'P06 same prompt updated for two requests'
        $answer = @{prompt_id=$one.prompt_id;revision=$one.revision;allow=$true;duration='once';scope='app'}
        Assert-Rejected resolve_prompt $answer 'stale_prompt' 'P06 stale answer'
        $flag = Join-Path $data 'ui.group'
        $deadline = (Get-Date).AddSeconds(7)
        while (!(Test-Path -LiteralPath $flag) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 150 }
        Assert-Result (Test-Path -LiteralPath $flag) 'P06 desktop displays two grouped connections'
        $answer.revision = $two.revision
        $null = Invoke-Candidate resolve_prompt $answer
        Assert-Result ($first.Wait(3000) -and $second.Wait(3000) -and $clients[0].Connected -and
            $clients[1].Connected) 'P04 driver accepted both answers'
        for ($i=0; $i -lt 20; $i++) {
            $ids = @(Invoke-Candidate list_active_flows | Where-Object { $_.remote_port -eq $port -and $_.pid -eq $PID } | ForEach-Object { $_.id })
            if ($ids.Count -eq 2) { break }
            Start-Sleep -Milliseconds 150
        }
        $again = @(Invoke-Candidate list_active_flows | Where-Object { $_.remote_port -eq $port -and $_.pid -eq $PID } | ForEach-Object { $_.id })
        Assert-Result ($ids.Count -eq 2 -and $ids[0] -and $again.Count -eq 2 -and
            !(Compare-Object $ids $again)) 'P07 IPC reconnect preserves live WFP flows'

        $block.pend_timeout_secs = 3
        $null = Invoke-Candidate set_settings $block
        $timeouts = (Invoke-Candidate get_status).driver_stats.pends_timed_out
        $clients += [Net.Sockets.TcpClient]::new()
        $third = $clients[2].ConnectAsync('127.0.0.1',$port)
        $late = Wait-TestPrompt $port 1
        $answer.prompt_id = $late.prompt_id
        $answer.revision = $late.revision
        $deadline = (Get-Date).AddSeconds(10)
        do {
            Start-Sleep -Milliseconds 200
            $pending = @(Invoke-Candidate list_prompts | Where-Object { $_.prompt_id -eq $late.prompt_id })
            $current = (Invoke-Candidate get_status).driver_stats.pends_timed_out
        } while (($pending.Count -or $current -le $timeouts) -and (Get-Date) -lt $deadline)
        Assert-Result (!$pending.Count -and $current -gt $timeouts) 'P04 real driver timeout reconciled'
        Assert-Rejected resolve_prompt $answer 'not_found' 'P04 late answer'
    } finally {
        foreach ($socket in $clients) { $socket.Dispose() }
        $listener.Stop()
        $null = Invoke-Candidate set_settings $settings
        foreach ($r in $ask,$fallback) { if ($r) { $null = Invoke-Candidate delete_rule @{id=$r.id} } }
    }
    $deadline = (Get-Date).AddSeconds(12)
    do {
        Start-Sleep -Milliseconds 400
        $stat = Invoke-Candidate query_stats @{group_by='remote_port';limit=1000} | Where-Object { $_.key -eq "tcp/$port" }
    } while ($stat.flows -lt 2 -and (Get-Date) -lt $deadline)
    Assert-Result ($stat.flows -ge 2) 'P08 WFP connections persisted'
    $page = Invoke-Candidate query_flows @{group=@{group_by='remote_port';key=$stat.key};limit=100}
    Assert-Result ($page.total -eq $stat.flows -and $page.rows.Count -eq $stat.flows -and
        @($page.rows | Where-Object { $_.remote_port -ne $port -or $_.protocol -ne 'tcp' }).Count -eq 0) 'P08 exact statistics drill-down'

    $empty = Invoke-Candidate query_http @{text='prsmoke';from=1;limit=2}
    Assert-Result ($empty.total -eq 0 -and $empty.rows.Count -eq 0) 'P09 release text query on fresh store'
    foreach ($phase in 'issue','recovered') {
        $config = if ($phase -eq 'issue') { $bad } else { $settings }
        $null = Invoke-Candidate set_settings $config
        $flag = Join-Path $data "ui.$phase"
        $deadline = (Get-Date).AddSeconds(12)
        while (!(Test-Path -LiteralPath $flag) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 300 }
        Assert-Result (Test-Path -LiteralPath $flag) "P02 desktop exclusion warning $phase"
    }
    $deadline = (Get-Date).AddSeconds(45)
    $pages = Join-Path $data 'ui.pages'
    $failure = Join-Path $data 'ui.failure'
    $checked = 0
    do {
        Start-Sleep -Milliseconds 300
        if (Test-Path -LiteralPath $failure) {throw (Get-Content -LiteralPath $failure -Raw -Encoding UTF8)}
        if (Test-Path -LiteralPath $pages) {
            $seen = @(Get-Content -LiteralPath $pages -Encoding UTF8)
            while ($checked -lt $seen.Count) {
                Write-Output "PASS desktop page $($seen[$checked])"
                $checked++
            }
        }
    } while ($checked -lt 6 -and (Get-Date) -lt $deadline)
    if ($checked -ne 6) {throw "Only $checked desktop pages verified"}
} finally {
    try {
        try {
            if ($registered) {
                try { Stop-ScheduledTask -TaskName $run }
                finally { Unregister-ScheduledTask -TaskName $run -Confirm:$false }
            }
        } finally { Stop-Candidate $ui }
    } finally {
        try { Stop-Candidate $worker }
        finally {
            Start-Service -Name SkynetService
            $after = Wait-Driver 'skynet-service'
            $restored = & $call get_settings | ConvertTo-Json -Depth 12 -Compress
            Assert-Result ($restored -eq $settingsSnapshot -and (Get-RuleSnapshot) -eq $ruleSnapshot -and
                $after.mode -eq $before.mode -and $after.tls.active -eq $before.tls.active -and
                $after.tls.ca_fingerprint -eq $before.tls.ca_fingerprint -and $after.driver_version -eq $before.driver_version) 'original service, driver, mode, rules, settings and TLS restored'
        }
    }
}
