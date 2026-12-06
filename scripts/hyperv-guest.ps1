# Helpers for driving the test VM from the HOST through PowerShell Direct
# (no network needed between host and guest). Dot-source it:
#
#   . .\scripts\hyperv-guest.ps1                 # default: VM 'skynet-test' under I:\hyper-v
#   . .\scripts\hyperv-guest.ps1 -Root D:\vms
#   Invoke-Guest { hostname }
#   Copy-ToGuest .\dist\skynet.zip C:\skynet.zip
#   Copy-FromGuest C:\Windows\MEMORY.DMP .\MEMORY.DMP
#   Wait-Guest                                   # after a reboot
#
# The password is read from <Root>\<Name>\credentials.txt, which
# hyperv-new-test-vm.ps1 wrote.
#
# NOTE: keep this file ASCII-only.
param(
    [string]$Name = 'skynet-test',
    [string]$Root = 'I:\hyper-v'
)

$script:SkGuestName = $Name
$script:SkGuestCredential = $null

function Get-GuestCredential {
    if (-not $script:SkGuestCredential) {
        $file = Join-Path (Join-Path $Root $script:SkGuestName) 'credentials.txt'
        $text = Get-Content -LiteralPath $file
        $user = ($text | Select-String -Pattern '^User:\s+(.+)$').Matches[0].Groups[1].Value.Trim()
        $password = ($text | Select-String -Pattern '^Password:\s+(.+)$').Matches[0].Groups[1].Value.Trim()
        $secure = ConvertTo-SecureString $password -AsPlainText -Force
        $script:SkGuestCredential = New-Object System.Management.Automation.PSCredential($user, $secure)
    }
    return $script:SkGuestCredential
}

function Invoke-Guest {
    param(
        [Parameter(Mandatory = $true, Position = 0)][scriptblock]$ScriptBlock,
        [object[]]$ArgumentList
    )
    Invoke-Command -VMName $script:SkGuestName -Credential (Get-GuestCredential) -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList
}

function Copy-ToGuest {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$Destination)
    $session = New-PSSession -VMName $script:SkGuestName -Credential (Get-GuestCredential)
    try {
        Copy-Item -Path $Path -Destination $Destination -ToSession $session -Recurse -Force
    } finally {
        Remove-PSSession $session
    }
}

function Copy-FromGuest {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$Destination)
    $session = New-PSSession -VMName $script:SkGuestName -Credential (Get-GuestCredential)
    try {
        Copy-Item -Path $Path -Destination $Destination -FromSession $session -Recurse -Force
    } finally {
        Remove-PSSession $session
    }
}

# Waits until the guest answers through PowerShell Direct. Returns $true when
# it does, $false on timeout.
function Wait-Guest {
    param([int]$TimeoutSeconds = 600)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        try {
            $null = Invoke-Command -VMName $script:SkGuestName -Credential (Get-GuestCredential) -ScriptBlock { 1 } -ErrorAction Stop
            return $true
        } catch {
            Start-Sleep -Seconds 5
        }
    }
    return $false
}
