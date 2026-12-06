# Creates an isolated Hyper-V test VM for the Skynet driver and starts an
# unattended Windows installation in it. Run on the HOST as a member of
# "Hyper-V Administrators" (no elevation needed).
#
# What it touches on the host:
#   - creates <Root>\<Name>\ with the VHDX, a copy of the Windows ISO, a small
#     answer-file ISO and credentials.txt
#   - registers one new VM
# What it does NOT touch: existing VMs, virtual switches, host boot settings,
# host certificates, host firewall. Deleting the VM and the folder undoes everything.
#
# The VM is created with Secure Boot off (required for test signing) and with
# its network adapter DISCONNECTED; connect it after the installation:
#   Connect-VMNetworkAdapter -VMName skynet-test -SwitchName 'Default Switch'
#
# NOTE: keep this file ASCII-only.
[CmdletBinding()]
param(
    [string]$Name = 'skynet-test',
    [Parameter(Mandatory = $true)][string]$Root,
    [Parameter(Mandatory = $true)][string]$Iso,
    [int]$MemoryGB = 6,
    [int]$Cpu = 4,
    [int]$DiskGB = 64,
    [string]$User = 'skynet',
    [string]$Password = '',
    # Generic Windows 11 Pro setup key (selects the edition, does not activate).
    [string]$EditionKey = 'VK7JG-NPHTM-C97JM-9MPGT-3V66T',
    [string]$Locale = 'zh-CN'
)

$ErrorActionPreference = 'Stop'

if (Get-VM -Name $Name -ErrorAction SilentlyContinue) {
    throw "a VM named '$Name' already exists; choose another -Name or remove it first"
}
if (-not (Test-Path -LiteralPath $Iso)) {
    throw "ISO not found: $Iso"
}
$dir = Join-Path $Root $Name
if (Test-Path -LiteralPath $dir) {
    throw "folder already exists: $dir"
}

$hostFree = (Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1MB
if ($hostFree -lt ($MemoryGB + 8)) {
    throw ("host has only {0:N1} GB of free memory; refusing to take {1} GB for a test VM" -f $hostFree, $MemoryGB)
}

if (-not $Password) {
    $alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789'.ToCharArray()
    $rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
    $bytes = New-Object byte[] 16
    $rng.GetBytes($bytes)
    $Password = 'Sk-' + (-join ($bytes | ForEach-Object { $alphabet[$_ % $alphabet.Length] }))
}

New-Item -ItemType Directory -Path $dir | Out-Null
$isoCopy = Join-Path $dir 'windows.iso'
$answerIso = Join-Path $dir 'autounattend.iso'
$vhd = Join-Path $dir "$Name.vhdx"

Write-Host "copying the Windows ISO to $isoCopy ..."
Copy-Item -LiteralPath $Iso -Destination $isoCopy

# --- answer file -----------------------------------------------------------

$labConfig = @('BypassTPMCheck', 'BypassSecureBootCheck', 'BypassRAMCheck', 'BypassCPUCheck', 'BypassStorageCheck')
$order = 0
$labCommands = ($labConfig | ForEach-Object {
    $order++
    "        <RunSynchronousCommand wcm:action=`"add`"><Order>$order</Order><Path>reg add HKLM\SYSTEM\Setup\LabConfig /v $_ /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>"
}) -join "`r`n"

$attrs = 'processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"'
$answer = @"
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="windowsPE">
    <component name="Microsoft-Windows-International-Core-WinPE" $attrs>
      <SetupUILanguage><UILanguage>$Locale</UILanguage></SetupUILanguage>
      <InputLocale>$Locale</InputLocale>
      <SystemLocale>$Locale</SystemLocale>
      <UILanguage>$Locale</UILanguage>
      <UserLocale>$Locale</UserLocale>
    </component>
    <component name="Microsoft-Windows-Setup" $attrs>
      <RunSynchronous>
$labCommands
      </RunSynchronous>
      <DiskConfiguration>
        <Disk wcm:action="add">
          <DiskID>0</DiskID>
          <WillWipeDisk>true</WillWipeDisk>
          <CreatePartitions>
            <CreatePartition wcm:action="add"><Order>1</Order><Type>EFI</Type><Size>300</Size></CreatePartition>
            <CreatePartition wcm:action="add"><Order>2</Order><Type>MSR</Type><Size>16</Size></CreatePartition>
            <CreatePartition wcm:action="add"><Order>3</Order><Type>Primary</Type><Extend>true</Extend></CreatePartition>
          </CreatePartitions>
          <ModifyPartitions>
            <ModifyPartition wcm:action="add"><Order>1</Order><PartitionID>1</PartitionID><Format>FAT32</Format><Label>System</Label></ModifyPartition>
            <ModifyPartition wcm:action="add"><Order>2</Order><PartitionID>3</PartitionID><Format>NTFS</Format><Label>Windows</Label><Letter>C</Letter></ModifyPartition>
          </ModifyPartitions>
        </Disk>
      </DiskConfiguration>
      <ImageInstall>
        <OSImage>
          <InstallTo><DiskID>0</DiskID><PartitionID>3</PartitionID></InstallTo>
        </OSImage>
      </ImageInstall>
      <UserData>
        <ProductKey><Key>$EditionKey</Key><WillShowUI>OnError</WillShowUI></ProductKey>
        <AcceptEula>true</AcceptEula>
      </UserData>
    </component>
  </settings>
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" $attrs>
      <ComputerName>SKYNET-TEST</ComputerName>
      <TimeZone>China Standard Time</TimeZone>
    </component>
    <component name="Microsoft-Windows-Deployment" $attrs>
      <RunSynchronous>
        <RunSynchronousCommand wcm:action="add"><Order>1</Order><Path>reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\OOBE /v BypassNRO /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>
        <RunSynchronousCommand wcm:action="add"><Order>2</Order><Path>reg add HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU /v NoAutoUpdate /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>
      </RunSynchronous>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" $attrs>
      <InputLocale>$Locale</InputLocale>
      <SystemLocale>$Locale</SystemLocale>
      <UILanguage>$Locale</UILanguage>
      <UserLocale>$Locale</UserLocale>
    </component>
    <component name="Microsoft-Windows-Shell-Setup" $attrs>
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <ProtectYourPC>3</ProtectYourPC>
      </OOBE>
      <UserAccounts>
        <LocalAccounts>
          <LocalAccount wcm:action="add">
            <Name>$User</Name>
            <Group>Administrators</Group>
            <Password><Value>$Password</Value><PlainText>true</PlainText></Password>
          </LocalAccount>
        </LocalAccounts>
      </UserAccounts>
      <AutoLogon>
        <Enabled>true</Enabled>
        <Username>$User</Username>
        <Password><Value>$Password</Value><PlainText>true</PlainText></Password>
        <LogonCount>9999</LogonCount>
      </AutoLogon>
    </component>
  </settings>
</unattend>
"@

$stage = Join-Path $dir 'answer'
New-Item -ItemType Directory -Path $stage | Out-Null
[IO.File]::WriteAllText((Join-Path $stage 'autounattend.xml'), $answer, (New-Object System.Text.UTF8Encoding($false)))

# --- answer-file ISO (IMAPI2, no extra tools needed) -------------------------

Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
public static class SkIsoWriter {
    public static void Write(object stream, string path, int blockSize, int totalBlocks) {
        IStream source = (IStream)stream;
        byte[] buffer = new byte[blockSize];
        IntPtr read = Marshal.AllocHGlobal(sizeof(int));
        try {
            using (FileStream file = File.Create(path)) {
                for (int i = 0; i < totalBlocks; i++) {
                    source.Read(buffer, blockSize, read);
                    file.Write(buffer, 0, Marshal.ReadInt32(read));
                }
            }
        } finally {
            Marshal.FreeHGlobal(read);
        }
    }
}
'@

$image = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
$image.FileSystemsToCreate = 3      # ISO 9660 + Joliet
$image.VolumeName = 'UNATTEND'
$image.Root.AddTree($stage, $false)
$result = $image.CreateResultImage()
[SkIsoWriter]::Write($result.ImageStream, $answerIso, $result.BlockSize, $result.TotalBlocks)
Remove-Item -LiteralPath $stage -Recurse -Force

# --- the VM ----------------------------------------------------------------

New-VHD -Path $vhd -SizeBytes ($DiskGB * 1GB) -Dynamic | Out-Null
$vm = New-VM -Name $Name -Generation 2 -MemoryStartupBytes ($MemoryGB * 1GB) -VHDPath $vhd -Path $Root
Set-VM -VM $vm -ProcessorCount $Cpu -StaticMemory -AutomaticCheckpointsEnabled $false `
    -AutomaticStartAction Nothing -AutomaticStopAction ShutDown -CheckpointType Standard `
    -Notes 'Skynet driver test VM. Safe to delete together with its folder.'
Set-VMFirmware -VM $vm -EnableSecureBoot Off
$dvd = Add-VMDvdDrive -VM $vm -Path $isoCopy -Passthru
Add-VMDvdDrive -VM $vm -Path $answerIso
Set-VMFirmware -VM $vm -FirstBootDevice $dvd
Enable-VMIntegrationService -VM $vm -Name 'Guest Service Interface' -ErrorAction SilentlyContinue

$credentials = @"
VM:        $Name
Folder:    $dir
User:      $User
Password:  $Password
Created:   $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')

Remove everything:
  Stop-VM -Name $Name -TurnOff -Force; Remove-VM -Name $Name -Force; Remove-Item -Recurse -Force '$dir'
"@
[IO.File]::WriteAllText((Join-Path $dir 'credentials.txt'), $credentials, (New-Object System.Text.UTF8Encoding($false)))

# --- boot the installer ------------------------------------------------------

Start-VM -VM $vm

# A generation 2 VM shows "Press any key to boot from CD or DVD" for a few
# seconds; answer it through the virtual keyboard.
$system = Get-CimInstance -Namespace root\virtualization\v2 -ClassName Msvm_ComputerSystem -Filter "ElementName='$Name'"
$keyboard = Get-CimAssociatedInstance -InputObject $system -ResultClassName Msvm_Keyboard
for ($i = 0; $i -lt 24; $i++) {
    try {
        Invoke-CimMethod -InputObject $keyboard -MethodName TypeKey -Arguments @{ keyCode = [uint32]13 } | Out-Null
    } catch {
    }
    Start-Sleep -Milliseconds 500
}

Write-Host ''
Write-Host "VM '$Name' created and the unattended installation is running."
Write-Host "credentials: $(Join-Path $dir 'credentials.txt')"
Write-Host 'the installation is finished when this works:'
Write-Host "  Invoke-Command -VMName $Name -Credential $User -ScriptBlock { hostname }"
