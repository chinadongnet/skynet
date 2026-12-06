# Saves a screenshot of a Hyper-V VM's console to a PNG file. Run on the HOST
# as a member of "Hyper-V Administrators". Read-only: it does not change the VM.
#
# Useful to see where an unattended installation is, or what a bugcheck screen
# says, without opening vmconnect.
#
# NOTE: keep this file ASCII-only.
[CmdletBinding()]
param(
    [string]$Name = 'skynet-test',
    [Parameter(Mandatory = $true)][string]$Path,
    [int]$Width = 1024,
    [int]$Height = 768
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$ns = 'root\virtualization\v2'
$system = Get-CimInstance -Namespace $ns -ClassName Msvm_ComputerSystem -Filter "ElementName='$Name'"
if (-not $system) {
    throw "VM not found: $Name"
}
$settings = Get-CimAssociatedInstance -InputObject $system -ResultClassName Msvm_VirtualSystemSettingData -Association Msvm_SettingsDefineState
$service = Get-CimInstance -Namespace $ns -ClassName Msvm_VirtualSystemManagementService
$result = Invoke-CimMethod -InputObject $service -MethodName GetVirtualSystemThumbnailImage -Arguments @{
    TargetSystem = $settings
    WidthPixels  = [uint16]$Width
    HeightPixels = [uint16]$Height
}
if ($result.ReturnValue -ne 0 -or -not $result.ImageData) {
    throw "GetVirtualSystemThumbnailImage failed with $($result.ReturnValue) (is the VM running?)"
}

# The image is raw RGB565.
$bitmap = New-Object System.Drawing.Bitmap($Width, $Height, [System.Drawing.Imaging.PixelFormat]::Format16bppRgb565)
$rect = New-Object System.Drawing.Rectangle(0, 0, $Width, $Height)
$data = $bitmap.LockBits($rect, [System.Drawing.Imaging.ImageLockMode]::WriteOnly, $bitmap.PixelFormat)
[System.Runtime.InteropServices.Marshal]::Copy([byte[]]$result.ImageData, 0, $data.Scan0, [Math]::Min($result.ImageData.Length, $data.Stride * $Height))
$bitmap.UnlockBits($data)
$bitmap.Save($Path, [System.Drawing.Imaging.ImageFormat]::Png)
$bitmap.Dispose()
Write-Host "saved $Path"
