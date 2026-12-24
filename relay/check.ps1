# Checks what a restart depends on. Reads the real registry through WMI, because an app
# from the Microsoft Store only sees and changes its own private copy of HKCU.
$ErrorActionPreference = 'Stop'
$script:failed = 0
function Show-Check($ok, $text) { if ($ok) { "OK    $text" } else { "FAIL  $text"; $script:failed++ } }

$settings = Get-Content (Join-Path $PSScriptRoot 'settings.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$run = (Invoke-CimMethod -Namespace root/cimv2 -ClassName StdRegProv -MethodName GetStringValue -Arguments @{
    hDefKey = [uint32]2147483651; sSubKeyName = "$sid\Software\Microsoft\Windows\CurrentVersion\Run"; sValueName = 'WallSwitchRelay' }).sValue
Show-Check ([bool]$run) '開機自動啟動：Windows 有這個項目'
Show-Check ($run -and $run.Length -le 260) "開機自動啟動：指令 $("$run".Length) 字，上限 260"
$paths = @([regex]::Matches("$run", '"([^"]+)"') | ForEach-Object { $_.Groups[1].Value })
Show-Check ($paths.Count -ge 2 -and -not ($paths[0..1] | Where-Object { -not (Test-Path $_) })) '開機自動啟動：指令裡的檔案都存在'

$port = if ($settings.port) { $settings.port } else { 8765 }
$listen = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
Show-Check ([bool]$listen) '轉發器正在執行'
if ($listen) {
    Add-Type -Namespace WallSwitch -Name Job -MemberDefinition '[DllImport("kernel32.dll")] public static extern bool IsProcessInJob(IntPtr process, IntPtr job, out bool result);'
    $inJob = $false
    [void][WallSwitch.Job]::IsProcessInJob((Get-Process -Id $listen.OwningProcess).Handle, [IntPtr]::Zero, [ref]$inJob)
    Show-Check (-not $inJob) '轉發器獨立執行，不會跟著別的程式被關掉'
}
$prefix = $settings.target -replace '\d+$', ''
$here = Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress.StartsWith($prefix) }
Show-Check ([bool]$here) '電腦在電燈的 Wi-Fi 上'
exit $script:failed
