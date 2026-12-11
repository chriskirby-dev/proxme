param(
  [Parameter(Mandatory = $true)]
  [ValidateSet('status', 'apply', 'restore')]
  [string]$Action,
  [string]$Server,
  [string]$Override,
  [string]$RestoreEnable,
  [string]$RestoreServer,
  [string]$RestoreOverride,
  [string]$RestoreAutoConfig
)

$ErrorActionPreference = 'Stop'
$keyPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'

function Notify-WinInet {
  if (-not ('ProxMe.WinInet' -as [type])) {
    Add-Type -Namespace ProxMe -Name WinInet -MemberDefinition @'
[DllImport("wininet.dll", SetLastError = true)]
public static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);
'@
  }
  # INTERNET_OPTION_SETTINGS_CHANGED = 39, INTERNET_OPTION_REFRESH = 37
  [void][ProxMe.WinInet]::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0)
  [void][ProxMe.WinInet]::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0)
}

function Get-ProxyProperty([string]$Name) {
  $item = Get-ItemProperty -Path $keyPath -Name $Name -ErrorAction SilentlyContinue
  if ($null -eq $item) { return $null }
  return $item.$Name
}

switch ($Action) {
  'status' {
    $enable = Get-ProxyProperty 'ProxyEnable'
    $server = Get-ProxyProperty 'ProxyServer'
    $override = Get-ProxyProperty 'ProxyOverride'
    $autoConfig = Get-ProxyProperty 'AutoConfigURL'
    $result = [ordered]@{
      enable        = if ($null -eq $enable) { 0 } else { [int]$enable }
      server        = if ($null -eq $server) { '' } else { [string]$server }
      override      = if ($null -eq $override) { '' } else { [string]$override }
      autoConfigUrl = if ($null -eq $autoConfig) { '' } else { [string]$autoConfig }
    }
    $result | ConvertTo-Json -Compress
  }

  'apply' {
    if ([string]::IsNullOrWhiteSpace($Server)) { throw 'No proxy server supplied.' }
    New-ItemProperty -Path $keyPath -Name 'ProxyEnable' -Value 1 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $keyPath -Name 'ProxyServer' -Value $Server -PropertyType String -Force | Out-Null
    New-ItemProperty -Path $keyPath -Name 'ProxyOverride' -Value $Override -PropertyType String -Force | Out-Null
    Remove-ItemProperty -Path $keyPath -Name 'AutoConfigURL' -ErrorAction SilentlyContinue
    Notify-WinInet
    Write-Output '{"ok":true}'
  }

  'restore' {
    $enable = 0
    if (-not [string]::IsNullOrWhiteSpace($RestoreEnable)) { $enable = [int]$RestoreEnable }
    New-ItemProperty -Path $keyPath -Name 'ProxyEnable' -Value $enable -PropertyType DWord -Force | Out-Null

    if ([string]::IsNullOrWhiteSpace($RestoreServer)) {
      Remove-ItemProperty -Path $keyPath -Name 'ProxyServer' -ErrorAction SilentlyContinue
    } else {
      New-ItemProperty -Path $keyPath -Name 'ProxyServer' -Value $RestoreServer -PropertyType String -Force | Out-Null
    }

    if ([string]::IsNullOrWhiteSpace($RestoreOverride)) {
      Remove-ItemProperty -Path $keyPath -Name 'ProxyOverride' -ErrorAction SilentlyContinue
    } else {
      New-ItemProperty -Path $keyPath -Name 'ProxyOverride' -Value $RestoreOverride -PropertyType String -Force | Out-Null
    }

    if ([string]::IsNullOrWhiteSpace($RestoreAutoConfig)) {
      Remove-ItemProperty -Path $keyPath -Name 'AutoConfigURL' -ErrorAction SilentlyContinue
    } else {
      New-ItemProperty -Path $keyPath -Name 'AutoConfigURL' -Value $RestoreAutoConfig -PropertyType String -Force | Out-Null
    }

    Notify-WinInet
    Write-Output '{"ok":true}'
  }
}
