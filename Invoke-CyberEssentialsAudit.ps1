<#
.SYNOPSIS
    Comprehensive Windows endpoint audit aligned with UK NCSC Cyber Essentials v3.3.

.DESCRIPTION
    Evaluates a Windows workstation or server against the five Cyber Essentials
    technical control themes (Firewalls, Secure Configuration, User Access Control,
    Malware Protection, and Security Update Management).

    Designed for PowerShell 5.1 and PowerShell 7+ with zero third-party module
    dependencies. Supports exporting results to CSV, JSON, or an HTML summary
    report for Cyber Essentials self-assessment evidence.

.PARAMETER MaxPatchAgeDays
    Maximum allowed age in days since the most recent OS hotfix installation.
    Defaults to 14 days to match the Cyber Essentials v3.3 critical patch window.

.PARAMETER MaxAdminCount
    Maximum expected members in the local Administrators group before raising a
    warning. Defaults to 3.

.PARAMETER StaleAccountDays
    Number of days without logon before an enabled local user account is flagged
    as stale. Defaults to 90 days.

.PARAMETER ExportCsv
    Optional file path to export audit findings as a CSV file.

.PARAMETER ExportJson
    Optional file path to export audit findings as a JSON file.

.PARAMETER ExportHtml
    Optional file path to export a formatted HTML compliance report.

.PARAMETER PassThru
    Returns the raw audit result objects to the pipeline instead of formatting
    as a console table.

.EXAMPLE
    .\Invoke-CyberEssentialsAudit.ps1

.EXAMPLE
    .\Invoke-CyberEssentialsAudit.ps1 -MaxPatchAgeDays 14 -ExportHtml "C:\Temp\CE-Audit.html"

.NOTES
    License: MIT
#>

[CmdletBinding()]
param(
    [ValidateRange(1, 365)]
    [int]$MaxPatchAgeDays = 14,

    [ValidateRange(1, 50)]
    [int]$MaxAdminCount = 3,

    [ValidateRange(7, 730)]
    [int]$StaleAccountDays = 90,

    [string]$ExportCsv,
    [string]$ExportJson,
    [string]$ExportHtml,
    [switch]$PassThru
)

$ErrorActionPreference = 'Stop'
$AuditTimestamp = Get-Date
$ComputerName   = $env:COMPUTERNAME
$Results        = [System.Collections.Generic.List[PSCustomObject]]::new()

function Add-AuditResult {
    param(
        [Parameter(Mandatory)]
        [ValidateSet('Firewalls', 'Secure Configuration', 'User Access Control', 'Malware Protection', 'Security Updates')]
        [string]$ControlTheme,

        [Parameter(Mandatory)]
        [string]$CheckName,

        [Parameter(Mandatory)]
        [ValidateSet('PASS', 'FAIL', 'WARN', 'INFO')]
        [string]$Status,

        [Parameter(Mandatory)]
        [string]$Details,

        [string]$Remediation = ''
    )

    $Results.Add([PSCustomObject]@{
        ComputerName = $ComputerName
        Timestamp    = $AuditTimestamp.ToString('yyyy-MM-dd HH:mm:ss')
        ControlTheme = $ControlTheme
        CheckName    = $CheckName
        Status       = $Status
        Details      = $Details
        Remediation  = $Remediation
    })
}

function Get-SafeRegistryValue {
    param(
        [string]$Path,
        [string]$Name
    )
    try {
        if (Test-Path -Path $Path) {
            $Item = Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop
            return $Item.$Name
        }
    } catch {
        return $null
    }
    return $null
}

# ==============================================================================
# 1. FIREWALLS
# ==============================================================================
try {
    $FwProfiles = Get-NetFirewallProfile -ErrorAction Stop
    $DisabledProfiles = $FwProfiles | Where-Object { -not $_.Enabled }

    if ($DisabledProfiles) {
        Add-AuditResult -ControlTheme 'Firewalls' `
            -CheckName 'Host Firewall Enabled' `
            -Status 'FAIL' `
            -Details ("Disabled profiles: " + ($DisabledProfiles.Name -join ', ')) `
            -Remediation 'Enable Windows Defender Firewall on Domain, Private, and Public profiles.'
    } else {
        Add-AuditResult -ControlTheme 'Firewalls' `
            -CheckName 'Host Firewall Enabled' `
            -Status 'PASS' `
            -Details 'Domain, Private, and Public firewall profiles are active.'
    }

    $OpenInboundProfiles = $FwProfiles | Where-Object { $_.DefaultInboundAction -eq 'Allow' }
    if ($OpenInboundProfiles) {
        Add-AuditResult -ControlTheme 'Firewalls' `
            -CheckName 'Default Inbound Policy' `
            -Status 'FAIL' `
            -Details ("Default inbound set to Allow on: " + ($OpenInboundProfiles.Name -join ', ')) `
            -Remediation 'Set DefaultInboundAction to Block across all firewall profiles.'
    } else {
        Add-AuditResult -ControlTheme 'Firewalls' `
            -CheckName 'Default Inbound Policy' `
            -Status 'PASS' `
            -Details 'Unapproved inbound connections are blocked by default.'
    }
} catch {
    Add-AuditResult -ControlTheme 'Firewalls' `
        -CheckName 'Host Firewall Profiles' `
        -Status 'WARN' `
        -Details ("Unable to query Windows Firewall profiles: " + $_.Exception.Message)
}

# Check if RDP is exposed without Network Level Authentication (NLA)
$RdpDisabled = Get-SafeRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections'
if ($RdpDisabled -eq 0) {
    $NlaRequired = Get-SafeRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name 'UserAuthentication'
    if ($NlaRequired -eq 1) {
        Add-AuditResult -ControlTheme 'Firewalls' `
            -CheckName 'Remote Desktop (RDP) Exposure' `
            -Status 'INFO' `
            -Details 'RDP is enabled with Network Level Authentication (NLA) enforced.'
    } else {
        Add-AuditResult -ControlTheme 'Firewalls' `
            -CheckName 'Remote Desktop (RDP) Exposure' `
            -Status 'FAIL' `
            -Details 'RDP is enabled without Network Level Authentication (NLA).' `
            -Remediation 'Disable RDP if unneeded, or enforce NLA and restrict inbound firewall scope.'
    }
} else {
    Add-AuditResult -ControlTheme 'Firewalls' `
        -CheckName 'Remote Desktop (RDP) Exposure' `
        -Status 'PASS' `
        -Details 'Remote Desktop connections are disabled.'
}

# ==============================================================================
# 2. SECURE CONFIGURATION
# ==============================================================================
# Local Administrator Password Solution (Windows LAPS or Legacy LAPS)
$WindowsLapsPolicy = Get-SafeRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS' -Name 'PasswordComplexity'
$WindowsLapsMdm    = Get-SafeRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS' -Name 'PasswordComplexity'
$LegacyLapsEnabled = Get-SafeRegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd' -Name 'AdmPwdEnabled'

if ($WindowsLapsPolicy -or $WindowsLapsMdm -or ($LegacyLapsEnabled -eq 1)) {
    Add-AuditResult -ControlTheme 'Secure Configuration' `
        -CheckName 'LAPS Configuration' `
        -Status 'PASS' `
        -Details 'Local Administrator Password Solution (LAPS) policy is configured.'
} else {
    Add-AuditResult -ControlTheme 'Secure Configuration' `
        -CheckName 'LAPS Configuration' `
        -Status 'WARN' `
        -Details 'No local LAPS policy registry keys detected.' `
        -Remediation 'Configure Windows LAPS via Intune or Group Policy to manage local admin passwords.'
}

# AutoRun & AutoPlay Disabled
$NoDriveTypeAutoRun = Get-SafeRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name 'NoDriveTypeAutoRun'
$NoAutoPlayNonVol   = Get-SafeRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name 'NoAutoplayfornonVolume'

if ($NoDriveTypeAutoRun -eq 255) {
    Add-AuditResult -ControlTheme 'Secure Configuration' `
        -CheckName 'AutoRun / AutoPlay Disabled' `
        -Status 'PASS' `
        -Details ("NoDriveTypeAutoRun=255 (NonVolumeAutoPlay={0})" -f $NoAutoPlayNonVol)
} else {
    Add-AuditResult -ControlTheme 'Secure Configuration' `
        -CheckName 'AutoRun / AutoPlay Disabled' `
        -Status 'FAIL' `
        -Details ("NoDriveTypeAutoRun is '{0}' (expected 255)." -f $NoDriveTypeAutoRun) `
        -Remediation 'Set NoDriveTypeAutoRun to 255 (0xFF) via GPO or Intune Settings Catalog.'
}

# Automatic Screen Lock / Inactivity Timeout (<= 10 minutes / 600 seconds)
$InactivityTimeout = Get-SafeRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'InactivityTimeoutSecs'
if ($null -ne $InactivityTimeout -and $InactivityTimeout -gt 0 -and $InactivityTimeout -le 600) {
    Add-AuditResult -ControlTheme 'Secure Configuration' `
        -CheckName 'Machine Inactivity Lock' `
        -Status 'PASS' `
        -Details ("Machine locks after {0} seconds ({1} min)." -f $InactivityTimeout, [math]::Round($InactivityTimeout / 60, 1))
} else {
    Add-AuditResult -ControlTheme 'Secure Configuration' `
        -CheckName 'Machine Inactivity Lock' `
        -Status 'WARN' `
        -Details ("InactivityTimeoutSecs is '{0}' (recommended <= 600 seconds)." -f $InactivityTimeout) `
        -Remediation 'Enforce interactive logon machine inactivity limit of 600 seconds or less.'
}

# SMBv1 Protocol Disabled
try {
    $SmbConfig = Get-SmbServerConfiguration -ErrorAction Stop
    if ($SmbConfig.EnableSMB1Protocol) {
        Add-AuditResult -ControlTheme 'Secure Configuration' `
            -CheckName 'SMBv1 Legacy Protocol' `
            -Status 'FAIL' `
            -Details 'SMBv1 server protocol is enabled.' `
            -Remediation 'Disable SMBv1 via Set-SmbServerConfiguration -EnableSMB1Protocol $false.'
    } else {
        Add-AuditResult -ControlTheme 'Secure Configuration' `
            -CheckName 'SMBv1 Legacy Protocol' `
            -Status 'PASS' `
            -Details 'SMBv1 server protocol is disabled.'
    }
} catch {
    Add-AuditResult -ControlTheme 'Secure Configuration' `
        -CheckName 'SMBv1 Legacy Protocol' `
        -Status 'INFO' `
        -Details 'SMB server configuration not applicable on this host.'
}

# BitLocker OS Volume Encryption
if (Get-Command -Name 'Get-BitLockerVolume' -ErrorAction SilentlyContinue) {
    try {
        $OsDrive = $env:SystemDrive
        $Blv = Get-BitLockerVolume -MountPoint $OsDrive -ErrorAction Stop
        if ($Blv.ProtectionStatus -eq 'On') {
            Add-AuditResult -ControlTheme 'Secure Configuration' `
                -CheckName 'OS Disk Encryption (BitLocker)' `
                -Status 'PASS' `
                -Details ("{0} is encrypted ({1}, {2}% encrypted)." -f $OsDrive, $Blv.EncryptionMethod, $Blv.EncryptionPercentage)
        } else {
            Add-AuditResult -ControlTheme 'Secure Configuration' `
                -CheckName 'OS Disk Encryption (BitLocker)' `
                -Status 'FAIL' `
                -Details ("{0} BitLocker protection status is '{1}'." -f $OsDrive, $Blv.ProtectionStatus) `
                -Remediation 'Enable BitLocker encryption on the operating system drive.'
        }
    } catch {
        Add-AuditResult -ControlTheme 'Secure Configuration' `
            -CheckName 'OS Disk Encryption (BitLocker)' `
            -Status 'WARN' `
            -Details 'Unable to read BitLocker status (verify elevation or TPM availability).'
    }
} else {
    Add-AuditResult -ControlTheme 'Secure Configuration' `
        -CheckName 'OS Disk Encryption (BitLocker)' `
        -Status 'INFO' `
        -Details 'BitLocker cmdlets not installed on this OS edition.'
}

# LSA Protection (Credential Guard / RunAsPPL)
$RunAsPpl = Get-SafeRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'RunAsPPL'
if ($RunAsPpl -in @(1, 2)) {
    Add-AuditResult -ControlTheme 'Secure Configuration' `
        -CheckName 'LSA Protection (RunAsPPL)' `
        -Status 'PASS' `
        -Details ("LSA Protection enabled (RunAsPPL={0})." -f $RunAsPpl)
} else {
    Add-AuditResult -ControlTheme 'Secure Configuration' `
        -CheckName 'LSA Protection (RunAsPPL)' `
        -Status 'WARN' `
        -Details 'LSA Protection (RunAsPPL) is not enabled.' `
        -Remediation 'Enable LSA Protection via policy to protect credentials in LSASS memory.'
}

# ==============================================================================
# 3. USER ACCESS CONTROL
# ==============================================================================
# User Account Control (UAC)
$EnableLua = Get-SafeRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'EnableLUA'
if ($EnableLua -eq 1) {
    Add-AuditResult -ControlTheme 'User Access Control' `
        -CheckName 'User Account Control (UAC)' `
        -Status 'PASS' `
        -Details 'UAC is enabled (EnableLUA=1).'
} else {
    Add-AuditResult -ControlTheme 'User Access Control' `
        -CheckName 'User Account Control (UAC)' `
        -Status 'FAIL' `
        -Details ("UAC appears disabled (EnableLUA={0})." -f $EnableLua) `
        -Remediation 'Enable User Account Control (EnableLUA=1).'
}

# Built-in Guest Account Disabled
try {
    $GuestAccount = Get-LocalUser -Name 'Guest' -ErrorAction Stop
    if ($GuestAccount.Enabled) {
        Add-AuditResult -ControlTheme 'User Access Control' `
            -CheckName 'Built-in Guest Account' `
            -Status 'FAIL' `
            -Details 'Built-in Guest account is enabled.' `
            -Remediation 'Disable the Guest account immediately.'
    } else {
        Add-AuditResult -ControlTheme 'User Access Control' `
            -CheckName 'Built-in Guest Account' `
            -Status 'PASS' `
            -Details 'Built-in Guest account is disabled.'
    }
} catch {
    Add-AuditResult -ControlTheme 'User Access Control' `
        -CheckName 'Built-in Guest Account' `
        -Status 'WARN' `
        -Details 'Could not query local Guest account (expected on Domain Controllers).'
}

# Local Administrators Group Enumeration (with ADSI fallback for Entra ID SIDs)
try {
    $AdminMembers = @()
    try {
        $AdminMembers = (Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop).Name
    } catch {
        $Group = [ADSI]"WinNT://$ComputerName/Administrators,group"
        $AdminMembers = @($Group.Invoke('Members') | ForEach-Object {
            $_.GetType().InvokeMember('Name', 'GetProperty', $null, $_, $null)
        })
    }

    $AdminCount = $AdminMembers.Count
    $AdminList  = $AdminMembers -join ', '
    $AdminStatus = if ($AdminCount -le $MaxAdminCount) { 'PASS' } else { 'WARN' }

    Add-AuditResult -ControlTheme 'User Access Control' `
        -CheckName 'Local Administrators Membership' `
        -Status $AdminStatus `
        -Details ("Count={0} (Threshold={1}): {2}" -f $AdminCount, $MaxAdminCount, $AdminList) `
        -Remediation 'Remove non-essential accounts from the local Administrators group.'
} catch {
    Add-AuditResult -ControlTheme 'User Access Control' `
        -CheckName 'Local Administrators Membership' `
        -Status 'WARN' `
        -Details ("Unable to enumerate local Administrators group: " + $_.Exception.Message)
}

# Stale Enabled Local User Accounts
try {
    $CutoffDate = $AuditTimestamp.AddDays(-$StaleAccountDays)
    $LocalUsers = Get-LocalUser -ErrorAction Stop | Where-Object {
        $_.Enabled -and ($_.Name -notmatch '^(DefaultAccount|WDAGUtilityAccount)$')
    }
    $StaleUsers = $LocalUsers | Where-Object {
        ($null -eq $_.LastLogon) -or ($_.LastLogon -lt $CutoffDate)
    }

    if ($StaleUsers) {
        Add-AuditResult -ControlTheme 'User Access Control' `
            -CheckName 'Stale Local User Accounts' `
            -Status 'WARN' `
            -Details ("Enabled accounts inactive > {0}d: {1}" -f $StaleAccountDays, ($StaleUsers.Name -join ', ')) `
            -Remediation 'Disable or remove unused local accounts.'
    } else {
        Add-AuditResult -ControlTheme 'User Access Control' `
            -CheckName 'Stale Local User Accounts' `
            -Status 'PASS' `
            -Details ("No stale enabled local accounts found (>{0} days)." -f $StaleAccountDays)
    }
} catch {
    Add-AuditResult -ControlTheme 'User Access Control' `
        -CheckName 'Stale Local User Accounts' `
        -Status 'INFO' `
        -Details 'Local user enumeration skipped (not applicable on Domain Controllers).'
}

# Local Password & Lockout Policy
try {
    $NetAccounts = net accounts 2>$null
    $MinLenLine  = ($NetAccounts | Select-String 'Minimum password length').ToString()
    $LockoutLine = ($NetAccounts | Select-String 'Lockout threshold').ToString()

    $MinLenVal  = [int]($MinLenLine -replace '\D+', '')
    $LockoutRaw = ($LockoutLine -split ':')[1].Trim()

    if ($MinLenVal -ge 8 -and $LockoutRaw -ne 'Never') {
        Add-AuditResult -ControlTheme 'User Access Control' `
            -CheckName 'Password & Brute-Force Lockout Policy' `
            -Status 'PASS' `
            -Details ("MinLength={0}, LockoutThreshold={1}" -f $MinLenVal, $LockoutRaw)
    } else {
        Add-AuditResult -ControlTheme 'User Access Control' `
            -CheckName 'Password & Brute-Force Lockout Policy' `
            -Status 'WARN' `
            -Details ("MinLength={0}, LockoutThreshold={1}" -f $MinLenVal, $LockoutRaw) `
            -Remediation 'Enforce minimum password length >= 8 (or >= 12 without MFA) and account lockout threshold <= 10.'
    }
} catch {
    Add-AuditResult -ControlTheme 'User Access Control' `
        -CheckName 'Password & Brute-Force Lockout Policy' `
        -Status 'WARN' `
        -Details 'Unable to parse local password policy.'
}

# ==============================================================================
# 4. MALWARE PROTECTION
# ==============================================================================
$ThirdPartyAvNames = @()
try {
    $AvProducts = Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName 'AntiVirusProduct' -ErrorAction Stop
    $ThirdPartyAvNames = @($AvProducts | Where-Object { $_.displayName -ne 'Windows Defender' } | Select-Object -ExpandProperty displayName)
} catch {
    # SecurityCenter2 is only present on client Windows SKUs
}

try {
    $MpStatus = Get-MpComputerStatus -ErrorAction Stop
    $RtpActive = $MpStatus.AntivirusEnabled -and $MpStatus.RealTimeProtectionEnabled
    $SigFresh  = $MpStatus.AntivirusSignatureAge -le 3

    if ($RtpActive -and $SigFresh) {
        Add-AuditResult -ControlTheme 'Malware Protection' `
            -CheckName 'Antivirus & Real-Time Scanning' `
            -Status 'PASS' `
            -Details ("Microsoft Defender active; signatures {0} day(s) old." -f $MpStatus.AntivirusSignatureAge)
    } elseif ($ThirdPartyAvNames.Count -gt 0) {
        Add-AuditResult -ControlTheme 'Malware Protection' `
            -CheckName 'Antivirus & Real-Time Scanning' `
            -Status 'PASS' `
            -Details ("Third-party AV registered: " + ($ThirdPartyAvNames -join ', '))
    } else {
        Add-AuditResult -ControlTheme 'Malware Protection' `
            -CheckName 'Antivirus & Real-Time Scanning' `
            -Status 'FAIL' `
            -Details ("Defender RTP={0}, SignatureAge={1}d, No third-party AV detected." -f $MpStatus.RealTimeProtectionEnabled, $MpStatus.AntivirusSignatureAge) `
            -Remediation 'Enable real-time malware protection and update antivirus definitions.'
    }

    if ($RtpActive) {
        if ($MpStatus.IsTamperProtected) {
            Add-AuditResult -ControlTheme 'Malware Protection' `
                -CheckName 'Defender Tamper Protection' `
                -Status 'PASS' `
                -Details 'Microsoft Defender Tamper Protection is enabled.'
        } else {
            Add-AuditResult -ControlTheme 'Malware Protection' `
                -CheckName 'Defender Tamper Protection' `
                -Status 'WARN' `
                -Details 'Microsoft Defender Tamper Protection is disabled.' `
                -Remediation 'Enable Tamper Protection via Microsoft Intune or Windows Security.'
        }
    }
} catch {
    if ($ThirdPartyAvNames.Count -gt 0) {
        Add-AuditResult -ControlTheme 'Malware Protection' `
            -CheckName 'Antivirus & Real-Time Scanning' `
            -Status 'PASS' `
            -Details ("Third-party AV registered: " + ($ThirdPartyAvNames -join ', '))
    } else {
        Add-AuditResult -ControlTheme 'Malware Protection' `
            -CheckName 'Antivirus & Real-Time Scanning' `
            -Status 'WARN' `
            -Details 'Unable to query Microsoft Defender status.'
    }
}

# ==============================================================================
# 5. SECURITY UPDATE MANAGEMENT
# ==============================================================================
try {
    $OsInfo = Get-CimInstance -ClassName 'Win32_OperatingSystem' -ErrorAction Stop
    $Ubr    = Get-SafeRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name 'UBR'
    $DispVer = Get-SafeRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name 'DisplayVersion'
    $FullBuild = if ($null -ne $Ubr) { "{0}.{1}" -f $OsInfo.BuildNumber, $Ubr } else { $OsInfo.BuildNumber }

    Add-AuditResult -ControlTheme 'Security Updates' `
        -CheckName 'Operating System Build' `
        -Status 'INFO' `
        -Details ("{0} ({1}, Build {2})" -f $OsInfo.Caption.Trim(), $DispVer, $FullBuild)
} catch {
    Add-AuditResult -ControlTheme 'Security Updates' `
        -CheckName 'Operating System Build' `
        -Status 'WARN' `
        -Details 'Unable to retrieve OS build metadata.'
}

# 14-Day Patch Window Check
try {
    $LatestHotFix = Get-HotFix -ErrorAction Stop |
        Where-Object { $_.InstalledOn } |
        Sort-Object -Property InstalledOn -Descending |
        Select-Object -First 1

    if ($LatestHotFix) {
        $DaysSincePatch = ($AuditTimestamp - $LatestHotFix.InstalledOn).Days
        if ($DaysSincePatch -le $MaxPatchAgeDays) {
            Add-AuditResult -ControlTheme 'Security Updates' `
                -CheckName 'Recent OS Security Patching' `
                -Status 'PASS' `
                -Details ("{0} installed {1} day(s) ago ({2})." -f $LatestHotFix.HotFixID, $DaysSincePatch, $LatestHotFix.InstalledOn.ToString('yyyy-MM-dd'))
        } else {
            Add-AuditResult -ControlTheme 'Security Updates' `
                -CheckName 'Recent OS Security Patching' `
                -Status 'FAIL' `
                -Details ("Last hotfix {0} was installed {1} day(s) ago (exceeds {2}-day CE v3.3 window)." -f $LatestHotFix.HotFixID, $DaysSincePatch, $MaxPatchAgeDays) `
                -Remediation 'Install pending Windows security updates within 14 days of release.'
        }
    } else {
        Add-AuditResult -ControlTheme 'Security Updates' `
            -CheckName 'Recent OS Security Patching' `
            -Status 'WARN' `
            -Details 'Get-HotFix returned no dated update records.'
    }
} catch {
    Add-AuditResult -ControlTheme 'Security Updates' `
        -CheckName 'Recent OS Security Patching' `
        -Status 'WARN' `
        -Details ("Unable to query hotfix history: " + $_.Exception.Message)
}

# Windows Update Service & Pending Reboot Check
try {
    $WuService = Get-Service -Name 'wuauserv' -ErrorAction Stop
    $CbsPending = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
    $WuPending  = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    $PendingReboot = $CbsPending -or $WuPending

    if ($WuService.StartType -eq 'Disabled') {
        Add-AuditResult -ControlTheme 'Security Updates' `
            -CheckName 'Update Service & Reboot State' `
            -Status 'FAIL' `
            -Details 'Windows Update service (wuauserv) is Disabled.' `
            -Remediation 'Set wuauserv startup type to Manual or Automatic.'
    } elseif ($PendingReboot) {
        Add-AuditResult -ControlTheme 'Security Updates' `
            -CheckName 'Update Service & Reboot State' `
            -Status 'WARN' `
            -Details 'Updates are staged and awaiting a system reboot.' `
            -Remediation 'Reboot the endpoint so pending security updates take effect.'
    } else {
        Add-AuditResult -ControlTheme 'Security Updates' `
            -CheckName 'Update Service & Reboot State' `
            -Status 'PASS' `
            -Details ("wuauserv StartType={0}; no pending OS reboot." -f $WuService.StartType)
    }
} catch {
    Add-AuditResult -ControlTheme 'Security Updates' `
        -CheckName 'Update Service & Reboot State' `
        -Status 'WARN' `
        -Details 'Unable to inspect Windows Update service status.'
}

# ==============================================================================
# EXPORTS & SUMMARY OUTPUT
# ==============================================================================
if ($ExportCsv) {
    $Results | Export-Csv -Path $ExportCsv -NoTypeInformation -Encoding UTF8
    Write-Verbose "Exported CSV report to $ExportCsv"
}

if ($ExportJson) {
    $Results | ConvertTo-Json -Depth 4 | Set-Content -Path $ExportJson -Encoding UTF8
    Write-Verbose "Exported JSON report to $ExportJson"
}

if ($ExportHtml) {
    Add-Type -AssemblyName System.Web -ErrorAction SilentlyContinue
    $PassCount = @($Results | Where-Object { $_.Status -eq 'PASS' }).Count
    $FailCount = @($Results | Where-Object { $_.Status -eq 'FAIL' }).Count
    $WarnCount = @($Results | Where-Object { $_.Status -eq 'WARN' }).Count

    $RowsHtml = foreach ($Row in $Results) {
        $BadgeColor = switch ($Row.Status) {
            'PASS' { '#15803d' }
            'FAIL' { '#b91c1c' }
            'WARN' { '#b45309' }
            default { '#334155' }
        }
        $ThemeEsc = [System.Net.WebUtility]::HtmlEncode($Row.ControlTheme)
        $CheckEsc = [System.Net.WebUtility]::HtmlEncode($Row.CheckName)
        $DetEsc   = [System.Net.WebUtility]::HtmlEncode($Row.Details)
        $RemEsc   = [System.Net.WebUtility]::HtmlEncode($Row.Remediation)

        "<tr><td>$ThemeEsc</td><td><strong>$CheckEsc</strong></td><td><span style='background:$BadgeColor;color:#fff;padding:2px 8px;border-radius:4px;font-weight:bold;font-size:12px;'>$($Row.Status)</span></td><td>$DetEsc</td><td>$RemEsc</td></tr>"
    }

    $HtmlContent = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Cyber Essentials Endpoint Audit - $ComputerName</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 24px; color: #1e293b; background: #f8fafc; }
  h1 { margin-bottom: 4px; }
  .meta { color: #64748b; margin-bottom: 20px; font-size: 14px; }
  .cards { display: flex; gap: 16px; margin-bottom: 24px; }
  .card { background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px 20px; min-width: 110px; }
  .card .num { font-size: 24px; font-weight: 700; }
  table { width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e2e8f0; }
  th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #e2e8f0; font-size: 13px; vertical-align: top; }
  th { background: #f1f5f9; font-weight: 600; }
</style>
</head>
<body>
  <h1>Cyber Essentials v3.3 Endpoint Audit</h1>
  <div class="meta">Host: <strong>$ComputerName</strong> | Generated: $($AuditTimestamp.ToString('yyyy-MM-dd HH:mm:ss'))</div>
  <div class="cards">
    <div class="card"><div class="num" style="color:#15803d;">$PassCount</div><div>Passed</div></div>
    <div class="card"><div class="num" style="color:#b91c1c;">$FailCount</div><div>Failed</div></div>
    <div class="card"><div class="num" style="color:#b45309;">$WarnCount</div><div>Warnings</div></div>
  </div>
  <table>
    <thead><tr><th>Control Theme</th><th>Check</th><th>Status</th><th>Details</th><th>Remediation</th></tr></thead>
    <tbody>$($RowsHtml -join "`n")</tbody>
  </table>
</body>
</html>
"@
    Set-Content -Path $ExportHtml -Value $HtmlContent -Encoding UTF8
    Write-Verbose "Exported HTML report to $ExportHtml"
}

if ($PassThru) {
    return $Results
} else {
    $PassTotal = @($Results | Where-Object { $_.Status -eq 'PASS' }).Count
    $FailTotal = @($Results | Where-Object { $_.Status -eq 'FAIL' }).Count
    $WarnTotal = @($Results | Where-Object { $_.Status -eq 'WARN' }).Count

    Write-Host "`nCyber Essentials v3.3 Audit Summary [$ComputerName] - PASS: $PassTotal | FAIL: $FailTotal | WARN: $WarnTotal" -ForegroundColor Cyan
    $Results | Format-Table -Property ControlTheme, CheckName, Status, Details -AutoSize
}
