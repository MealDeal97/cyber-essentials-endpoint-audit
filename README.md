# Cyber Essentials Endpoint Audit

PowerShell audit script to evaluate Windows workstations and servers against the five technical control themes in the **UK NCSC Cyber Essentials v3.3 (Danzell)** standard.

Designed for PowerShell 5.1 and PowerShell 7+ with zero third-party module dependencies.

## Checks Performed

1. **Firewalls**
   - Verifies Domain, Private, and Public Windows Defender Firewall profiles are enabled.
   - Confirms default inbound connections are blocked across all profiles.
   - Checks Remote Desktop (RDP) exposure and Network Level Authentication (NLA).
2. **Secure Configuration**
   - Checks Windows LAPS or legacy LAPS policy configuration.
   - Verifies AutoRun and AutoPlay are disabled across all drive types (`NoDriveTypeAutoRun = 255`).
   - Checks interactive machine inactivity lock timeout (`<= 600` seconds).
   - Verifies legacy SMBv1 server protocol is disabled.
   - Checks OS volume BitLocker encryption protection status.
   - Verifies LSA Protection (`RunAsPPL`) is enabled.
3. **User Access Control**
   - Confirms User Account Control (UAC) is enabled.
   - Verifies the built-in `Guest` account is disabled.
   - Enumerates local `Administrators` group membership (with ADSI fallback for Entra ID SIDs) against a configurable threshold.
   - Flags stale enabled local user accounts.
   - Checks minimum password length and account lockout brute-force protection.
4. **Malware Protection**
   - Checks Microsoft Defender real-time protection and signature freshness (`<= 3` days), with WMI `SecurityCenter2` fallback for third-party endpoint protection.
   - Verifies Microsoft Defender Tamper Protection status.
5. **Security Update Management**
   - Captures OS edition, display version, and UBR build number.
   - Verifies recent OS hotfix installation within the 14-day Cyber Essentials v3.3 patching window.
   - Checks Windows Update service (`wuauserv`) startup state and flags pending reboots.

## Usage

Run from an elevated PowerShell session:

```powershell
.\Invoke-CyberEssentialsAudit.ps1
