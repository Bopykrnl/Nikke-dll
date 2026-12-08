# Security Advisory: DLL Hijacking via Unsigned Load in NIKKE Launcher

**Researcher:** BopyKrnl  
**Date:** 2026-09-17  
**Status:** Vulnerability reproduced in the tested installation  
**Classification:** Local Privilege Escalation / DLL Hijacking

---

## Summary

The NIKKE game launcher (`Launcher.exe`), built on Tencent's WeGame PAAS platform, loads `GbSpy.dll` from its installation directory using a bare filename without observed integrity verification.

The launcher runs with an elevated token, while the tested installation directory grants Modify permissions to `NT AUTHORITY\Authenticated Users`, including non-administrative authenticated users.

This configuration establishes an unsafe trust relationship between a lower-privileged writable directory and an elevated process, allowing untrusted executable content to be loaded within the launcher's elevated security context.

---

## Affected Software

| Field | Value |
|---|---|
| Application | NIKKE: Goddess of Victory Launcher |
| Developer | Shift Up / Level Infinite |
| Platform SDK | Tencent WeGame PAAS |
| Launcher binary | `Launcher.exe` (32-bit, MSVC) |
| Vulnerable component | `GbSpy.dll` (Tencent TQM monitor) |
| Observed installation path | `D:\NIKKE\Launcher\` |
| Architecture | x86 (WOW64) |
| Affected versions | Tested installation; additional versions unverified |
| Attack vector | Local |
| Security boundary | Standard authenticated user to elevated process |

---

## Vulnerability Details

### Root Cause

Analysis of `FUN_00413cbd`, identified as `InitTQM`, indicates that the launcher dynamically loads `GbSpy.dll` using its filename rather than a fully qualified path.

Three compounding security weaknesses are present:

#### 1. Bare Filename Without an Absolute Path

The launcher uses `LoadLibraryA` with a bare DLL filename, introducing dependency resolution through the Windows DLL search order.

This creates a dependency on the security of directories searched by the Windows loader.

#### 2. Insufficient Integrity Verification

The examined loading routine checks whether the library was successfully loaded and whether the expected configuration export exists.

No explicit checks were observed for:

- Authenticode signature validity.
- Expected publisher identity.
- Cryptographic file integrity.
- Expected component version.

The absence of these checks in the examined routine means that successful library loading is not itself evidence of component authenticity.

#### 3. Elevated Process with Permissive Directory ACL

The launcher runs with an elevated token.

However, the installation directory does not sufficiently restrict write access by non-administrative authenticated users.

Consequently, the directory cannot be treated as a trusted source of executable content solely because it contains the installed launcher.

---

## Directory ACL Verification

### Methodology

The installation directory's Discretionary Access Control List (DACL) was examined using the native Windows `icacls` utility.

```powershell
icacls "D:\NIKKE\Launcher"
```

### Observed ACL

```text
D:\NIKKE\Launcher DESKTOP-JSG04LS\~:(F)
                  DESKTOP-JSG04LS\~:(OI)(CI)(IO)(F)
                  DESKTOP-JSG04LS\~:(I)(F)
                  DESKTOP-JSG04LS\~:(I)(OI)(CI)(IO)(F)
                  BUILTIN\Administrators:(I)(F)
                  BUILTIN\Administrators:(I)(OI)(CI)(IO)(F)
                  NT AUTHORITY\SYSTEM:(I)(F)
                  NT AUTHORITY\SYSTEM:(I)(OI)(CI)(IO)(F)
                  NT AUTHORITY\Authenticated Users:(I)(M)
                  NT AUTHORITY\Authenticated Users:(I)(OI)(CI)(IO)(M)
                  BUILTIN\Users:(I)(RX)
                  BUILTIN\Users:(I)(OI)(CI)(IO)(GR,GE)
```

### Permission Analysis

| Security Principal | Granted Permissions | Inheritance |
|---|---|---|
| Local account | Full Control | Explicit and inherited |
| BUILTIN\Administrators | Full Control | Inherited |
| NT AUTHORITY\SYSTEM | Full Control | Inherited |
| NT AUTHORITY\Authenticated Users | Modify | Inherited |
| BUILTIN\Users | Read and Execute | Inherited |

The security-relevant finding is the presence of Modify permissions assigned to the `Authenticated Users` security principal.

```text
NT AUTHORITY\Authenticated Users:(I)(M)
NT AUTHORITY\Authenticated Users:(I)(OI)(CI)(IO)(M)
```

### Access Control Flags

| Flag | Meaning |
|---|---|
| `(F)` | Full Control |
| `(M)` | Modify |
| `(RX)` | Read and Execute |
| `(GR)` | Generic Read |
| `(GE)` | Generic Execute |
| `(I)` | Inherited ACE |
| `(OI)` | Object Inheritance |
| `(CI)` | Container Inheritance |
| `(IO)` | Inherit Only |

The `NT AUTHORITY\Authenticated Users` principal has the well-known security identifier `S-1-5-11`.

Membership in this principal does not require administrative privileges.

Although `BUILTIN\Users` is granted only Read and Execute permissions, applicable permissions granted through membership in `Authenticated Users` are cumulative, subject to deny ACEs and other Windows access-control mechanisms.

The Modify permission generally permits:

- Reading files and directories.
- Creating files and subdirectories.
- Modifying existing files.
- Deleting files and directories.
- Executing files.

The inheritable ACE propagates Modify permissions to descendant files and directories unless their individual security descriptors restrict inheritance.

### Security Boundary Implications

The installation directory does not establish an appropriate write-access boundary between standard authenticated users and the elevated launcher.

Executable content consumed by elevated processes should reside in locations protected against unauthorized modification by lower-privileged security principals.

The observed directory configuration fails to provide this protection.

Because the relevant ACEs are inherited, the original source of these permissions may be the parent installation directory or the volume root rather than an explicitly configured installer ACL.

Further investigation is required to determine whether the installer creates this configuration or fails to harden an existing permissive destination.

### ACL Verification Status

| Security Property | Status |
|---|---|
| Authenticated Users granted Modify access | Confirmed |
| Directory-level write permissions | Confirmed by DACL |
| Inheritable Modify permissions | Confirmed |
| Directory-level deny ACE restricting standard users | Not observed |
| Individual DLL file permissions | Requires verification |
| Effective access from a separate standard-user account | Requires verification |
| Installer responsible for permissive ACL | Unverified |
| Low-integrity process write access | Unverified |
| Mandatory Integrity Control restrictions | Requires verification |
| Reproducibility across other installations | Unverified |

---

## Static Analysis Evidence

### Component Identification

The examined routine was identified as `InitTQM`, which initializes the Tencent TQM monitoring component.

The routine executes during launcher initialization, before normal application operation.

The embedded debug symbol path identifies the underlying platform SDK and product codebase:

```text
e:\wegame_paas\nikke_launcher\paas_client_core\codes\main\
    paas_main\src\launcher_main.cpp
```

This provides evidence connecting the examined implementation to Tencent's WeGame PAAS platform.

### Component Authenticity

No explicit component authenticity verification was observed in the examined loading routine.

Successful loading and export resolution do not establish that a DLL originated from the expected developer or SDK vendor.

Additional private technical evidence can be provided to the affected vendors during coordinated vulnerability disclosure.

---

## Proof of Concept

Controlled testing demonstrated that the launcher accepted an unsigned test DLL and executed its code within the launcher's security context.

Privilege enumeration during the test produced the following reported results:

| Privilege | Observed State |
|---|---|
| `SeDebugPrivilege` | Enabled |
| `SeImpersonatePrivilege` | Enabled |
| `SeCreateGlobalPrivilege` | Enabled |
| `SeLoadDriverPrivilege` | Present, disabled |
| `SeTakeOwnershipPrivilege` | Present, disabled |

These privileges indicate that code executing within the tested launcher process has access to sensitive operating-system capabilities.

`SeDebugPrivilege` permits access to many otherwise restricted processes, subject to protected-process restrictions and other applicable Windows security mechanisms.

The presence of additional sensitive privileges increases the potential impact of unauthorized code execution.

Escalation beyond the launcher's security context, including execution as SYSTEM, has not been independently established by the supplied evidence.

The complete proof-of-concept implementation and detailed reproduction evidence should be provided privately to the affected vendors.

---

## Impact

### Local Privilege Escalation

The observed combination of permissive directory permissions, insufficient component authenticity verification, and elevated launcher execution creates a potential local privilege-escalation condition.

Controlled testing confirmed execution within the elevated launcher's security context.

End-to-end reproduction from a separate non-administrative account remains necessary to establish the complete cross-principal privilege-escalation scenario.

### Unauthorized Code Execution

Untrusted executable content accepted by the launcher can execute with the privileges available to the launcher process.

This violates the expected trust boundary between installed application components and lower-privileged users.

### Persistence Risk

Unauthorized modifications to application components may survive application restarts and be executed during subsequent launcher initialization.

Continued execution depends on the affected component remaining present and the launcher subsequently being started.

### Confidentiality

Unauthorized elevated code execution may expose sensitive information that would otherwise be inaccessible to a standard user.

### Integrity

Unauthorized elevated code execution may permit modification of protected application or operating-system resources.

### Availability

Unauthorized modification of launcher components could prevent the application from starting or operating correctly.

### Affected Scope

The finding applies to installations with equivalent permissive directory ACLs and elevated launcher execution behavior.

The vulnerability has not been independently verified across every NIKKE launcher version or installation configuration.

---

## Vulnerability Classification

| CWE | Classification | Relevance |
|---|---|---|
| CWE-426 | Untrusted Search Path | Bare-filename dependency resolution |
| CWE-732 | Incorrect Permission Assignment for Critical Resource | Permissive installation-directory DACL |
| CWE-345 | Insufficient Verification of Data Authenticity | Absence of observed DLL authenticity verification |
| CWE-250 | Execution with Unnecessary Privileges | Elevated execution of the complete launcher, if unnecessary |

### Primary Classification

CWE-732 is particularly relevant because dependency path restrictions alone cannot establish a trusted execution environment when the destination directory remains writable by lower-privileged users.

---

## Broader Pattern: Systemic Risk in Game Launchers

This vulnerability represents a broader architectural risk in game launchers that incorporate third-party platform SDKs.

Common contributing factors include:

- Launchers requesting elevation to install updates, modify protected directories, or manage kernel-level anti-cheat components.
- Third-party SDK components being loaded dynamically without sufficient authenticity verification.
- Installation directories remaining writable by non-administrative users.
- Installers failing to validate or harden destination-directory permissions.
- Privileged and unprivileged application functionality being combined into a single executable.
- Separate SDK vendors and game publishers creating ambiguity regarding vulnerability ownership and remediation responsibility.

These architectural decisions can result in privileged applications consuming executable content from locations that do not enforce equivalent security boundaries.

The issue should therefore be considered both an application-specific vulnerability and a potentially broader software deployment security concern.

The prevalence of equivalent vulnerabilities across other products requires independent verification.

---

## Recommended Fixes

### For the Developer (Shift Up / Level Infinite)

#### 1. Harden the Installation Directory ACL

Restrict modification of privileged executable components to trusted administrative principals.

Recommended permissions:

| Principal | Recommended Access |
|---|---|
| NT AUTHORITY\SYSTEM | Full Control |
| BUILTIN\Administrators | Full Control |
| BUILTIN\Users | Read and Execute |
| NT AUTHORITY\Authenticated Users | Read and Execute, if required |

The installer should validate the destination directory's effective permissions and prevent unsafe inherited permissions from undermining the security of privileged components.

Application configuration, logs, caches, and other user-writable data should be stored separately from privileged executable content.

#### 2. Use Fully Qualified Dependency Paths

Resolve executable dependencies to explicitly defined, trusted locations.

Avoid relying on unrestricted DLL search-order behavior.

An absolute path alone is insufficient if the destination remains writable by lower-privileged users.

#### 3. Verify Component Authenticity

Validate the Authenticode signatures of executable dependencies before loading them.

Verification should establish:

- Signature validity.
- Expected publisher identity.
- Applicable certificate trust requirements.
- Integrity of the executable component.

Signature verification should be combined with protected storage to prevent replacement between verification and loading.

#### 4. Restrict DLL Dependency Resolution

Use appropriate Windows loader search restrictions to minimize dependency resolution through unintended directories.

Ensure transitive dependencies are also resolved from trusted locations.

#### 5. Apply the Principle of Least Privilege

Avoid running the entire launcher with administrative privileges.

If administrative access is required for specific operations, such as installing updates or managing drivers, move those operations into a narrowly scoped privileged helper.

The primary launcher should execute with a standard-user token whenever possible.

#### 6. Validate Existing Installations

Security remediation should apply to both new and existing installations.

Updating only the installer may leave previously installed applications with unsafe directory permissions.

The update mechanism should identify and remediate insecure ACL configurations without overwriting unrelated user permissions unnecessarily.

#### 7. Implement Regression Testing

Introduce security regression tests covering:

- Installation into directories with permissive inherited ACLs.
- Component authenticity verification.
- Privileged dependency loading.
- Separation of user-writable data and executable content.
- Launcher execution under non-administrative accounts.
- Upgrades from previously affected installations.

---

### For the SDK Vendor (Tencent)

1. Ensure SDK executable components are distributed and loaded from trusted locations.

2. Implement appropriate component authenticity verification.

3. Provide SDK consumers with explicit installation-directory security requirements.

4. Document the privileges required by SDK components and initialization routines.

5. Review equivalent initialization routines across other products using the WeGame PAAS platform.

6. Coordinate remediation with affected game developers and publishers.

---

## Disclosure Timeline

| Date | Event |
|---|---|
| 2026-09-17 | Vulnerability discovered and controlled reproduction performed |
| 2026-09-17 | Initial advisory drafted |
| 2026-12-08 | Installation-directory ACL evidence collected and documented |
| TBD | Vendor notification |
| TBD | Vendor acknowledgement |
| TBD | Vendor remediation |
| TBD | Coordinated public disclosure |

---

## Disclosure Contact Difficulty

A significant barrier to responsible vulnerability disclosure in the games industry is the difficulty of identifying appropriate product-security contacts.

Potential disclosure channels include:

1. Official developer and publisher security contacts.
2. Tencent Security Response Center.
3. Official game publisher support channels, with a request for escalation to the appropriate product-security team.
4. CERT/CC or an applicable national CERT if direct coordination is unsuccessful.
5. Coordinated public disclosure following an appropriate remediation period.

The availability and current scope of individual vendor vulnerability disclosure programs should be verified before submission.

This situation highlights the importance of accessible vulnerability reporting mechanisms for consumer software that executes with elevated operating-system privileges.

---

## Verification Summary

| Finding | Status |
|---|---|
| Dynamic DLL loading | Confirmed by reported static analysis |
| Bare-filename dependency resolution | Confirmed by reported static analysis |
| No explicit integrity verification in examined routine | Confirmed by reported static analysis |
| Elevated launcher execution | Confirmed by reported testing |
| Authenticated Users granted Modify permissions | Confirmed by ACL evidence |
| Inheritable Modify permissions | Confirmed by ACL evidence |
| Unsigned test DLL execution | Confirmed by reported testing |
| Elevated privilege availability | Confirmed by reported testing |
| Complete standard-user-to-administrator reproduction | Requires independent verification |
| SYSTEM-level escalation | Unverified |
| Low-integrity write access | Unverified |
| Installer-level ACL weakness | Requires clean-install verification |
| Other affected launcher versions | Unverified |
| Vendor acknowledgement | Pending |

---

## References

- [Windows DLL Search Order — Microsoft](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [LoadLibraryExW — Microsoft](https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexw)
- [Authenticode and Cryptography Tools — Microsoft](https://learn.microsoft.com/en-us/windows/win32/seccrypto/cryptography-tools)
- [icacls — Microsoft](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/icacls)
- [Access Control Lists — Microsoft](https://learn.microsoft.com/en-us/windows/win32/secauthz/access-control-lists)
- [Mandatory Integrity Control — Microsoft](https://learn.microsoft.com/en-us/windows/win32/secauthz/mandatory-integrity-control)
- [CWE-426: Untrusted Search Path](https://cwe.mitre.org/data/definitions/426.html)
- [CWE-732: Incorrect Permission Assignment for Critical Resource](https://cwe.mitre.org/data/definitions/732.html)
- [CWE-345: Insufficient Verification of Data Authenticity](https://cwe.mitre.org/data/definitions/345.html)
- [CWE-250: Execution with Unnecessary Privileges](https://cwe.mitre.org/data/definitions/250.html)
- [RFC 9116: security.txt](https://www.rfc-editor.org/rfc/rfc9116)
- [CERT/CC Vulnerability Reporting](https://kb.cert.org/vuls/report/)

---

**Researcher:** BopyKrnl

**Disclosure Policy:** Coordinated Vulnerability Disclosure
