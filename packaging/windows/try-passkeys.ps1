# Installs the passkey package with a certificate that is made up for this, and tries it. Only for test computers: it makes
# the computer trust that certificate. Needs an administrator.
param([Parameter(Mandatory)] [string] $Build)
$ErrorActionPreference = 'Stop'
$stage = (Resolve-Path "$Build/stage").Path
$msix = "$((Resolve-Path $Build).Path)\passkeys-test.msix"
"Windows $([Environment]::OSVersion.Version), $((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR)"
& "$PSScriptRoot/passkeys-package.ps1" -Build $Build -Output $msix
$certificate = New-SelfSignedCertificate -Type Custom -Subject 'CN=holtsoftware' -KeyUsage DigitalSignature -CertStoreLocation Cert:\CurrentUser\My `
    -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3', '2.5.29.19={text}') -NotAfter (Get-Date).AddDays(2)
Export-Certificate -Cert $certificate -FilePath "$Build/test.cer" | Out-Null
Import-Certificate -FilePath "$Build/test.cer" -CertStoreLocation Cert:\LocalMachine\TrustedPeople | Out-Null
$signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\10.*\x64\signtool.exe" | Sort-Object FullName | Select-Object -Last 1
& $signtool.FullName sign /fd SHA256 /sha1 $certificate.Thumbprint $msix
if ($LASTEXITCODE) { throw "signtool failed with exit code $LASTEXITCODE" }
Add-AppxPackage -Path $msix -ExternalLocation $stage
Get-AppxPackage holtsoftware.PasswordManager | Format-List Name, PackageFullName, Status, InstallLocation, SignatureKind

# It calls our program as Windows would, except that it can't sign for Windows. So that has to be refused.
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
[StructLayout(LayoutKind.Sequential)] public struct Request {
    public IntPtr window; public Guid transaction; public int signatureSize; public IntPtr signature; public int type; public int size; public IntPtr bytes;
}
[StructLayout(LayoutKind.Sequential)] public struct Response { public int size; public IntPtr bytes; }
[ComImport, Guid("d26bcf6f-b54c-43ff-9f06-d5bf148625f7"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
public interface IPluginAuthenticator {
    [PreserveSig] int MakeCredential(ref Request request, out Response response);
    [PreserveSig] int GetAssertion(ref Request request, out Response response);
    [PreserveSig] int CancelOperation(IntPtr request);
    [PreserveSig] int GetLockStatus(out int status);
}
public static class Caller {
    public static string Try() {
        object o = Activator.CreateInstance(Type.GetTypeFromCLSID(new Guid("2c0f6c5e-9a41-4f0b-b36d-510e7a94d823")));
        var plugin = (IPluginAuthenticator)o;
        int locked;
        int lockResult = plugin.GetLockStatus(out locked);
        IntPtr junk = Marshal.AllocCoTaskMem(64);
        var request = new Request { transaction = Guid.NewGuid(), signatureSize = 64, signature = junk, type = 1, size = 64, bytes = junk };
        Response response;
        int result = plugin.GetAssertion(ref request, out response);
        return string.Format("lock status 0x{0:x8} {1}, unsigned request 0x{2:x8}", lockResult, locked, result);
    }
}
'@
function Ask($what) { # a program without a console
    $p = Start-Process "$stage/passwordmanager-passkeys.exe" $what -PassThru -Wait -RedirectStandardOutput "$Build/passkeys.log"
    "$(Get-Content "$Build/passkeys.log") (exit code $($p.ExitCode))"
}
try { $call = [Caller]::Try() } catch { $call = "failed: $_" }
"Calling it: $call"
$refused = $call -eq 'lock status 0x00000000 0, unsigned request 0x80090006' # NTE_BAD_SIGNATURE
# Windows Server answers these with 0x80004001: it has no passkey providers.
Ask '--state'
$added = Ask '--add'
$added
Ask '--state'
Ask '--remove'
Get-AppxPackage holtsoftware.PasswordManager | Remove-AppxPackage
if (-not $refused) { throw 'The request that Windows did not sign was not refused as it should be' }
exit 0
