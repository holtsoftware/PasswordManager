# Makes the package that lets Windows 11 use our passkeys. It only has a description: the programs stay where the
# installer put them. Windows only installs it if it is signed by someone that the computer trusts.
param(
    [Parameter(Mandatory)] [string] $Build,  # the build folder
    [Parameter(Mandatory)] [string] $Output  # the .msix file to make
)
$ErrorActionPreference = 'Stop'
$source = Resolve-Path "$PSScriptRoot/../.."
$folder = "$Build/passkeys-package"
if (Test-Path $folder) { Remove-Item -Recurse $folder }
New-Item -ItemType Directory $folder | Out-Null
Copy-Item "$Build/browser/package/AppxManifest.xml" $folder
Add-Type -AssemblyName System.Drawing
[System.Drawing.Icon]::new("$source/app/data/passwordmanager.ico", 256, 256).ToBitmap().Save("$(Resolve-Path $folder)\logo.png")
$sdk = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\10.*\x64\makeappx.exe" | Sort-Object FullName | Select-Object -Last 1
& $sdk.FullName pack /o /nv /d $folder /p $Output
if ($LASTEXITCODE) { throw "makeappx failed with exit code $LASTEXITCODE" }
