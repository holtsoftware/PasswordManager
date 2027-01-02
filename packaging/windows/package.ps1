# Collects everything the app needs into one folder, checks that it starts, and makes the installer.
# Run from a Visual Studio developer prompt with Qt in PATH, after building.
param(
    [Parameter(Mandatory)] [string] $Build,   # the build folder
    [Parameter(Mandatory)] [string] $KfPrefix # where Kirigami and the Breeze icons are installed
)
$ErrorActionPreference = 'Stop'
$source = Resolve-Path "$PSScriptRoot/../.."
$stage = "$Build/stage"
if (Test-Path $stage) { Remove-Item -Recurse $stage }
New-Item -ItemType Directory $stage | Out-Null

function Run { param([string] $Program, [string[]] $Arguments)
    & $Program @Arguments
    if ($LASTEXITCODE) { throw "$Program failed with exit code $LASTEXITCODE" }
}

Copy-Item "$Build/bin/passwordmanager.exe", "$Build/bin/passwordmanager-browser.exe", "$Build/bin/passwordmanager-passkeys.exe", "$Build/bin/pmcore.dll" $stage
Copy-Item "$Build/bin/libcrypto-3-x64.dll" $stage
Copy-Item "$KfPrefix/bin/*.dll" $stage
Copy-Item "$env:VCToolsRedistDir/x64/Microsoft.VC*.CRT/*.dll" $stage
Copy-Item "$Build/browser/chromium/*.json" "$stage/browser-chromium.json"
Copy-Item "$Build/browser/firefox/*.json" "$stage/browser-firefox.json"
Run windeployqt (@('--release', '--no-translations', '--no-compiler-runtime', '--no-system-d3d-compiler',
    '--qmldir', "$source/app/qml", '--qmlimport', "$KfPrefix/lib/qml",
    "$stage/passwordmanager.exe", "$stage/passwordmanager-browser.exe", "$stage/passwordmanager-passkeys.exe") + (Get-ChildItem "$stage/Kirigami*.dll").FullName)
if (-not (Test-Path "$stage/qml/org/kde/kirigami")) { throw 'Kirigami was not included' }

# It has to start without anything from the build machine.
$before = $env:PATH, $env:QML_IMPORT_PATH, $env:QT_PLUGIN_PATH
try {
    $env:PATH = "$env:SystemRoot\System32;$env:SystemRoot"
    $env:QML_IMPORT_PATH = $env:QT_PLUGIN_PATH = $null
    $app = Start-Process "$stage/passwordmanager.exe" -PassThru -RedirectStandardError "$Build/start.log"
    if ($app.WaitForExit(15000)) { Get-Content "$Build/start.log"; throw "The packaged app closed with exit code $($app.ExitCode)" }
    try { # a picture of it, to look at
        Add-Type -AssemblyName System.Windows.Forms, System.Drawing
        $area = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
        $image = [System.Drawing.Bitmap]::new($area.Width, $area.Height)
        [System.Drawing.Graphics]::FromImage($image).CopyFromScreen($area.Location, [System.Drawing.Point]::Empty, $area.Size)
        New-Item -ItemType Directory -Force "$Build/screenshots" | Out-Null
        $image.Save("$(Resolve-Path "$Build/screenshots")\packaged.png")
    } catch { Write-Warning "No screenshot: $_" }
    Stop-Process $app
    $app.WaitForExit()
} finally {
    $env:PATH, $env:QML_IMPORT_PATH, $env:QT_PLUGIN_PATH = $before
}

$version = (Select-String -Path "$source/CMakeLists.txt" -Pattern 'project\(PasswordManager VERSION ([\d.]+)').Matches[0].Groups[1].Value
$iscc = "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe"
Run $iscc @("/DStage=$(Resolve-Path $stage)", "/DVersion=$version", "/O$(Resolve-Path $Build)", "$PSScriptRoot/installer.iss")
