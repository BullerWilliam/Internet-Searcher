$ErrorActionPreference = 'Stop'

$repo = $PSScriptRoot
$vswhere = 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe'
$vsInstall = if (Test-Path -LiteralPath $vswhere) {
    & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
} else { $null }
$vsDevCmd = if ($vsInstall) { Join-Path $vsInstall 'Common7\Tools\VsDevCmd.bat' }
$compiler = if ($vsInstall) {
    & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -find 'VC\Tools\MSVC\*\bin\Hostx64\x86\cl.exe' | Select-Object -First 1
} else { $null }
$source = Join-Path $repo 'extension\native\QtScannerExtension.cpp'
$moduleDef = Join-Path $repo 'extension\native\AIPSInsights.def'
$nativeOut = Join-Path $repo 'dist\extension'
$launcher = Join-Path $repo 'extension\launcher\AIPSLauncher.csproj'
$mcpServer = Join-Path $repo 'extension\mcp\AdvancedIPScannerMcp.csproj'
$qtDevKit = Join-Path $env:LOCALAPPDATA 'Temp\AIPSQtSource\qtbase'
$osIconSource = Join-Path $repo 'extension\native\os_icons'
$osIconOutput = Join-Path $nativeOut 'os_icons'
$osIconFiles = @('linux.png', 'apple.png', 'windows.png', 'android.png', 'chromeos.png', 'harmonyos.png', 'wearos.png', 'tizen.png', 'fireos.png', 'webos.png', 'freertos.png', 'freebsd.png')

if (-not $vsInstall -or -not (Test-Path -LiteralPath $vsDevCmd) -or -not (Test-Path -LiteralPath $compiler)) {
    throw 'Visual Studio 2022 C++ Build Tools are required. Install the Native Desktop C++ workload and rerun build.ps1.'
}
if (-not (Test-Path -LiteralPath $source) -or -not (Test-Path -LiteralPath $moduleDef) -or -not (Test-Path -LiteralPath $launcher) -or -not (Test-Path -LiteralPath $mcpServer)) {
    throw 'The extension source, launcher project, or MCP project is missing.'
}
if (-not (Test-Path -LiteralPath (Join-Path $qtDevKit 'includeCompat\QtCore\qglobal.h')) -or
    -not (Test-Path -LiteralPath (Join-Path $qtDevKit 'exports\Qt5Widgets.lib'))) {
    throw 'Qt 5.6.3 development headers and import libraries are missing from the AIPSQtSource build cache.'
}
New-Item -ItemType Directory -Force -Path $nativeOut | Out-Null

Push-Location $nativeOut
try {
    $compilerArgs = @(
        '/nologo', '/LD', '/EHsc', '/std:c++17', '/DUNICODE', '/D_UNICODE', '/utf-8', '/O2', '/W3',
        "/I$(Join-Path $qtDevKit 'includeCompat')", "/I$(Join-Path $qtDevKit 'includeCompat\QtCore')",
        "/I$(Join-Path $qtDevKit 'includeCompat\QtGui')", "/I$(Join-Path $qtDevKit 'includeCompat\QtWidgets')",
        "/I$(Join-Path $qtDevKit 'include')", "/Fo$nativeOut\QtScannerExtension.obj", "/Fd$nativeOut\QtScannerExtension.pdb", $source,
        '/link', '/nologo', '/MACHINE:X86', '/SUBSYSTEM:WINDOWS',
        "/OUT:$nativeOut\AIPSInsightsQt.dll", "/IMPLIB:$nativeOut\AIPSInsightsQt.lib", "/DEF:$moduleDef",
        (Join-Path $qtDevKit 'exports\Qt5Core.lib'), (Join-Path $qtDevKit 'exports\Qt5Gui.lib'), (Join-Path $qtDevKit 'exports\Qt5Widgets.lib'),
<<<<<<< HEAD
<<<<<<< HEAD
        'Comctl32.lib', 'Iphlpapi.lib', 'Ws2_32.lib', 'Winhttp.lib', 'Dnsapi.lib', 'Crypt32.lib', 'Ole32.lib', 'Windowscodecs.lib', 'User32.lib', 'Gdi32.lib'
=======
        'Comctl32.lib', 'Iphlpapi.lib', 'Ws2_32.lib', 'Winhttp.lib', 'Dnsapi.lib', 'User32.lib', 'Gdi32.lib'
>>>>>>> parent of d2e12cf (f)
=======
        'Comctl32.lib', 'Iphlpapi.lib', 'Ws2_32.lib', 'Winhttp.lib', 'Dnsapi.lib', 'User32.lib', 'Gdi32.lib'
>>>>>>> parent of d2e12cf (f)
    )
    $clLine = ($compilerArgs | ForEach-Object { '"' + $_.Replace('"', '\"') + '"' }) -join ' '
    $line = '"' + $vsDevCmd + '" -arch=x86 -host_arch=x64 >nul && cl ' + $clLine
    & cmd.exe /d /c $line
    if ($LASTEXITCODE -ne 0) { throw "Native extension build failed with exit code $LASTEXITCODE." }
}
finally { Pop-Location }

dotnet publish $launcher -c Release -r win-x86 --self-contained true -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=true -o (Join-Path $repo 'dist')
if ($LASTEXITCODE -ne 0) { throw "Launcher publish failed with exit code $LASTEXITCODE." }

dotnet publish $mcpServer -c Release -r win-x86 --self-contained true -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=true -o (Join-Path $repo 'dist')
if ($LASTEXITCODE -ne 0) { throw "MCP server publish failed with exit code $LASTEXITCODE." }

New-Item -ItemType Directory -Force -Path $osIconOutput | Out-Null
foreach ($iconFile in $osIconFiles) {
    $iconPath = Join-Path $osIconSource $iconFile
    if (-not (Test-Path -LiteralPath $iconPath)) { throw "Operating-system icon is missing: $iconPath" }
    Copy-Item -LiteralPath $iconPath -Destination $osIconOutput -Force
}

Write-Host 'Build complete:'
Write-Host (Join-Path $repo 'dist\AdvancedIPScannerExtended.exe')
Write-Host (Join-Path $repo 'dist\AdvancedIPScannerMcp.exe')
Write-Host (Join-Path $nativeOut 'AIPSInsightsQt.dll')
