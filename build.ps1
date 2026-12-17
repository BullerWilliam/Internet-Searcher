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
$runtimeSource = Join-Path $repo 'vendor_reference\extracted\app\Advanced IP Scanner v2'
$qtDevKit = Join-Path $env:LOCALAPPDATA 'Temp\AIPSQtSource\qtbase'
$osIconSource = Join-Path $repo 'extension\native\os_icons'
$osIconOutput = Join-Path $nativeOut 'os_icons'
$osIconFiles = @('os_icon_atlas_1.png', 'os_icon_atlas_2.png', 'os_icon_atlas_3.png', 'linux.png', 'apple.png', 'windows.png', 'android.png', 'chromeos.png', 'harmonyos.png', 'wearos.png', 'tizen.png', 'fireos.png', 'webos.png', 'freertos.png', 'freebsd.png')
$tempRoot = [IO.Path]::GetFullPath($env:TEMP).TrimEnd('\')
$payloadWork = Join-Path $tempRoot ("AIPSStandalonePayload-" + [guid]::NewGuid().ToString('N'))
$payloadZip = Join-Path $tempRoot ("AIPSStandalonePayload-" + [guid]::NewGuid().ToString('N') + '.zip')

function Get-SafePayloadFiles {
    param([Parameter(Mandatory)][string]$Directory)
    foreach ($entry in [IO.Directory]::EnumerateFileSystemEntries($Directory)) {
        $name = [IO.Path]::GetFileName($entry)
        if ($name.Contains('(m)')) { continue }
        $attributes = [IO.File]::GetAttributes($entry)
        if (($attributes -band [IO.FileAttributes]::Directory) -ne 0) {
            Get-SafePayloadFiles -Directory $entry
        } else {
            $entry
        }
    }
}

function Remove-VerifiedTempPath {
    param([Parameter(Mandatory)][string]$Path,[Parameter(Mandatory)][bool]$Directory)
    $resolved = [IO.Path]::GetFullPath($Path)
    $prefix = $tempRoot + [IO.Path]::DirectorySeparatorChar
    if (-not $resolved.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to remove a path outside the temporary workspace: $resolved"
    }
    if ($Directory -and (Test-Path -LiteralPath $resolved -PathType Container)) {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    } elseif (-not $Directory -and (Test-Path -LiteralPath $resolved -PathType Leaf)) {
        Remove-Item -LiteralPath $resolved -Force
    }
}

if (-not $vsInstall -or -not (Test-Path -LiteralPath $vsDevCmd) -or -not (Test-Path -LiteralPath $compiler)) {
    throw 'Visual Studio 2022 C++ Build Tools are required. Install the Native Desktop C++ workload and rerun build.ps1.'
}
if (-not (Test-Path -LiteralPath $source) -or -not (Test-Path -LiteralPath $moduleDef) -or -not (Test-Path -LiteralPath $launcher) -or -not (Test-Path -LiteralPath $runtimeSource)) {
    throw 'The extension source, launcher project, or original scanner runtime is missing.'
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
        'Comctl32.lib', 'Iphlpapi.lib', 'Wlanapi.lib', 'Ws2_32.lib', 'Winhttp.lib', 'Dnsapi.lib', 'Crypt32.lib', 'User32.lib', 'Gdi32.lib', 'Ole32.lib', 'Windowscodecs.lib', 'Bthprops.lib'
    )
    $clLine = ($compilerArgs | ForEach-Object { '"' + $_.Replace('"', '\"') + '"' }) -join ' '
    $line = '"' + $vsDevCmd + '" -arch=x86 -host_arch=x64 >nul && cl ' + $clLine
    & cmd.exe /d /c $line
    if ($LASTEXITCODE -ne 0) { throw "Native extension build failed with exit code $LASTEXITCODE." }
}
finally { Pop-Location }

New-Item -ItemType Directory -Force -Path $osIconOutput | Out-Null
foreach ($iconFile in $osIconFiles) {
    $iconPath = Join-Path $osIconSource $iconFile
    if (-not (Test-Path -LiteralPath $iconPath)) { throw "Operating-system icon is missing: $iconPath" }
    Copy-Item -LiteralPath $iconPath -Destination $osIconOutput -Force
}

try {
    $payloadRoot = Join-Path $payloadWork 'payload'
    $payloadRuntime = Join-Path $payloadRoot 'vendor_reference\extracted\app\Advanced IP Scanner v2'
    $payloadExtension = Join-Path $payloadRoot 'dist\extension'
    New-Item -ItemType Directory -Force -Path $payloadRuntime,$payloadExtension | Out-Null

    $runtimeFiles = @(Get-SafePayloadFiles -Directory $runtimeSource)
    if ($runtimeFiles.Count -eq 0) { throw 'No original scanner runtime files were found for the standalone executable.' }
    foreach ($runtimeFile in $runtimeFiles) {
        $relative = [IO.Path]::GetRelativePath($runtimeSource, $runtimeFile)
        $destination = Join-Path $payloadRuntime $relative
        $destinationDirectory = [IO.Path]::GetDirectoryName($destination)
        if (-not (Test-Path -LiteralPath $destinationDirectory)) { New-Item -ItemType Directory -Force -Path $destinationDirectory | Out-Null }
        Copy-Item -LiteralPath $runtimeFile -Destination $destination
    }

    Copy-Item -LiteralPath (Join-Path $nativeOut 'AIPSInsightsQt.dll') -Destination $payloadExtension
    $payloadIcons = Join-Path $payloadExtension 'os_icons'
    New-Item -ItemType Directory -Force -Path $payloadIcons | Out-Null
    foreach ($iconFile in $osIconFiles) { Copy-Item -LiteralPath (Join-Path $osIconSource $iconFile) -Destination $payloadIcons }

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::CreateFromDirectory($payloadRoot, $payloadZip, [IO.Compression.CompressionLevel]::Optimal, $false)
    $payloadSha256 = (Get-FileHash -LiteralPath $payloadZip -Algorithm SHA256).Hash.ToLowerInvariant()

    dotnet publish $launcher -c Release -r win-x86 --self-contained true -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=true "-p:EmbeddedPayloadPath=$payloadZip" "-p:PayloadSha256=$payloadSha256" -o (Join-Path $repo 'dist')
    if ($LASTEXITCODE -ne 0) { throw "Standalone executable publish failed with exit code $LASTEXITCODE." }
}
finally {
    Remove-VerifiedTempPath -Path $payloadWork -Directory $true
    Remove-VerifiedTempPath -Path $payloadZip -Directory $false
}

$obsoleteArtifactNames = @('AdvancedIPScannerExtended.exe', 'AdvancedIPScannerExtended.pdb', 'AdvancedIPScannerMcp.exe', 'AdvancedIPScannerMcp.pdb', 'AdvancedIPScannerMcp.deps.json', 'AdvancedIPScannerMcp.runtimeconfig.json')
foreach ($artifactName in $obsoleteArtifactNames) {
    $artifactPath = Join-Path $repo (Join-Path 'dist' $artifactName)
    if (Test-Path -LiteralPath $artifactPath -PathType Leaf) { Remove-Item -LiteralPath $artifactPath -Force }
}

Write-Host 'Standalone build complete:'
Write-Host (Join-Path $repo 'dist\NetworkScanner.exe')
Write-Host 'The executable embeds the original scanner runtime, extension DLL, and OS icon assets. No separate MCP executable is built.'
