<#
.SYNOPSIS
    Packages the portable Windows Kestrel Voice client (Release, KVP_USE_MOCK_CORE=OFF)
    from build-release using windeployqt into a ZIP archive (target <= 25 MB)
    with a single root kvp_client.exe + qt.conf and DLLs/plugins under lib/ and lib/qt/plugins/.
#>
[CmdletBinding()]
param(
    [string]$BuildDir = "",
    [string]$QtBinDir = "",
    [string]$OutDir = "",
    [string]$ArchiveName = "kvp-client-win64-portable.zip",
    [int]$MaxZipSizeMB = 25
)

$ErrorActionPreference = "Stop"

$ScriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $BuildDir) { $BuildDir = Join-Path $ScriptDir "..\build-release" }
if (-not $OutDir) { $OutDir = Join-Path $ScriptDir "out" }

$BuildDir = [System.IO.Path]::GetFullPath($BuildDir)
$OutDir = [System.IO.Path]::GetFullPath($OutDir)

$ExePath = Join-Path $BuildDir "kvp_client.exe"
if (-not (Test-Path $ExePath)) {
    throw "kvp_client.exe not found in $BuildDir. Build Release with -DKVP_USE_MOCK_CORE=OFF first."
}

if (-not $QtBinDir -and $env:QT_BIN_DIR) {
    $QtBinDir = $env:QT_BIN_DIR
}
$Windeployqt = if ($QtBinDir) { Join-Path $QtBinDir "windeployqt.exe" } else { "" }
if (-not $Windeployqt -or -not (Test-Path $Windeployqt)) {
    $cmd = Get-Command windeployqt.exe -ErrorAction SilentlyContinue
    if ($cmd) {
        $Windeployqt = $cmd.Source
        $QtBinDir = Split-Path -Parent $Windeployqt
    } else {
        $qtAuto = Get-ChildItem -Path "C:\Qt" -Filter "windeployqt.exe" -Recurse -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match "msvc.*\\bin\\windeployqt\.exe$" } |
            Sort-Object FullName -Descending |
            Select-Object -First 1
        if ($qtAuto) {
            $Windeployqt = $qtAuto.FullName
            $QtBinDir = Split-Path -Parent $Windeployqt
        } else {
            throw "windeployqt.exe not found. Pass -QtBinDir, set QT_BIN_DIR, or add Qt bin to PATH."
        }
    }
}

function Find-Vcvars64 {
    $candidates = @(
        "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat",
        "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat",
        "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat",
        "C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat",
        "C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat",
        "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
    )
    $vswhere = "C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vswhere) {
        $found = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
        if ($found) {
            $candidates = @((Join-Path $found "VC\Auxiliary\Build\vcvars64.bat")) + $candidates
        }
    }
    foreach ($p in $candidates) {
        if ($p -and (Test-Path $p)) {
            return $p
        }
    }
    return $null
}

$StageDir = Join-Path $OutDir "kvp-client-portable"
$LibDir = Join-Path $StageDir "lib"
$PluginsDir = Join-Path $LibDir "qt\plugins"
$ZipPath = Join-Path $OutDir $ArchiveName

if (Test-Path $StageDir) {
    Remove-Item -Recurse -Force $StageDir
}
if (Test-Path $ZipPath) {
    Remove-Item -Force $ZipPath
}

New-Item -ItemType Directory -Force -Path $StageDir, $LibDir, $PluginsDir | Out-Null

# 1. Place the single GUI binary in the portable root and runtime DLLs in lib/
$RootExe = Join-Path $StageDir "kvp_client.exe"
Copy-Item -Path $ExePath -Destination $RootExe -Force

Get-ChildItem -Path $BuildDir -Filter "*.dll" -File | ForEach-Object {
    if ($_.Name -notmatch "d\.dll$" -and $_.Name -notmatch "^Qt6" -and $_.Name -notmatch "^pkgconf-") {
        Copy-Item -Path $_.FullName -Destination $LibDir -Force
    }
}

$VcpkgBin = Join-Path $BuildDir "vcpkg_installed\x64-windows\bin"
if (Test-Path $VcpkgBin) {
    Get-ChildItem -Path $VcpkgBin -Filter "*.dll" -File | ForEach-Object {
        if ($_.Name -notmatch "d\.dll$" -and $_.Name -notmatch "^pkgconf-") {
            Copy-Item -Path $_.FullName -Destination $LibDir -Force
        }
    }
}

# 2. Deploy minimal Qt6 Widgets runtime into lib/ and plugins into lib/qt/plugins/
$env:PATH = "$QtBinDir;$env:PATH"
& $Windeployqt `
    --release `
    --no-compiler-runtime `
    --no-translations `
    --no-opengl-sw `
    --no-system-d3d-compiler `
    --dir $LibDir `
    --libdir $LibDir `
    --plugindir $PluginsDir `
    $RootExe

if ($LASTEXITCODE -ne 0) {
    throw "windeployqt failed with exit code $LASTEXITCODE"
}

# 3. Strip unused heavy Qt plugins not needed by Qt Widgets + QSystemTrayIcon
$OptionalDirs = @("tls", "networkinformation", "generic")
foreach ($d in $OptionalDirs) {
    $p = Join-Path $PluginsDir $d
    if (Test-Path $p) {
        Remove-Item -Recurse -Force $p
    }
}
$ImgDir = Join-Path $PluginsDir "imageformats"
if (Test-Path $ImgDir) {
    Get-ChildItem -Path $ImgDir -File | Where-Object {
        $_.Name -notin @("qico.dll", "qsvg.dll")
    } | Remove-Item -Force
}

# 4. Write root qt.conf so Qt6 resolves plugins strictly from lib/qt/plugins
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$QtConfPath = Join-Path $StageDir "qt.conf"
[System.IO.File]::WriteAllText($QtConfPath, "[Paths]`r`nPlugins = lib/qt/plugins`r`n", $Utf8NoBom)

# 5. Bind Windows Private Assembly manifest (lib/lib.manifest) so root kvp_client.exe
#    resolves static IAT DLL imports directly from .\lib\ without duplicate EXEs or launchers.
$dllFiles = Get-ChildItem -Path $LibDir -Filter "*.dll" -File | Sort-Object Name
$fileEntries = ($dllFiles | ForEach-Object { "  <file name=""$($_.Name)""/>" }) -join "`r`n"
$LibManifestXml = @"
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity type="win32" name="lib" version="1.0.0.0" processorArchitecture="amd64"/>
$fileEntries
</assembly>
"@
[System.IO.File]::WriteAllText((Join-Path $LibDir "lib.manifest"), $LibManifestXml, $Utf8NoBom)

$TempDepDir = Join-Path ([System.IO.Path]::GetTempPath()) ("kvp_manifest_" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TempDepDir | Out-Null
try {
    $DepManifestPath = Join-Path $TempDepDir "dep.manifest"
    $DepManifestXml = @"
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="lib" version="1.0.0.0" processorArchitecture="amd64"/>
    </dependentAssembly>
  </dependency>
</assembly>
"@
    [System.IO.File]::WriteAllText($DepManifestPath, $DepManifestXml, $Utf8NoBom)

    if (Get-Command mt.exe -ErrorAction SilentlyContinue) {
        & mt.exe -nologo -manifest $DepManifestPath -updateresource:"$RootExe;#1"
        if ($LASTEXITCODE -ne 0) { throw "mt.exe failed with exit code $LASTEXITCODE" }
    } else {
        $vcvars = Find-Vcvars64
        if (-not $vcvars) {
            throw "Neither mt.exe in PATH nor vcvars64.bat found to embed lib private assembly dependency."
        }
        $cmdLine = "`"$vcvars`" >nul && mt.exe -nologo -manifest `"$DepManifestPath`" -updateresource:`"$RootExe`";#1"
        & cmd.exe /c $cmdLine
        if ($LASTEXITCODE -ne 0) { throw "mt.exe manifest merge failed with exit code $LASTEXITCODE" }
    }
} finally {
    Remove-Item -Recurse -Force $TempDepDir -ErrorAction SilentlyContinue
}

# 6. Verify clean portable layout (single root kvp_client.exe + qt.conf + lib/, no nested .exe)
$rootUnexpected = Get-ChildItem -Path $StageDir -Force | Where-Object {
    -not ($_.PSIsContainer -and $_.Name -eq "lib") -and $_.Name -notin @("kvp_client.exe", "qt.conf")
}
if ($rootUnexpected) {
    $names = ($rootUnexpected | ForEach-Object { $_.Name }) -join ", "
    throw "Unexpected items in portable root directory: $names"
}
$nestedExes = Get-ChildItem -Path $LibDir -Recurse -Filter "*.exe" -File
if ($nestedExes) {
    $names = ($nestedExes | ForEach-Object { $_.FullName }) -join ", "
    throw "Unexpected nested .exe files inside lib/: $names"
}

# 7. Create ZIP archive
Compress-Archive -Path (Join-Path $StageDir "*") -DestinationPath $ZipPath -CompressionLevel Optimal

$zipInfo = Get-Item $ZipPath
$sizeMB = [Math]::Round($zipInfo.Length / 1MB, 2)
Write-Host "Created portable package: $ZipPath ($($zipInfo.Length) bytes / $sizeMB MB)"

if ($zipInfo.Length -gt ($MaxZipSizeMB * 1MB)) {
    throw "Archive size $sizeMB MB exceeds target limit of $MaxZipSizeMB MB!"
}
