$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
$Ndk = $env:ANDROID_NDK_HOME
if (-not $Ndk) { $Ndk = $env:ANDROID_NDK_ROOT }
if (-not $Ndk) {
    Write-Error "Set ANDROID_NDK_HOME (or ANDROID_NDK_ROOT) to an installed Android NDK."
    exit 1
}

$Clang = Join-Path $Ndk "toolchains\llvm\prebuilt\windows-x86_64\bin\clang.exe"
if (-not (Test-Path $Clang)) {
    $found = Get-ChildItem (Join-Path $Ndk "toolchains\llvm\prebuilt") -Recurse -Filter clang.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($found) { $Clang = $found.FullName }
}
if (-not (Test-Path $Clang)) {
    Write-Error "Could not find clang under $Ndk"
    exit 1
}

$Bin = Join-Path $Root "bin"
New-Item -ItemType Directory -Force -Path $Bin | Out-Null

function Build-Target([string]$Name, [string]$Source) {
    & $Clang --target=aarch64-linux-android30 -O2 -s -o (Join-Path $Bin $Name) (Join-Path $Root $Source)
    if ($LASTEXITCODE -ne 0) { throw "Build failed for $Name" }
}

Build-Target "leakslide" "src\leakslide.c"
Build-Target "walleye-root" "src\walleye-root.c"
Build-Target "rootshell" "src\rootshell.c"
Write-Host "Built bin/leakslide bin/walleye-root bin/rootshell"
