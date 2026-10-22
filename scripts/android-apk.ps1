# Build a release APK for arm64 phones on Windows.
#
# `cargo tauri android build` links the native library into the Gradle project
# with a symlink, which Windows only allows with Developer Mode on. If that step
# fails, this script copies the library instead and runs Gradle itself.
#
#   .\scripts\android-apk.ps1               # unsigned APK
#   .\scripts\android-apk.ps1 -DebugSign    # signed with ~/.android/debug.keystore, for testing
#   .\scripts\android-apk.ps1 -ReleaseSign  # signed with the release key, so it can update an
#                                           # installed release (~/.android/rusp-release.jks)
param([switch]$DebugSign, [switch]$ReleaseSign)

$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
if (-not $env:ANDROID_HOME) {
    $env:ANDROID_HOME = @("$env:USERPROFILE\Android\Sdk", "$env:LOCALAPPDATA\Android\Sdk") |
        Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $env:NDK_HOME) {
    $env:NDK_HOME = (Get-ChildItem "$env:ANDROID_HOME\ndk" | Sort-Object Name | Select-Object -Last 1).FullName
}
$version = (Get-Content "$root\app\src-tauri\tauri.conf.json" -Raw | ConvertFrom-Json).version
$android = "$root\app\src-tauri\gen\android"

Push-Location "$root\app"
try {
    # Cargo reports progress on stderr; under "Stop", Windows PowerShell would treat that as an error.
    $ErrorActionPreference = "Continue"
    $log = cargo tauri android build --apk --target aarch64 2>&1 | ForEach-Object { "$_" }
    $built = $LASTEXITCODE -eq 0
    $ErrorActionPreference = "Stop"
    $log | Select-Object -Last 15 | Write-Host
    if (-not $built) {
        if (-not ($log -match "symbolic link")) { throw "cargo tauri android build failed" }
        Write-Host "Symlinks unavailable (Developer Mode is off); copying the library and running Gradle directly."
        $jni = "$android\app\src\main\jniLibs\arm64-v8a"
        New-Item -ItemType Directory -Force $jni | Out-Null
        Copy-Item "$root\target\aarch64-linux-android\release\librusp_app_lib.so" $jni -Force
        Push-Location $android
        try {
            .\gradlew.bat assembleArm64Release -x rustBuildArm64Release --console=plain
            if ($LASTEXITCODE -ne 0) { throw "gradle build failed" }
        } finally { Pop-Location }
    }
} finally { Pop-Location }

$apk = Get-ChildItem "$android\app\build\outputs\apk" -Recurse -Filter "*release*.apk" |
    Sort-Object LastWriteTime | Select-Object -Last 1
$out = "$root\dist"
New-Item -ItemType Directory -Force $out | Out-Null
if ($DebugSign -or $ReleaseSign) {
    $bt = (Get-ChildItem "$env:ANDROID_HOME\build-tools" | Sort-Object Name | Select-Object -Last 1).FullName
    $aligned = "$out\rusp-aligned.apk"
    & "$bt\zipalign.exe" -f -p 4 $apk.FullName $aligned
    if ($ReleaseSign) {
        # The key the release workflow signs with (GitHub secret ANDROID_KEYSTORE); its
        # password is read from a file next to it so it never appears on a command line.
        $env:KEYSTORE_PASSWORD = (Get-Content "$env:USERPROFILE\.android\rusp-release-password.txt" -Raw).Trim()
        $signed = "$out\rusp-$version-arm64.apk"
        & "$bt\apksigner.bat" sign --ks "$env:USERPROFILE\.android\rusp-release.jks" `
            --ks-pass env:KEYSTORE_PASSWORD --ks-key-alias rusp --out $signed $aligned
        Remove-Item Env:KEYSTORE_PASSWORD
    } else {
        $signed = "$out\rusp-$version-arm64-debugsigned.apk"
        & "$bt\apksigner.bat" sign --ks "$env:USERPROFILE\.android\debug.keystore" --ks-pass pass:android `
            --key-pass pass:android --ks-key-alias androiddebugkey --out $signed $aligned
    }
    Remove-Item $aligned, "$signed.idsig" -ErrorAction SilentlyContinue
    Write-Host "APK: $signed"
} else {
    Copy-Item $apk.FullName "$out\rusp-$version-arm64-unsigned.apk" -Force
    Write-Host "APK: $out\rusp-$version-arm64-unsigned.apk (sign it before installing)"
}
