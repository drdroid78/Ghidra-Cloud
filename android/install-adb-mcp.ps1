# Install the pinned upstream ADB MCP Windows x64 release without changing the existing SDK or ADB.
# Run on the owner's Windows PC. No public listener, no device changes.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Windows only.' }
if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString() -ne 'X64') { throw 'This pinned installer supports Windows x64 only.' }
$existing = Get-Command adb-mcp.exe -ErrorAction SilentlyContinue
$root = Join-Path $env:LOCALAPPDATA 'ADB-MCP'
$exe = Join-Path $root 'adb-mcp.exe'
if ($existing) {
    $exe = $existing.Source
    Write-Host "Existing ADB MCP retained: $exe"
} elseif (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
    $url = 'https://github.com/iksnerd/adb-mcp/releases/download/v0.25.0/adb-mcp_v0.25.0_windows_amd64.zip'
    $expected = 'c97b1e19c4d8fc266d89cab281445737d386e299511dc71453787f5d61929469'
    $temp = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $temp | Out-Null
    try {
        $zip = Join-Path $temp 'adb-mcp.zip'
        Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $zip
        if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expected) { throw 'ADB MCP archive checksum mismatch.' }
        Expand-Archive -LiteralPath $zip -DestinationPath (Join-Path $temp 'unpacked')
        $binary = @(Get-ChildItem (Join-Path $temp 'unpacked') -Recurse -File -Filter 'adb-mcp.exe')
        if ($binary.Count -ne 1) { throw 'Unexpected release layout.' }
        New-Item -ItemType Directory -Force -Path $root | Out-Null
        Copy-Item -LiteralPath $binary[0].FullName -Destination $exe
    } finally { Remove-Item -LiteralPath $temp -Recurse -Force }
} else { Write-Host "Existing local binary retained: $exe" }
& $exe version
if ($LASTEXITCODE -ne 0) { throw 'ADB MCP version check failed.' }
$sdk = @($env:ANDROID_HOME, $env:ANDROID_SDK_ROOT, (Join-Path $env:LOCALAPPDATA 'Android\Sdk')) | Where-Object { $_ -and (Test-Path -LiteralPath (Join-Path $_ 'platform-tools\adb.exe')) } | Select-Object -First 1
if (-not $sdk) {
    $adb = Get-Command adb.exe -ErrorAction SilentlyContinue
    if ($adb -and (Split-Path (Split-Path $adb.Source -Parent) -Leaf) -eq 'platform-tools') { $sdk = Split-Path (Split-Path $adb.Source -Parent) -Parent }
}
if (-not $sdk) { throw 'Existing Android SDK with platform-tools was not found. No SDK was installed.' }
$adbExe = Join-Path $sdk 'platform-tools\adb.exe'
& $adbExe version
& $adbExe devices -l
$config = @{mcpServers=@{adb=@{command=$exe;args=@('--sdk',$sdk)}}} | ConvertTo-Json -Depth 6
Write-Host 'Local stdio MCP registration (merge into your existing supported client configuration):'
Write-Output $config
