$ErrorActionPreference = 'Stop'
$app = Join-Path $PSScriptRoot '..\app\proxy-harbor'
$config = Get-Content -LiteralPath (Join-Path $app 'build/config.yml') -Raw -Encoding UTF8
if ($config -notmatch '(?m)^  version: "(\d+\.\d+\.\d+)"\s*$') { throw 'Missing Wails product version.' }
$version = $Matches[1]
$win = Get-Content -LiteralPath (Join-Path $app 'build/windows/info.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$ui = Get-Content -LiteralPath (Join-Path $app 'frontend/package.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$lock = Get-Content -LiteralPath (Join-Path $app 'frontend/package-lock.json') -Raw -Encoding UTF8
# The root package has an empty key, which Windows PowerShell cannot deserialize.
$rootVersion = [regex]::Match($lock, '"packages"\s*:\s*\{\s*""\s*:\s*\{[^}]*"version"\s*:\s*"([^"]+)"').Groups[1].Value
$lockVersion = [regex]::Match($lock, '"version"\s*:\s*"([^"]+)"').Groups[1].Value
foreach ($value in @($win.fixed.product_version, $win.fixed.file_version, $win.info.'0409'.ProductVersion,
                     $win.info.'0409'.FileVersion, $ui.version, $rootVersion, $lockVersion)) {
    if ($value -cne $version) { throw "Version mismatch. Expected $version from build/config.yml, found '$value'." }
}
Write-Output "Proxy Harbor $version"
