<#
.SYNOPSIS
  Build the am-node MSIX package.

.DESCRIPTION
  Builds am-node in release mode, stages it with AppxManifest.xml and the logo
  assets, packs it with makeappx.exe and, when a certificate is given, signs it with
  signtool.exe. Both tools come with the Windows 10/11 SDK. The package lands in
  target\packages\.

  Windows only installs signed MSIX packages, and the certificate subject must equal
  -Publisher. For local testing, -DevCert creates a self-signed certificate in your
  user store, signs with it and exports the .cer; import that .cer into
  "Trusted People" (Local Machine) once before installing.

.EXAMPLE
  .\build-msix.ps1                                   # unsigned, x64
  .\build-msix.ps1 -DevCert                          # self-signed, for local testing
  .\build-msix.ps1 -Target aarch64-pc-windows-msvc -CertPath ci.pfx -CertPassword $env:PFX_PASS -Publisher "CN=…"
#>
param(
  [string]$Target = "x86_64-pc-windows-msvc",
  [string]$Publisher = "CN=AegisMANET Development",
  [string]$CertPath,
  [string]$CertPassword,
  [switch]$DevCert
)
$ErrorActionPreference = "Stop"

$here = $PSScriptRoot
$root = (Resolve-Path (Join-Path $here "..\..\..\..")).Path
Set-Location $root

function Find-SdkTool([string]$name) {
  $onPath = Get-Command $name -ErrorAction SilentlyContinue
  if ($onPath) { return $onPath.Source }
  $kits = Join-Path ${env:ProgramFiles(x86)} "Windows Kits\10\bin"
  $hit = Get-ChildItem $kits -Directory -Filter "10.*" -ErrorAction SilentlyContinue |
    Sort-Object Name -Descending |
    ForEach-Object { Join-Path $_.FullName "x64\$name" } |
    Where-Object { Test-Path $_ } | Select-Object -First 1
  if (-not $hit) { throw "$name not found; install the Windows SDK" }
  return $hit
}

$arch = switch ($Target) {
  "x86_64-pc-windows-msvc"  { "x64" }
  "aarch64-pc-windows-msvc" { "arm64" }
  default { throw "unsupported target $Target" }
}

$meta = cargo metadata --format-version 1 --no-deps | ConvertFrom-Json
$semver = ($meta.packages | Where-Object name -eq "am-node").version
# MSIX wants four numeric parts; drop any pre-release or build suffix.
$version = (($semver -split "[-+]")[0]) + ".0"

rustup target add $Target | Out-Null
cargo build --release -p am-node --target $Target
if ($LASTEXITCODE) { throw "cargo build failed" }

$out = Join-Path $root "target\packages"
$stage = Join-Path $out "msix-stage"
Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force (Join-Path $stage "Assets") | Out-Null

Copy-Item "target\$Target\release\am-node.exe" $stage
Copy-Item (Join-Path $here "Assets\*.png") (Join-Path $stage "Assets")
Copy-Item "crates\am-host\am-node.example.toml" $stage
(Get-Content (Join-Path $here "AppxManifest.xml") -Raw) `
  -replace "@PUBLISHER@", [Security.SecurityElement]::Escape($Publisher) `
  -replace "@VERSION@", $version `
  -replace "@ARCH@", $arch |
  Set-Content (Join-Path $stage "AppxManifest.xml") -Encoding utf8

$msix = Join-Path $out "am-node-$semver-windows-$arch.msix"
& (Find-SdkTool "makeappx.exe") pack /o /d $stage /p $msix
if ($LASTEXITCODE) { throw "makeappx failed" }

if ($DevCert) {
  $cert = New-SelfSignedCertificate -Type Custom -Subject $Publisher `
    -KeyUsage DigitalSignature -FriendlyName "AegisMANET MSIX dev" `
    -CertStoreLocation "Cert:\CurrentUser\My" `
    -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.3", "2.5.29.19={text}")
  $cer = Join-Path $out "am-node-dev.cer"
  Export-Certificate -Cert $cert -FilePath $cer | Out-Null
  & (Find-SdkTool "signtool.exe") sign /fd SHA256 /sha1 $cert.Thumbprint $msix
  if ($LASTEXITCODE) { throw "signtool failed" }
  Write-Host "Signed with a self-signed certificate. Once, as administrator:"
  Write-Host "  Import-Certificate -FilePath `"$cer`" -CertStoreLocation Cert:\LocalMachine\TrustedPeople"
} elseif ($CertPath) {
  & (Find-SdkTool "signtool.exe") sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 `
    /f $CertPath /p $CertPassword $msix
  if ($LASTEXITCODE) { throw "signtool failed" }
} else {
  Write-Warning "Package is unsigned; Windows will not install it until it is signed."
}

Remove-Item $stage -Recurse -Force
Write-Output $msix
