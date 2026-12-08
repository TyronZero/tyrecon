param(
  [Parameter(Mandatory=$true)][string]$Binary,
  [Parameter(Mandatory=$true)][string]$Checksums,
  [Parameter(Mandatory=$true)][string]$Destination
)
$ErrorActionPreference = 'Stop'
$Binary = (Resolve-Path -LiteralPath $Binary).Path
$Checksums = (Resolve-Path -LiteralPath $Checksums).Path
if ([IO.Path]::GetFileName($Binary) -ne 'tyrecon.exe') { throw 'Unexpected binary name' }
$lines = Get-Content -LiteralPath $Checksums
$matching = @($lines | Where-Object { $_ -match '^[0-9a-fA-F]{64}  tyrecon\.exe$' })
if ($matching.Count -ne 1) { throw 'Missing or ambiguous checksum' }
$expected = $matching[0].Substring(0, 64).ToLowerInvariant()
$actual = (Get-FileHash -LiteralPath $Binary -Algorithm SHA256).Hash.ToLowerInvariant()
if ($expected -ne $actual) { throw 'Binary checksum mismatch' }
New-Item -ItemType Directory -Path $Destination -Force | Out-Null
Copy-Item -LiteralPath $Binary -Destination (Join-Path $Destination 'tyrecon.exe') -Force
Write-Output "Installed: $(Join-Path $Destination 'tyrecon.exe')"
