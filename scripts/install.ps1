# Instala tyrecon para tu usuario de Windows, sin permisos de administrador.
# Install tyrecon for your Windows user, no administrator rights needed.
# ASCII only on purpose: Windows PowerShell 5.1 misreads accents in scripts without a BOM.
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$dest = Join-Path $env:LOCALAPPDATA 'tyrecon'

& (Join-Path $here 'info\install-local.ps1') `
  -Binary (Join-Path $here 'tyrecon.exe') `
  -Checksums (Join-Path $here 'info\binary-checksums.sha256') `
  -Destination $dest

# Files from a downloaded zip carry a "downloaded from the internet" mark that makes Windows warn on
# every start. The checksum above was just verified and the user chose to install, so clear it.
Unblock-File -LiteralPath (Join-Path $dest 'tyrecon.exe')

$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if ($null -eq $userPath) { $userPath = '' }
if (($userPath -split ';') -notcontains $dest) {
  $newPath = (($userPath.TrimEnd(';') + ';' + $dest)).TrimStart(';')
  [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
  Write-Output "Se agrego $dest al PATH de tu usuario / Added $dest to your user PATH."
}
Write-Output ''
Write-Output 'Listo. Cierra esta ventana, abre PowerShell o cmd nuevo y escribe:  tyrecon'
Write-Output 'Done. Close this window, open a new PowerShell or cmd and type:     tyrecon'
