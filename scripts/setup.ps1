# Install or reuse Ubuntu in WSL 2 and run the ContainmentLab source bootstrap.
param(
    [string] $Distro = 'Ubuntu-26.04'
)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') {
    throw 'Run this script in Windows PowerShell or PowerShell on Windows.'
}

$Entries = @(& wsl.exe --list --quiet 2>$null)
$ListExit = $LASTEXITCODE
$Installed = @($Entries | ForEach-Object { ($_ -replace [char]0, '').Trim() })
if ($ListExit -ne 0 -or $Distro -notin $Installed) {
    & wsl.exe --install --distribution $Distro
    if ($LASTEXITCODE -notin @(0, 3010)) {
        throw 'WSL installation failed. If WSL needs enabling, rerun from an administrator PowerShell.'
    }
    $Entries = @(& wsl.exe --list --quiet 2>$null)
    $Installed = @($Entries | ForEach-Object { ($_ -replace [char]0, '').Trim() })
    if ($Distro -notin $Installed) {
        Write-Host 'Restart if prompted, finish Ubuntu setup, then rerun this command.'
        return
    }
}

$Setup = 'set -o pipefail; curl --fail --silent --show-error --location --proto "=https" https://raw.githubusercontent.com/StasonJatham/containmentlab/main/scripts/setup.sh | sh'
& wsl.exe --distribution $Distro --cd '~' -- bash -lc $Setup
if ($LASTEXITCODE -ne 0) {
    throw 'ContainmentLab setup failed inside WSL.'
}
