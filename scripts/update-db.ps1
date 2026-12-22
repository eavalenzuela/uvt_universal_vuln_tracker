# Run from the repository root with the project virtual environment activated.
[CmdletBinding()]
param(
  [string]$DatabaseUrl = "",
  [string]$BackupDir = "backups",
  [switch]$DryRun
)
$ErrorActionPreference = "Stop"
$python = if (Get-Command python -ErrorAction SilentlyContinue) { "python" } else { "python3" }
$options = @("-m", "backend.recovery", "upgrade", "--backup-dir", $BackupDir)
if ($DatabaseUrl) { $options += @("--database-url", $DatabaseUrl) }
if ($DryRun) { $options += "--dry-run" }
& $python @options
exit $LASTEXITCODE
