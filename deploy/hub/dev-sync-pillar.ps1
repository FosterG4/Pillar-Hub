# Refresh the pinned Pillar copy used for hub development.
#
# The hub imports the real feed clients, the YARA engine and the WAF rule pack
# from the Pillar package. Locally we pin a clean git export of one commit rather
# than pointing at a working tree, because:
#
#   1. the working tree may be mid-edit (it broke the hub suite once with a
#      syntax error in pillar/config.py while another agent was writing there);
#   2. the hub is *deployed* against a released Pillar tag, so pinning is the
#      honest model -- tracking a dirty checkout would hide a real deploy bug.
#
# Usage:
#   pwsh -File deploy/hub/dev-sync-pillar.ps1                # default commit
#   pwsh -File deploy/hub/dev-sync-pillar.ps1 -Commit abc123
#   pwsh -File deploy/hub/dev-sync-pillar.ps1 -PillarRepo D:\project\Pillar
#
# Then reinstall:
#   .\.venv\Scripts\python.exe -m pip install -e .\.pillar-pinned
#
# This script never writes into the Pillar repository: it reads objects with
# `git archive`, which cannot modify the source tree.

param(
    # The commit PILLAR-HUB-AGENTS.md was written against.
    [string]$Commit = "5d6e185",
    [string]$PillarRepo = "D:\project\Pillar",
    [string]$Destination = ""
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if ([string]::IsNullOrWhiteSpace($Destination)) {
    $Destination = Join-Path $repoRoot ".pillar-pinned"
}

if (-not (Test-Path (Join-Path $PillarRepo ".git"))) {
    throw "not a git repository: $PillarRepo"
}

Write-Host "exporting Pillar@$Commit from $PillarRepo"
if (Test-Path $Destination) {
    Remove-Item -Recurse -Force $Destination
}
New-Item -ItemType Directory -Force -Path $Destination | Out-Null

# `git archive` reads the object database only; it cannot touch the work tree.
& git --git-dir="$PillarRepo\.git" archive $Commit | & tar -x -C $Destination
if ($LASTEXITCODE -ne 0) {
    throw "git archive failed for commit $Commit"
}

$marker = Join-Path $Destination ".pinned-commit"
Set-Content -Path $marker -Value $Commit -NoNewline
Write-Host "pinned Pillar@$Commit -> $Destination"
Write-Host "now run: .\.venv\Scripts\python.exe -m pip install -e .pillar-pinned"
