# Compile Windows Privacy Guard and publish the next GitHub release.
# Run from any directory. Requires origin to be the GitHub repository.
param(
    [switch]$Ci
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

function Invoke-Git {
    & git @args
    if ($LASTEXITCODE -ne 0) {
        throw "git $($args -join ' ') failed with exit $LASTEXITCODE"
    }
}

$remote = (& git remote get-url origin).Trim()
if ($remote -notmatch 'github\.com[:/]') {
    throw "origin is not a GitHub repository ($remote). Refusing to publish a release."
}

& gh auth status
if ($LASTEXITCODE -ne 0) {
    throw "gh is not logged in to GitHub. Refusing to compile a release."
}

$dirty = & git status --porcelain
if ($LASTEXITCODE -ne 0) { throw "git status failed" }
if ($dirty) {
    throw "Working tree is dirty. Commit or stash changes before compiling a release."
}

Invoke-Git fetch origin main --tags --force
if ($Ci) {
    Invoke-Git checkout -B main origin/main
} else {
    $branch = (& git branch --show-current).Trim()
    if ($branch -ne "main") {
        throw "Releases compile from main. Current branch is '$branch'."
    }
}

if ($Ci -and $env:RELEASE_EVENT -ne "workflow_dispatch") {
    $subject = (& git log -1 --pretty=%s).Trim()
    if ($subject -match '^release: (v\d+\.\d+\.\d+) ') {
        $existing = $Matches[1]
        & git rev-parse -q --verify "refs/tags/$existing" | Out-Null
        $tagPresent = $LASTEXITCODE -eq 0
        if ($tagPresent) {
            & gh release view $existing | Out-Null
            if ($LASTEXITCODE -eq 0) {
                Write-Host "$existing is already published. No new version is created."
                exit 0
            }
        }
    }
}

$python = $null
foreach ($name in @("python", "python3")) {
    if (Get-Command $name -ErrorAction SilentlyContinue) {
        $python = $name
        break
    }
}
if (-not $python) { throw "python is required to prepare the release version" }

& cargo test --locked
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$version = (& $python scripts/prepare_release.py).Trim()
if ($version -notmatch '^\d+\.\d+\.\d+$') {
    throw "Refusing to publish invalid version '$version'."
}
Write-Host "Compiling Windows Privacy Guard v$version"

& cargo build --release --locked
if ($LASTEXITCODE -ne 0) {
    & git checkout -- Cargo.toml Cargo.lock app.rc app.manifest
    exit $LASTEXITCODE
}

$exe = Join-Path $root "target\release\windows-privacy-guard.exe"
if (-not (Test-Path $exe)) {
    throw "Build did not produce $exe"
}
if ((Get-Item $exe).Length -lt 10240) {
    throw "Built executable is unexpectedly small."
}

$hash = (Get-FileHash -Algorithm SHA256 $exe).Hash.ToLowerInvariant()
$checksum = Join-Path $root "target\windows-privacy-guard.exe.sha256"
$notes = Join-Path $root "target\release-notes.md"
[System.IO.File]::WriteAllText($checksum, "$hash  windows-privacy-guard.exe`n")

$previous = ""
$tags = & git tag --list "v*" --sort=-v:refname
if ($LASTEXITCODE -ne 0) { throw "git tag failed" }
foreach ($tag in $tags) {
    if ($tag -and $tag -ne "v$version") {
        $previous = $tag.Trim()
        break
    }
}

$changes = @()
if ($previous) {
    $changes = & git log "$previous..HEAD" --pretty=format:%s
    if ($LASTEXITCODE -ne 0) { throw "git log failed" }
}
$body = New-Object System.Collections.Generic.List[string]
$body.Add("Windows Privacy Guard v$version")
$body.Add("")
$body.Add("SHA-256: $hash")
$body.Add("")
$body.Add("Apply changes from an administrator account. Dry-run first with ``--dry-run --recommended``.")
$body.Add("")
if ($changes) {
    $body.Add("Changes:")
    foreach ($line in $changes) {
        $text = "$line".Trim()
        if ($text -and $text -notlike "release: *") {
            $body.Add("- $text")
        }
    }
} else {
    $body.Add("Initial release.")
}
[System.IO.File]::WriteAllLines($notes, $body)

Invoke-Git add -- Cargo.toml Cargo.lock app.rc app.manifest
$staged = & git diff --cached --name-only
if ($LASTEXITCODE -ne 0) { throw "git diff failed" }
if ($staged) {
    if ($Ci) {
        Invoke-Git config user.name "github-actions[bot]"
        Invoke-Git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
    }
    Invoke-Git commit -m "release: v$version [skip ci]"
}

Invoke-Git pull --rebase origin main

$tag = "v$version"
& git rev-parse -q --verify "refs/tags/$tag" | Out-Null
if ($LASTEXITCODE -ne 0) {
    Invoke-Git tag -a $tag -m "Windows Privacy Guard $tag"
}

Invoke-Git push origin HEAD:main
Invoke-Git push origin "refs/tags/${tag}"

& gh release create $tag --title "Windows Privacy Guard $tag" --notes-file $notes $exe $checksum
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "Published $tag"
