param(
    [Parameter(Mandatory = $true)]
    [string]$RepositoryFullName,

    [string]$Branch = "main"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($RepositoryFullName -notmatch "^[^/]+/[^/]+$") {
    throw "RepositoryFullName must look like owner/repo"
}

$insideRepo = $false
try {
    $insideRepo = (git rev-parse --is-inside-work-tree 2>$null) -eq "true"
} catch {
    $insideRepo = $false
}

if (-not $insideRepo) {
    if (Test-Path .git) {
        $gitChildren = @(Get-ChildItem -Force .git -ErrorAction SilentlyContinue)
        if ($gitChildren.Count -eq 0) {
            Remove-Item -LiteralPath .git -Force
        } else {
            throw ".git exists but is not a valid repository. Inspect it before continuing."
        }
    }
    git init -b $Branch
}

git add README.md Dockerfile compose.yaml .dockerignore .env.example .gitignore .github scripts tests unifi_monitor

$hasCommit = $true
try {
    git rev-parse --verify HEAD | Out-Null
} catch {
    $hasCommit = $false
}

if ($hasCommit) {
    git diff --cached --quiet
    if ($LASTEXITCODE -ne 0) {
        git commit -m "Add UniFi threat monitor Docker deployment"
    }
} else {
    git commit -m "Add UniFi threat monitor Docker deployment"
}

$origin = ""
try {
    $origin = git remote get-url origin
} catch {
    $origin = ""
}

if (-not $origin) {
    git remote add origin "https://github.com/$RepositoryFullName.git"
}

if (Get-Command gh -ErrorAction SilentlyContinue) {
    gh auth status
    if ($LASTEXITCODE -ne 0) {
        throw "Run 'gh auth login' first, then rerun this script."
    }

    gh repo view $RepositoryFullName *> $null
    if ($LASTEXITCODE -ne 0) {
        gh repo create $RepositoryFullName --private --source . --remote origin --push
        exit 0
    }
}

git push -u origin $Branch
