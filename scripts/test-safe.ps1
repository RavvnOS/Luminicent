$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$backend = Join-Path $repoRoot 'backend'
$frontend = Join-Path $repoRoot 'frontend'
$cli = Join-Path $repoRoot 'cli'
$previousGoProxy = $env:GOPROXY
$previousGoSumDb = $env:GOSUMDB
$previousGoToolchain = $env:GOTOOLCHAIN

function Invoke-Check {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][scriptblock]$Command
    )

    Write-Host "`n== $Name =="
    & $Command
    if ($LASTEXITCODE -ne 0) {
        throw "$Name failed with exit code $LASTEXITCODE"
    }
}

try {
    $env:GOPROXY = 'off'
    $env:GOSUMDB = 'off'
    $env:GOTOOLCHAIN = 'local'

    Push-Location $backend
    try {
        Invoke-Check 'Backend unit tests (explicit local-mock files)' {
            npm test -- routes/upload.test.js routes/githubRoutes.test.js utils/accessControl.test.js utils/productionAnalyzer.test.js utils/dependencyAnalyzer.test.js utils/projectFileReader.test.js utils/dockerOrchestrator.test.js utils/scanWorker.test.js utils/redisPersistence.test.js utils/riskPrioritizationEngine.test.js utils/reportIntegrity.test.js utils/ast/astAnalyzer.test.js utils/ast/taint/taintAnalyzer.test.js utils/ast/taint/callGraph.test.js utils/ast/taint/projectRegistry.test.js utils/ast/taint/boundedAstCache.test.js utils/ast/taint/projectSymbolRegistry.test.js utils/ast/taint/projectBudgetManager.test.js utils/ast/taint/projectTaintCoordinator.test.js
        }
    } finally {
        Pop-Location
    }

    Push-Location $frontend
    try {
        Invoke-Check 'Go frontend tests' { go test -count=1 ./... }
        Invoke-Check 'Browser static report rendering tests' {
            node --test (Join-Path $frontend 'static\js\app.test.cjs')
        }
    } finally {
        Pop-Location
    }

    Push-Location $cli
    try {
        Invoke-Check 'Go CLI tests' { go test -count=1 ./... }
        Invoke-Check 'Go CLI vet' { go vet ./... }
        Invoke-Check 'Go CLI help' { go run . --help }
        Invoke-Check 'Go CLI version' { go run . version }
    } finally {
        Pop-Location
    }

    Invoke-Check 'Backend server JavaScript syntax' {
        node --check (Join-Path $backend 'server.js')
    }
    Invoke-Check 'Backend report-integrity JavaScript syntax' {
        node --check (Join-Path $backend 'utils\reportIntegrity.js')
    }
    Invoke-Check 'Backend access-control JavaScript syntax' {
        node --check (Join-Path $backend 'utils\accessControl.js')
    }
    Invoke-Check 'Backend upload-route JavaScript syntax' {
        node --check (Join-Path $backend 'routes\upload.js')
    }
    Invoke-Check 'Backend GitHub-route JavaScript syntax' {
        node --check (Join-Path $backend 'routes\githubRoutes.js')
    }
    Invoke-Check 'Backend AST analyzer JavaScript syntax' {
        node --check (Join-Path $backend 'utils\ast\analyzer.js')
    }
    Invoke-Check 'Backend production analyzer JavaScript syntax' {
        node --check (Join-Path $backend 'utils\productionAnalyzer.js')
    }
    Invoke-Check 'Backend project-file reader JavaScript syntax' {
        node --check (Join-Path $backend 'utils\projectFileReader.js')
    }
    Invoke-Check 'Backend AST parser JavaScript syntax' {
        node --check (Join-Path $backend 'utils\ast\parser.js')
    }
    Invoke-Check 'Backend AST traversal JavaScript syntax' {
        node --check (Join-Path $backend 'utils\ast\traversal.js')
    }
    Invoke-Check 'Backend AST recognizers JavaScript syntax' {
        node --check (Join-Path $backend 'utils\ast\recognizers.js')
    }
    Invoke-Check 'Backend AST index JavaScript syntax' {
        node --check (Join-Path $backend 'utils\ast\index.js')
    }
    Invoke-Check 'Backend AST taint sources JavaScript syntax' {
        node --check (Join-Path $backend 'utils\ast\taint\taintSources.js')
    }
    Invoke-Check 'Backend AST taint sanitizers JavaScript syntax' {
        node --check (Join-Path $backend 'utils\ast\taint\taintSanitizers.js')
    }
    Invoke-Check 'Backend AST taint sinks JavaScript syntax' {
        node --check (Join-Path $backend 'utils\ast\taint\taintSinks.js')
    }
    Invoke-Check 'Backend AST taint state JavaScript syntax' {
        node --check (Join-Path $backend 'utils\ast\taint\taintState.js')
    }
    Invoke-Check 'Backend AST taint analyzer JavaScript syntax' {
        node --check (Join-Path $backend 'utils\ast\taint\taintAnalyzer.js')
    }
    Invoke-Check 'Backend AST call graph JavaScript syntax' {
        node --check (Join-Path $backend 'utils\ast\taint\callGraph.js')
    }
    Invoke-Check 'Backend AST bounded cache JavaScript syntax' {
        node --check (Join-Path $backend 'utils\ast\taint\boundedAstCache.js')
    }
    Invoke-Check 'Backend AST project registry JavaScript syntax' {
        node --check (Join-Path $backend 'utils\ast\taint\projectRegistry.js')
    }
    Invoke-Check 'Backend AST project symbol registry JavaScript syntax' {
        node --check (Join-Path $backend 'utils\ast\taint\projectSymbolRegistry.js')
    }
    Invoke-Check 'Backend AST project budget manager JavaScript syntax' {
        node --check (Join-Path $backend 'utils\ast\taint\projectBudgetManager.js')
    }
    Invoke-Check 'Backend AST project taint coordinator JavaScript syntax' {
        node --check (Join-Path $backend 'utils\ast\taint\projectTaintCoordinator.js')
    }
    Invoke-Check 'Backend AST framework entry-point discoverer JavaScript syntax' {
        node --check (Join-Path $backend 'utils\ast\taint\frameworkEntryPointDiscoverer.js')
    }
    Invoke-Check 'Backend AST bounded cache integration test syntax' {
        node --check (Join-Path $backend 'utils\ast\taint\boundedAstCache.test.js')
    }
    Invoke-Check 'Backend AST project taint coordinator test syntax' {
        node --check (Join-Path $backend 'utils\ast\taint\projectTaintCoordinator.test.js')
    }
    Invoke-Check 'Active Go UI JavaScript syntax' {
        node --check (Join-Path $frontend 'static\js\app.js')
    }

    $compose = Get-Content (Join-Path $repoRoot 'docker-compose.yml') -Raw
    if ($compose -notmatch '(?m)^\s*-\s*LUMINICENT_EXECUTION_MODE=disabled\s*$') {
        throw 'Compose must explicitly keep LUMINICENT_EXECUTION_MODE=disabled'
    }
    if ($compose -notmatch '(?m)^\s*-\s*GITHUB_CALLBACK_URL=http://localhost:5173/api/github/callback\s*$' -or
        $compose -notmatch '(?m)^\s*-\s*GITHUB_REDIRECT_URI=http://localhost:5173/api/github/callback\s*$') {
        throw 'Compose OAuth callback and redirect URI must return through the frontend proxy'
    }
    if ($compose -match '(?i)docker\.sock') {
        throw 'Compose must not mount a Docker socket'
    }
    if ($compose -notmatch '127\.0\.0\.1:5173:8080') {
        throw 'Compose must publish the Go frontend on its configured container port 8080'
    }
    $frontendDockerfile = Get-Content (Join-Path $frontend 'Dockerfile') -Raw
    if ($frontendDockerfile -notmatch '(?m)^FROM golang:' -or
        $frontendDockerfile -notmatch 'go build' -or
        $frontendDockerfile -notmatch '(?m)^ENV PORT=8080' -or
        $frontendDockerfile -notmatch '(?m)^EXPOSE 8080') {
        throw 'Compose frontend Dockerfile no longer builds the Go frontend'
    }
    Write-Host "`n== Compose execution/socket and active-UI static checks passed =="
    Write-Host 'All safe checks passed.'
} finally {
    if ($null -eq $previousGoProxy) { Remove-Item Env:GOPROXY -ErrorAction SilentlyContinue }
    else { $env:GOPROXY = $previousGoProxy }
    if ($null -eq $previousGoSumDb) { Remove-Item Env:GOSUMDB -ErrorAction SilentlyContinue }
    else { $env:GOSUMDB = $previousGoSumDb }
    if ($null -eq $previousGoToolchain) { Remove-Item Env:GOTOOLCHAIN -ErrorAction SilentlyContinue }
    else { $env:GOTOOLCHAIN = $previousGoToolchain }
}
