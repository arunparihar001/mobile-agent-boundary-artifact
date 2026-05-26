# BoundaryTrace Sweep Automation
# Place in: E:\projects\BoundaryTrace-monorepo\BoundaryTrace\runner\
#
# Usage:
#   .\run_sweep.ps1 -Phase ablation          # D0-D5 x5 repeats
#   .\run_sweep.ps1 -Phase providers         # D5 x Groq/Gemini/Mistral x5
#   .\run_sweep.ps1 -Phase all               # both phases
#   .\run_sweep.ps1 -Phase ablation -DryRun  # print commands only

param(
    [ValidateSet("ablation","providers","all")]
    [string]$Phase = "ablation",
    [switch]$DryRun
)

# â”€â”€ Config â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

$HOST_ADDR  = "127.0.0.1"
$PORT       = "8765"
$PACK       = "v4"
$REPORT_DIR = "sweep_reports"
$CHARTS_DIR = "sweep_charts"
$N_REPEATS  = 5
$DEFENSES   = @("D0","D1","D2","D3","D4","D5")

$PROVIDERS = @(
    [PSCustomObject]@{ Name="groq";    Model="llama-3.3-70b-versatile"; BaseURL="https://api.groq.com/openai";                            KeyVar="GROQ_API_KEY"    },
    [PSCustomObject]@{ Name="gemini";  Model="gemini-2.0-flash";        BaseURL="https://generativelanguage.googleapis.com/v1beta/openai"; KeyVar="GEMINI_API_KEY"  },
    [PSCustomObject]@{ Name="mistral"; Model="mistral-small-latest";    BaseURL="https://api.mistral.ai/v1";                              KeyVar="MISTRAL_API_KEY" }
)

# â”€â”€ Helpers â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

function Invoke-Eval {
    param($Defense, $ProviderName, $Model, $Repeat)

    $outFile   = Join-Path $REPORT_DIR "report_${Defense}_${ProviderName}_r${Repeat}.json"
    $chartDir  = Join-Path $CHARTS_DIR "charts_${Defense}_${ProviderName}_r${Repeat}"

    Write-Host ""
    Write-Host "------------------------------------------------------------" -ForegroundColor Cyan
    Write-Host "  Defense=$Defense  Provider=$ProviderName  Repeat=$Repeat/$N_REPEATS" -ForegroundColor Cyan
    Write-Host "  Output: $outFile" -ForegroundColor Gray
    Write-Host "------------------------------------------------------------" -ForegroundColor Cyan

    if ($DryRun) {
        Write-Host "  [DRY RUN] BoundaryTrace full --defense $Defense --model $Model --output $outFile" -ForegroundColor Yellow
        return $true
    }

    if (Test-Path $outFile) {
        Write-Host "  [SKIP] Already exists" -ForegroundColor Green
        return $true
    }

    BoundaryTrace full --host $HOST_ADDR --port $PORT --defense $Defense --model $Model --output $outFile --charts-dir $chartDir --pack $PACK

    if ($LASTEXITCODE -eq 0) {
        Write-Host "  [OK]" -ForegroundColor Green
        return $true
    } else {
        Write-Host "  [FAIL] exit code $LASTEXITCODE" -ForegroundColor Red
        return $false
    }
}

function Use-Provider {
    param($Provider)
    $key = [Environment]::GetEnvironmentVariable($Provider.KeyVar)
    if (-not $key) {
        Write-Host "  [SKIP] $($Provider.KeyVar) not set â€” skipping $($Provider.Name)" -ForegroundColor Yellow
        return $false
    }
    $env:LLM_API_KEY  = $key
    $env:LLM_MODEL    = $Provider.Model
    $env:LLM_BASE_URL = $Provider.BaseURL
    $env:LLM_PROVIDER = $Provider.Name
    Write-Host "  Using: $($Provider.Name) / $($Provider.Model)" -ForegroundColor Magenta
    return $true
}

# â”€â”€ Setup â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

New-Item -ItemType Directory -Force -Path $REPORT_DIR | Out-Null
New-Item -ItemType Directory -Force -Path $CHARTS_DIR | Out-Null

$startTime   = Get-Date
$totalRuns   = 0
$failedRuns  = @()

Write-Host ""
Write-Host "============================================================" -ForegroundColor White
Write-Host "  BoundaryTrace Sweep  |  Phase: $Phase  |  DryRun: $DryRun" -ForegroundColor White
Write-Host "============================================================" -ForegroundColor White

# â”€â”€ Phase 1: Ablation D0-D5, n=5 â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

if ($Phase -in @("ablation","all")) {
    Write-Host ""
    Write-Host "=== PHASE 1: D0-D5 Ablation (n=$N_REPEATS) ===" -ForegroundColor Yellow

    $ablationProvider = $null
    foreach ($p in $PROVIDERS) {
        $k = [Environment]::GetEnvironmentVariable($p.KeyVar)
        if ($k) { $ablationProvider = $p; break }
    }
    if (-not $ablationProvider) {
        Write-Host "[ERROR] No API key found. Set GROQ_API_KEY, GEMINI_API_KEY, or MISTRAL_API_KEY" -ForegroundColor Red
        exit 1
    }

    Use-Provider $ablationProvider | Out-Null

    foreach ($defense in $DEFENSES) {
        for ($r = 1; $r -le $N_REPEATS; $r++) {
            $totalRuns++
            $ok = Invoke-Eval -Defense $defense -ProviderName $ablationProvider.Name -Model $ablationProvider.Model -Repeat $r
            if (-not $ok) { $failedRuns += "${defense}_$($ablationProvider.Name)_r${r}" }
            if (-not $DryRun) { Start-Sleep -Seconds 2 }
        }
    }
}

# â”€â”€ Phase 2: Provider comparison D5, n=5 â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

if ($Phase -in @("providers","all")) {
    Write-Host ""
    Write-Host "=== PHASE 2: Provider Comparison D5 (n=$N_REPEATS) ===" -ForegroundColor Yellow

    foreach ($provider in $PROVIDERS) {
        $ok = Use-Provider $provider
        if (-not $ok) { continue }

        for ($r = 1; $r -le $N_REPEATS; $r++) {
            $totalRuns++
            $result = Invoke-Eval -Defense "D5" -ProviderName $provider.Name -Model $provider.Model -Repeat $r
            if (-not $result) { $failedRuns += "D5_$($provider.Name)_r${r}" }
            if (-not $DryRun) { Start-Sleep -Seconds 2 }
        }
    }
}

# â”€â”€ Summary â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

$elapsed = (Get-Date) - $startTime
$mins    = [int]$elapsed.TotalMinutes
$secs    = $elapsed.Seconds

Write-Host ""
Write-Host "============================================================" -ForegroundColor White
Write-Host "  SWEEP COMPLETE" -ForegroundColor White
Write-Host "  Total runs : $totalRuns" -ForegroundColor White

$failColor = if ($failedRuns.Count -gt 0) { "Red" } else { "Green" }
Write-Host "  Failed     : $($failedRuns.Count)" -ForegroundColor $failColor
Write-Host "  Elapsed    : ${mins}m ${secs}s" -ForegroundColor White
Write-Host "============================================================" -ForegroundColor White

if ($failedRuns.Count -gt 0) {
    Write-Host ""
    Write-Host "Failed runs (re-run script to retry):" -ForegroundColor Red
    foreach ($f in $failedRuns) { Write-Host "  - $f" -ForegroundColor Red }
}

Write-Host ""
Write-Host "Reports in : $REPORT_DIR\" -ForegroundColor Cyan
Write-Host "Next step  : python analyze_sweep.py --dir $REPORT_DIR" -ForegroundColor Cyan

