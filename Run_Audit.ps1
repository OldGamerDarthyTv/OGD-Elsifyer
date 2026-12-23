param([string]$Data='',[switch]$NoPause)
# Audit in sola lettura. La finestra resta aperta anche in caso di errore (usa -NoPause per gli script).
$ErrorActionPreference='Stop'
try {
    Set-Location -LiteralPath $PSScriptRoot
    $py = if (Get-Command python -ErrorAction SilentlyContinue) { 'python' } else { 'py' }
    $out=Join-Path $PSScriptRoot ('Audit_'+(Get-Date -Format 'yyyyMMdd-HHmmss'))
    $dataArgs = if ($Data) { @('--data',$Data) } else { @() }
    & $py .\ogd_elsifyer.py @dataArgs audit --output $out
    if($LASTEXITCODE -ne 0){throw "Audit fallito: codice $LASTEXITCODE"}
    Write-Host "Report: $out"
} catch {
    Write-Host "ERRORE: $_" -ForegroundColor Red
} finally {
    if(-not $NoPause){ Read-Host 'Premi INVIO per chiudere' | Out-Null }
}
