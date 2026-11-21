# tests/run_all.ps1
# Запуск всех тестов одной командой

Write-Host "=========================================" -ForegroundColor Magenta
Write-Host "   STARTING FULL E2E TEST SUITE" -ForegroundColor Magenta
Write-Host "=========================================" -ForegroundColor Magenta

# Reset rate-limit counters so repeated run_all runs are deterministic.
# Test 4.3 deliberately exhausts login-limit (10/60s); without this reset
# the next run_all within 60s starts with counter > 10 and fails at Test 1.1.
$lkeys = docker compose exec -T redis redis-cli --scan --pattern "login-limit:*"
if ($lkeys) {
    foreach ($lk in $lkeys) {
        docker compose exec -T redis redis-cli DEL $lk | Out-Null
    }
    Write-Host "  Reset login-limit counter(s): $($lkeys.Count)" -ForegroundColor DarkGray
}

# Запускаем каждый скрипт в его собственном процессе.
# Порядок важен:
#   01-03 — функциональные E2E (ЛР3)
#   04    — проверки ЛР5 (подделанный/отозванный cookie, rate limit);
#            запускается последним, чтобы не сбрасывать счётчик rate limit
#            посреди других логинов.
& "$PSScriptRoot\01_auth.ps1"
& "$PSScriptRoot\02_surveys.ps1"
& "$PSScriptRoot\03_security.ps1"
& "$PSScriptRoot\04_lr5_checks.ps1"

Write-Host "`n=========================================" -ForegroundColor Magenta
Write-Host "   ALL TESTS FINISHED" -ForegroundColor Magenta
Write-Host "=========================================" -ForegroundColor Magenta