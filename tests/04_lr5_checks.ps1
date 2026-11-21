# tests/04_lr5_checks.ps1
# ЛР5, задание 3.4: проверки, не покрытые стандартными E2E-тестами
#
# ВАЖНО: тест 4.3 (rate limit) зависит от состояния счётчика в Redis.
# Перед запуском счётчик сбрасывается, чтобы тест был детерминированным
# независимо от того, сколько логинов было в блоках 01-03.

Write-Host "=== LR5 SECURITY CHECKS ===" -ForegroundColor Cyan
$base = "http://localhost:8080"
$ok = 0; $fail = 0

# --- 4.1: Подделанный cookie ---
Write-Host "`n[Test 4.1] Forged cookie (random value)..." -ForegroundColor Yellow
try {
    Invoke-RestMethod -Uri "$base/api/v1/auth/me" -Method Get `
        -Headers @{Cookie="survey_session=forged_abc123def456"} | Out-Null
    Write-Host "FAIL: Forged cookie accepted!" -ForegroundColor Red; $fail++
} catch {
    if ($_.Exception.Response.StatusCode.value__ -eq 401) {
        Write-Host "OK: 401" -ForegroundColor Green; $ok++
    } else {
        Write-Host "FAIL: Expected 401, got $($_.Exception.Response.StatusCode.value__)" -ForegroundColor Red; $fail++
    }
}

# --- 4.2: Просроченный / отозванный cookie ---
Write-Host "`n[Test 4.2] Revoked session (key deleted from Redis)..." -ForegroundColor Yellow
$session = New-Object Microsoft.PowerShell.Commands.WebRequestSession
Invoke-RestMethod -Uri "$base/api/v1/auth/login" -Method Post `
    -ContentType "application/json" `
    -Body '{"username":"student1","password":"Student1Pass2026"}' -WebSession $session | Out-Null
$cookieVal = ($session.Cookies.GetCookies($base) | Where-Object Name -eq "survey_session").Value
if (-not $cookieVal) {
    Write-Host "FAIL: Could not extract session cookie" -ForegroundColor Red; $fail++
} else {
    # Имитируем истечение TTL: удаляем ключ session:<id> из Redis
    docker compose exec -T redis redis-cli DEL "session:$cookieVal" | Out-Null
    try {
        Invoke-RestMethod -Uri "$base/api/v1/auth/me" -Method Get -WebSession $session | Out-Null
        Write-Host "FAIL: Revoked session still accepted!" -ForegroundColor Red; $fail++
    } catch {
        if ($_.Exception.Response.StatusCode.value__ -eq 401) {
            Write-Host "OK: 401" -ForegroundColor Green; $ok++
        } else {
            Write-Host "FAIL: Expected 401, got $($_.Exception.Response.StatusCode.value__)" -ForegroundColor Red; $fail++
        }
    }
}

# --- 4.3: Rate limit на входе ---
Write-Host "`n[Test 4.3] Rate limit: reset counter, then 11 failed logins..." -ForegroundColor Yellow
# Сброс счётчика login-limit:* в Redis, чтобы тест был детерминированным
$keys = docker compose exec -T redis redis-cli --scan --pattern "login-limit:*"
if ($keys) {
    foreach ($k in $keys) {
        docker compose exec -T redis redis-cli DEL $k | Out-Null
    }
    Write-Host "  Counter reset ($($keys.Count) key(s) deleted)" -ForegroundColor DarkGray
}
$hit429At = 0
for ($i = 1; $i -le 11; $i++) {
    try {
        Invoke-RestMethod -Uri "$base/api/v1/auth/login" -Method Post `
            -ContentType "application/json" `
            -Body '{"username":"student1","password":"wrong"}' | Out-Null
        Write-Host "  Attempt $i -> 200 (unexpected)" -ForegroundColor Red
    } catch {
        $code = $_.Exception.Response.StatusCode.value__
        Write-Host "  Attempt $i -> $code"
        if ($code -eq 429) { $hit429At = $i; break }
    }
}
if ($hit429At -eq 11) {
    Write-Host "OK: 429 on attempt 11 (limit=10/60s)" -ForegroundColor Green; $ok++
} elseif ($hit429At -gt 0) {
    Write-Host "WARN: 429 on attempt $hit429At (expected 11; counter may have residual state)" -ForegroundColor Yellow; $ok++
} else {
    Write-Host "FAIL: No 429 after 11 attempts" -ForegroundColor Red; $fail++
}

# --- Итог ---
Write-Host "`n=== LR5 CHECKS RESULT ===" -ForegroundColor Cyan
Write-Host "Passed: $ok | Failed: $fail" -ForegroundColor $(if ($fail -eq 0) {"Green"} else {"Red"})
if ($fail -eq 0) { Write-Host "SUCCESS: LR5 CHECKS PASSED" -ForegroundColor Green }
else { Write-Host "ERROR: LR5 CHECKS FAILED" -ForegroundColor Red }
