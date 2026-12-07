<#
.SYNOPSIS
    Configure Q-SHIELD alert channels (Telegram / Discord / Email) for the current user.
.DESCRIPTION
    Stores credentials as USER environment variables and then verifies them by actually probing
    the providers. Secrets are typed WITHOUT being echoed where possible and are never written
    into the repository.
.EXAMPLE
    ./scripts/setup-alert-channels.ps1
#>
[CmdletBinding()]
param(
    [switch]$Telegram,
    [switch]$Discord,
    [switch]$Email,
    [switch]$VerifyOnly
)

$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot

function Set-UserSecret {
    param([string]$Name, [string]$Prompt)
    $secure = Read-Host -Prompt $Prompt -AsSecureString
    $plain = [Runtime.InteropServices.Marshal]::PtrToStringAuto(
        [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    )
    if ([string]::IsNullOrWhiteSpace($plain)) { throw "$Name cannot be empty" }
    [Environment]::SetEnvironmentVariable($Name, $plain, "User")
    Set-Item -Path "Env:$Name" -Value $plain
    Write-Host "  saved $Name (user scope)" -ForegroundColor Green
}

function Set-UserPlain {
    param([string]$Name, [string]$Prompt, [string]$Default = "")
    $hint = if ($Default) { " [$Default]" } else { "" }
    $value = Read-Host -Prompt "$Prompt$hint"
    if ([string]::IsNullOrWhiteSpace($value)) { $value = $Default }
    if ([string]::IsNullOrWhiteSpace($value)) { throw "$Name cannot be empty" }
    [Environment]::SetEnvironmentVariable($Name, $value, "User")
    Set-Item -Path "Env:$Name" -Value $value
    Write-Host "  saved $Name = $value" -ForegroundColor Green
}

Write-Host ""
Write-Host "Q-SHIELD alert channel setup" -ForegroundColor Cyan
Write-Host "=============================" -ForegroundColor Cyan

$wantAll = -not ($Telegram -or $Discord -or $Email)

if ($Telegram -or $wantAll) {
    Write-Host ""
    Write-Host "Telegram" -ForegroundColor Yellow
    Write-Host "  1. Message @BotFather -> /newbot -> copy the HTTP API token"
    Write-Host "  2. Send your bot any message, then open:"
    Write-Host "     https://api.telegram.org/bot<TOKEN>/getUpdates  -> result[0].message.chat.id"
    Set-UserSecret -Name "QSHIELD_TELEGRAM_BOT_TOKEN" -Prompt "  bot token"
    Set-UserPlain  -Name "QSHIELD_TELEGRAM_CHAT_ID"   -Prompt "  chat id  "
}

if ($Discord -or $wantAll) {
    Write-Host ""
    Write-Host "Discord" -ForegroundColor Yellow
    Write-Host "  Server Settings -> Integrations -> Webhooks -> New Webhook -> Copy Webhook URL"
    Set-UserSecret -Name "QSHIELD_DISCORD_WEBHOOK_URL" -Prompt "  webhook URL"
}

if ($Email -or $wantAll) {
    Write-Host ""
    Write-Host "Email (SMTP)" -ForegroundColor Yellow
    Write-Host "  Gmail needs an App Password (not your login password)."
    Set-UserPlain  -Name "QSHIELD_SMTP_HOST"     -Prompt "  SMTP host " -Default "smtp.gmail.com"
    Set-UserPlain  -Name "QSHIELD_SMTP_PORT"     -Prompt "  SMTP port " -Default "587"
    Set-UserPlain  -Name "QSHIELD_SMTP_USERNAME" -Prompt "  username  "
    Set-UserSecret -Name "QSHIELD_SMTP_PASSWORD" -Prompt "  app password"
    Set-UserPlain  -Name "QSHIELD_ALERT_EMAIL"   -Prompt "  recipient "
    Set-UserPlain  -Name "QSHIELD_ALERT_FROM"    -Prompt "  from addr " -Default $env:QSHIELD_SMTP_USERNAME
}

Write-Host ""
Write-Host "Verifying against the real providers..." -ForegroundColor Cyan
$env:PYTHONPATH = Join-Path $repo "python"
& py -3.12 -m qshield.cli chain test-alert
$code = $LASTEXITCODE
if ($code -eq 0) {
    Write-Host ""
    Write-Host "SUCCESS: the synthetic critical alert was delivered to every enabled channel." -ForegroundColor Green
    Write-Host "Check your Telegram chat / Discord channel now." -ForegroundColor Green
} else {
    Write-Host ""
    Write-Host "Exit code $code - at least one channel is not delivering yet (see the table above)." -ForegroundColor Yellow
}
exit $code
