# Создает ключ подписи обновлений Заслона. Запускать один раз, в своем терминале:
#   powershell -ExecutionPolicy Bypass -File tools\new-signing-key.ps1
#
# Закрытый ключ (RSA 3072) сохраняется в хранилище секретов под именем zaslon-release-key
# и на экран не выводится. Открытый ключ записывается в release-key.xml рядом с программой:
# он уходит в репозиторий и к пользователям, по нему программа проверяет каждое обновление.
# Новый ключ делает прежние выпуски непроверяемыми, поэтому повторный запуск – только с -Force.

param([switch]$Force)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$keyFile = Join-Path $root 'release-key.xml'
$setSecret = Join-Path $HOME '.secrets\Set-Secret.ps1'

if (-not (Test-Path $setSecret)) { throw "Нет хранилища секретов: $setSecret" }
if (-not $Force -and (Test-Path $keyFile) -and ((Get-Content $keyFile -Raw) -match '<Modulus>')) {
    throw 'Ключ уже создан. Новый ключ сделает прежние выпуски непроверяемыми; если это осознанно, запустите с -Force.'
}

$rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider 3072
try {
    $private = $rsa.ToXmlString($true)
    & $setSecret -Name 'zaslon-release-key' -Description 'Закрытый ключ подписи обновлений Заслона (RSA 3072, XML)' `
        -SecureValue (ConvertTo-SecureString $private -AsPlainText -Force)

    $xml = "<?xml version=`"1.0`" encoding=`"utf-8`"?>`r`n" +
        "<!-- Открытый ключ автора для проверки обновлений Заслона. Создан tools\new-signing-key.ps1. -->`r`n" +
        $rsa.ToXmlString($false) + "`r`n"
    [IO.File]::WriteAllText($keyFile, $xml, (New-Object System.Text.UTF8Encoding $false))

    # Копия каждого секрета хранится и в Bitwarden: значение – через буфер обмена, затем буфер очищается.
    Set-Clipboard -Value $private
    Write-Host ''
    Write-Host 'Закрытый ключ сохранен в хранилище и скопирован в буфер обмена.'
    Write-Host 'Создайте запись в Bitwarden:'
    Write-Host '  Name     – zaslon-release-key'
    Write-Host '  Password – вставьте из буфера обмена (Ctrl+V)'
    Write-Host '  Notes    – Закрытый ключ подписи обновлений Заслона (RSA 3072, XML)'
    [void](Read-Host 'Когда запись сохранена, нажмите Enter')
}
finally {
    Set-Clipboard -Value ' '
    $private = $null
    $rsa.Dispose()
}
Write-Host 'Буфер обмена очищен. Если включены журнал буфера (Win+V) или синхронизация буфера между устройствами'
Write-Host '(Параметры – Система – Буфер обмена), удалите из журнала эту запись.'
Write-Host "Открытый ключ записан в $keyFile"
