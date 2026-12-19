# Выпуск новой версии Заслона для обновления по воздуху. Запускать из любой папки:
#   powershell -ExecutionPolicy Bypass -File tools\release.ps1            проверки, подпись, коммит, тег, отправка
#   powershell -ExecutionPolicy Bypass -File tools\release.ps1 -NoPush    все, кроме отправки на GitHub
#
# Порядок: версия берется из $AppVersion в zaslon.ps1 и должна быть новее выпущенных
# (тега v<версия> еще нет), в CHANGELOG.md есть ее раздел; проверки логики и автотест
# проходят; описание release\manifest.json (версия, тег, SHA-256 файлов) подписывается
# закрытым ключом из хранилища секретов, подпись сверяется с открытым ключом release-key.xml.
# Программы пользователей берут описание с ветки main, а файлы – по тегу этой версии.

param([switch]$NoPush, [switch]$SkipSelfTest)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
. (Join-Path $root 'zaslon-core.ps1')

# Внешние программы PowerShell не останавливают: код возврата git проверяется явно.
# Вывод git в поток ошибок (ход отправки) – не ошибка, поэтому здесь не останавливаемся на нем.
function Invoke-Git {
    $ErrorActionPreference = 'Continue'
    $output = @(& git @args 2>&1 | ForEach-Object { "$_" })
    if ($LASTEXITCODE) { throw "git $($args -join ' '): $($output -join ' ')" }
    $output
}

$text = Get-Content (Join-Path $root 'zaslon.ps1') -Raw -Encoding UTF8
if ($text -notmatch "\`$AppVersion = '([\d.]+)'") { throw 'В zaslon.ps1 не найдена строка $AppVersion' }
$version = $Matches[1]
$tag = "v$version"

Push-Location $root
try {
    if ("$(Invoke-Git symbolic-ref --short HEAD)" -ne 'main') { throw 'Выпуск – только из ветки main: программы пользователей читают описание оттуда' }
    $null = Invoke-Git remote get-url origin
    if (Invoke-Git tag --list $tag) { throw "Версия $version уже выпущена: поднимите `$AppVersion в zaslon.ps1 и добавьте раздел в CHANGELOG.md" }
    if ((Get-Content CHANGELOG.md -Raw -Encoding UTF8) -notmatch "(?m)^## $([regex]::Escape($version)) ") { throw "В CHANGELOG.md нет раздела $version" }
    if ((Get-Content $ReleaseKeyFile -Raw) -notmatch '<Modulus>') { throw 'Нет ключа подписи: запустите tools\new-signing-key.ps1' }

    Write-Host 'Проверки логики...'
    $tests = (powershell -NoProfile -ExecutionPolicy Bypass -File tests\zaslon-core.tests.ps1) -join "`n"
    if ($tests -notmatch 'failed: 0') { throw "Проверки логики не прошли:`n$tests" }
    if (-not $SkipSelfTest) {
        Write-Host 'Автотест окна (около трех минут)...'
        $summary = "$(powershell -NoProfile -Sta -ExecutionPolicy Bypass -File zaslon.ps1 -SelfTest 2>&1 | ForEach-Object { "$_" } | Select-String 'шагов:')"
        if ($summary -notmatch 'ошибки: нет; сбои: нет') { throw "Автотест не прошел: $summary" }
    }

    Write-Host "Подписываю версию $version..."
    New-Item -ItemType Directory (Join-Path $root 'release') -Force | Out-Null
    $bytes = [Text.Encoding]::UTF8.GetBytes((New-ReleaseManifest $root $version))
    $signature = New-ReleaseSignature $bytes (& (Join-Path $HOME '.secrets\Get-Secret.ps1') -Name 'zaslon-release-key')
    if (-not (Test-ReleaseSignature $bytes $signature (Get-Content $ReleaseKeyFile -Raw))) {
        throw 'Закрытый ключ из хранилища не подходит к открытому ключу release-key.xml'
    }
    [IO.File]::WriteAllBytes((Join-Path $root 'release\manifest.json'), $bytes)
    Set-Content (Join-Path $root 'release\manifest.sig') $signature -Encoding ascii

    $null = Invoke-Git add -A
    $null = Invoke-Git commit -m "Заслон $version"
    $null = Invoke-Git tag $tag
    if ($NoPush) { Write-Host "Готово без отправки: коммит и тег $tag есть только здесь."; return }
    # Вход в GitHub – через gh (gh auth login), глобальные настройки git не меняются.
    $null = Invoke-Git -c credential.helper= -c 'credential.helper=!gh auth git-credential' push origin main $tag
    Write-Host "Версия $version выпущена. Программы пользователей увидят ее при ближайшей проверке (раз в 6 часов или по кнопке)."
}
finally { Pop-Location }
