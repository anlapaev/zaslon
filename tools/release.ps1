# Выпуск новой версии Заслона для обновления по воздуху. Запускать из любой папки:
#   powershell -ExecutionPolicy Bypass -File tools\release.ps1            проверки, подпись, коммит, тег, отправка
#   powershell -ExecutionPolicy Bypass -File tools\release.ps1 -NoPush    все, кроме отправки на GitHub
#   powershell -ExecutionPolicy Bypass -File tools\release.ps1 -Auto      для запуска по расписанию: только
#                                                                        закоммиченные изменения, без вопросов
#
# Номер версии и список изменений ведутся сами: если текущая версия уже выпущена, а с тех пор
# есть изменения, номер растет на единицу (3.9 -> 3.10), а в CHANGELOG.md добавляется раздел
# из сообщений коммитов. Нет изменений – выпускать нечего. Дальше: проверки логики и автотест
# проходят; описание release\manifest.json (версия, тег, SHA-256 файлов) подписывается
# закрытым ключом из хранилища секретов, подпись сверяется с открытым ключом release-key.xml.
# Программы пользователей берут описание с ветки main, а файлы – по тегу этой версии.

param([switch]$NoPush, [switch]$SkipSelfTest, [switch]$Auto)

$ErrorActionPreference = 'Stop'
# Сообщения коммитов и итоги проверок – в UTF-8, из какой бы консоли ни запустили выпуск.
[Console]::OutputEncoding = [Text.Encoding]::UTF8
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

$programFile = Join-Path $root 'zaslon.ps1'
$changelogFile = Join-Path $root 'CHANGELOG.md'
$text = [IO.File]::ReadAllText($programFile)
# Номер версии – только в строке, которая начинается с $AppVersion: такие же строки есть в автотесте.
if ($text -notmatch "(?m)^\`$AppVersion = '([\d.]+)'") { throw 'В zaslon.ps1 не найдена строка $AppVersion' }
$version = $Matches[1]

Push-Location $root
try {
    if ("$(Invoke-Git symbolic-ref --short HEAD)" -ne 'main') { throw 'Выпуск – только из ветки main: программы пользователей читают описание оттуда' }
    $null = Invoke-Git remote get-url origin

    # Что изменилось с прошлого выпуска: коммиты (кроме самих выпусков) и незакоммиченные правки.
    $lastTag = @(Invoke-Git tag --list 'v*' | Sort-Object { [version]($_.TrimStart('v')) } | Select-Object -Last 1)[0]
    $range = if ($lastTag) { "$lastTag..HEAD" } else { 'HEAD' }
    $subjects = @(Invoke-Git log $range --format=%s | Where-Object { $_ -and $_ -notmatch '^Заслон [\d.]+$' })
    $dirty = @(Invoke-Git status --porcelain).Count -gt 0
    if ($Auto -and $dirty) { Write-Host 'Есть незакоммиченные правки: по расписанию выпускается только закоммиченное, выпуск пропущен.'; return }

    if (Invoke-Git tag --list "v$version") {
        if (-not $subjects.Count -and -not $dirty) { Write-Host "Нечего выпускать: с версии $version изменений нет."; return }
        $version = Get-NextVersion $version
        $text = Set-AppVersion $text $version
        [IO.File]::WriteAllText($programFile, $text, (New-Object System.Text.UTF8Encoding $true))
        Write-Host "Новая версия: $version"
    }
    $changelog = [IO.File]::ReadAllText($changelogFile)
    if ($changelog -notmatch "(?m)^## $([regex]::Escape($version)) ") {
        $items = if ($subjects.Count) { [array]::Reverse($subjects); $subjects } else { @('Исправления и улучшения.') }
        [IO.File]::WriteAllText($changelogFile, (Add-ChangelogSection $changelog $version (Get-Date -Format 'dd.MM.yyyy') $items), (New-Object System.Text.UTF8Encoding $false))
    }
    $tag = "v$version"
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
