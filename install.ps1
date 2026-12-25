# Установка «Заслона» с запуском при входе в Windows.
# Программа копируется в Program Files (менять файлы там может только администратор,
# это важно, потому что она запускается с его правами).
#
#   install.ps1             установить или обновить; новые версии приходят по воздуху с GitHub
#   install.ps1 -Dev        то же, но новые версии берутся из этой папки (для разработчика)
#   install.ps1 -Ota        вернуть обновления по воздуху (снять режим папки)
#   install.ps1 -Remove     снять запреты и удалить полностью
#   install.ps1 -Remove -Force   удалить, даже если прежние настройки DNS вернуть не удалось
#   install.ps1 -Preview    показать, что будет сделано, ничего не меняя

param(
    [switch]$Remove,
    [switch]$Preview,
    [switch]$Dev,
    [switch]$Ota,
    [switch]$Force,
    [string]$User = [Security.Principal.WindowsIdentity]::GetCurrent().Name
)

$ErrorActionPreference = 'Stop'

$TaskName = 'Zaslon'
$Target = Join-Path $env:ProgramFiles 'Zaslon'
. (Join-Path $PSScriptRoot 'zaslon-core.ps1')
$Files = @($AppFiles) + 'config.json'
$PowerShellExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

function New-ZaslonTask {
    $script = Join-Path $Target 'zaslon.ps1'
    $parts = @{
        Action    = New-ScheduledTaskAction -Execute $PowerShellExe `
            -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$script`""
        # При входе в Windows и затем каждую минуту: если щит закрыли или он упал,
        # он поднимется снова. Вторую копию не даст запустить сам планировщик.
        Trigger   = @(
            New-ScheduledTaskTrigger -AtLogOn -User $User
            New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1)
        )
        Principal = New-ScheduledTaskPrincipal -UserId $User -LogonType Interactive -RunLevel Highest
        Settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
            -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew `
            -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
    }
    New-ScheduledTask @parts
}

if ($Preview) {
    foreach ($file in $Files) {
        if (-not (Test-Path (Join-Path $PSScriptRoot $file))) { throw "Нет файла $file" }
        "Скопировать: $file -> $Target"
    }
    $task = New-ZaslonTask
    "Задание: $TaskName, права: $($task.Principal.RunLevel), повтор запуска: $($task.Settings.MultipleInstances)"
    foreach ($trigger in $task.Triggers) {
        "  запуск: $($trigger.CimClass.CimClassName) $(if ($trigger.Repetition.Interval) { "каждые $($trigger.Repetition.Interval), срок '$($trigger.Repetition.Duration)'" })"
    }
    "Команда: $($task.Actions[0].Execute) $($task.Actions[0].Arguments)"
    'Ничего не изменено.'
    return
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $arguments = "-NoProfile -NoExit -ExecutionPolicy Bypass -File `"$PSCommandPath`" -User `"$User`""
    if ($Remove) { $arguments += ' -Remove' }
    if ($Dev) { $arguments += ' -Dev' }
    if ($Ota) { $arguments += ' -Ota' }
    if ($Force) { $arguments += ' -Force' }
    Start-Process $PowerShellExe -Verb RunAs -ArgumentList $arguments
    return
}

# Остановить запущенные копии, включая прежнюю «Гео-охрану».
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" |
    Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -match '(zaslon|geo-guard)\.ps1' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
# Не удаляем единственную копию прежних настроек вместе с программой. Заслон к этому
# моменту остановлен: его проверка DNS не вернет профиль посреди восстановления.
if ($Remove -and (Test-Path -LiteralPath (Join-Path $Target 'dns-restore.json'))) {
    $dns = try { & (Join-Path $Target 'zaslon-dns.ps1') -Action Undo -Restore Saved } catch { @{ CanApply = $false; Info = $_.Exception.Message } }
    if (!$dns.CanApply -or (Test-Path -LiteralPath (Join-Path $Target 'dns-restore.json'))) {
        if (!$Force) {
            throw ("Удаление остановлено: не удалось вернуть прежние настройки DNS. $($dns.Info) " +
                'Верните их в окне Заслона на вкладке DNS («Вернуть настройки») и повторите удаление. ' +
                'Удалить без восстановления DNS: install.ps1 -Remove -Force (правило DNS останется в Windows).')
        }
        "Предупреждение: прежние настройки DNS не восстановлены. $($dns.Info)"
    }
}
Get-ScheduledTask -TaskName 'Geo Guard' -ErrorAction SilentlyContinue |
    Unregister-ScheduledTask -Confirm:$false

if ($Remove) {
    Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue |
        Unregister-ScheduledTask -Confirm:$false
    foreach ($group in 'Zaslon Lock', 'Zaslon Country', 'Zaslon Travel', 'Zaslon Apps', 'Amnezia Internet Lock', 'Geo Guard') {
        Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    }
    try { [void](Sync-HostsFile $false) } catch { "Не удалось убрать строки Заслона из файла hosts: $($_.Exception.Message)" }
    if (Test-Path $Target) { Remove-Item $Target -Recurse -Force }
    'Заслон удален, запреты сняты.'
    return
}

New-Item -ItemType Directory -Path $Target -Force | Out-Null
# При обновлении из самой папки установки копировать нечего.
if ($PSScriptRoot -ne $Target) {
    $targetConfig = Join-Path $Target 'config.json'
    $firstInstall = !(Test-Path -LiteralPath $targetConfig)
    foreach ($file in $Files) {
        # Настройки, сделанные в окне Заслона, при обновлении не теряются.
        if ($file -eq 'config.json' -and (Test-Path $targetConfig)) { continue }
        Copy-Item (Join-Path $PSScriptRoot $file) (Join-Path $Target $file) -Force
    }
    # В старые настройки добавляем новые пункты со значениями по умолчанию.
    $current = Get-Content $targetConfig -Raw -Encoding UTF8 | ConvertFrom-Json
    $defaults = Get-Content (Join-Path $PSScriptRoot 'config.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($property in $defaults.PSObject.Properties) {
        if (-not $current.PSObject.Properties[$property.Name]) {
            $current | Add-Member -NotePropertyName $property.Name -NotePropertyValue $property.Value
        }
    }
    $current | ConvertTo-Json -Depth 4 | Set-Content -Path $targetConfig -Encoding UTF8
    if ($firstInstall) { [IO.File]::WriteAllText((Join-Path $Target 'setup.pending'),'1') }
}
# Откуда брать новые версии: папка разработчика (-Dev) или GitHub с проверкой подписи.
# Без ключей прежний выбор сохраняется: повторная установка не меняет источник обновлений.
$sourceFile = Join-Path $Target 'source.txt'
if ($Dev -and $PSScriptRoot -ne $Target) { Set-Content -Path $sourceFile -Value $PSScriptRoot -Encoding UTF8 }
elseif ($Ota -and (Test-Path $sourceFile)) { Remove-Item $sourceFile -Force }
# Установка означает «хочу защиту»: прежний режим «Без VPN» или пауза сбрасываются.
$stateFile = Join-Path $Target 'state.json'
if (Test-Path $stateFile) { Remove-Item $stateFile -Force }
Register-ScheduledTask -TaskName $TaskName -InputObject (New-ZaslonTask) -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName

'Готово. Щит появится у часов и будет включаться при каждом входе в Windows.'
'Окно Заслона: щелчок по щиту. Там же режимы «Пауза» и «Без VPN» и настройки.'
"Выключить полностью: off.cmd; удалить: uninstall.cmd (оба в $Target)"
