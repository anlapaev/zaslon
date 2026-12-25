# Помощник обновления «Заслона». Его запускает само приложение по кнопке «Обновить».
#
# 1. Проверяет новые файлы: если в них ошибка, ничего не меняет.
# 2. Ждет, пока старая версия закроется, и сохраняет ее копию в папку backup.
# 3. Ставит новые файлы (настройки пользователя сохраняются) и запускает Заслон.
# 4. Если новая версия за отведенное время не подала «пульс», возвращает прежнюю.
#
# Правила брандмауэра все это время остаются на месте: защита не прерывается.

param(
    [Parameter(Mandatory)] [string]$Source,
    [Parameter(Mandatory)] [string]$Target,
    [int]$WaitPid = 0,
    [ValidateSet('Task', 'Mock')]
    [string]$Launch = 'Task',          # Mock - для проверки на выдуманных данных
    [int]$TimeoutSeconds = 30
)

$ErrorActionPreference = 'Stop'
$LogFile = Join-Path $Target 'zaslon.log'
$ResultFile = Join-Path $Target 'update-result.json'
$BeatFile = Join-Path $Target 'heartbeat.txt'
$Backup = Join-Path $Target 'backup'

# Журнал на диск – только если он включен в настройках Заслона.
$KeepLog = try { [bool](Get-Content (Join-Path $Target 'config.json') -Raw -Encoding UTF8 | ConvertFrom-Json).KeepLog } catch { $false }

function Write-UpdateLog([string]$Message) {
    $line = '{0:yyyy-MM-dd HH:mm:ss}  Обновление | {1}' -f (Get-Date), $Message
    if ($KeepLog) { try { Add-Content -Path $LogFile -Value $line -Encoding UTF8 } catch { } }
    Write-Output $line
}

function Save-Result([bool]$Ok, [string]$Message) {
    @{ Ok = $Ok; Message = $Message; Time = (Get-Date).ToString('o') } | ConvertTo-Json |
        Set-Content -Path $ResultFile -Encoding UTF8
}

function Stop-Zaslon {
    $pattern = [regex]::Escape((Join-Path $Target 'zaslon.ps1'))
    Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" |
        Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -match $pattern } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}

function Start-Zaslon {
    $script = Join-Path $Target 'zaslon.ps1'
    if ($Launch -eq 'Mock') {
        Start-Process powershell.exe -WindowStyle Hidden -ArgumentList "-NoProfile -Sta -ExecutionPolicy Bypass -File `"$script`" -SelfTest -Heartbeat"
    }
    elseif (Get-ScheduledTask -TaskName 'Zaslon' -ErrorAction SilentlyContinue) {
        Start-ScheduledTask -TaskName 'Zaslon'
    }
    else {
        Start-Process powershell.exe -WindowStyle Hidden -ArgumentList "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$script`""
    }
}

# Ждет «пульс» нужной версии, записанный после $Since.
function Wait-Heartbeat([string]$Hash, [datetime]$Since) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 500
        if (-not (Test-Path $BeatFile)) { continue }
        $parts = (Get-Content $BeatFile -ErrorAction SilentlyContinue | Select-Object -First 1) -split '\|'
        if ($parts.Count -lt 3) { continue }
        $time = try { [datetime]::Parse($parts[2], $null, [System.Globalization.DateTimeStyles]::RoundtripKind) } catch { [datetime]::MinValue }
        if ($parts[0] -eq $Hash -and $time -ge $Since) { return $true }
    }
    $false
}

# --- 1. проверка новых файлов ----------------------------------------------
$problems = @()
foreach ($file in Get-ChildItem $Source -Filter '*.ps1') {
    $tokens = $null; $errors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)
    if ($errors.Count -gt 0) { $problems += "$($file.Name): $($errors[0].Message)" }
}
foreach ($file in 'zaslon-ui.xaml', 'config.json') {
    $path = Join-Path $Source $file
    if (-not (Test-Path $path)) { $problems += "нет файла $file"; continue }
    try {
        if ($file -like '*.json') { $null = Get-Content $path -Raw -Encoding UTF8 | ConvertFrom-Json }
        else { $null = [xml](Get-Content $path -Raw -Encoding UTF8) }
    }
    catch { $problems += "$file поврежден" }
}
if ($problems.Count -eq 0) {
    . (Join-Path $Source 'zaslon-core.ps1')   # список файлов новой версии
    $bad = @($AppFiles | Where-Object { $_ -notmatch '^[\w.-]+$' -or -not (Test-Path (Join-Path $Source $_)) })
    if ($bad.Count -gt 0) { $problems += "нет или неверные файлы: $($bad -join ', ')" }
}

# Старую версию закрываем в любом случае: она уже ждет перезапуска.
if ($WaitPid) {
    try { Wait-Process -Id $WaitPid -Timeout 15 -ErrorAction Stop } catch { Stop-Process -Id $WaitPid -Force -ErrorAction SilentlyContinue }
}

if ($problems.Count -gt 0) {
    Write-UpdateLog "отменено, файлы не тронуты: $($problems -join '; ')"
    Save-Result $false "В новой версии ошибка, установлена прежняя: $($problems[0])"
    . (Join-Path $Target 'zaslon-core.ps1')
    $started = Get-Date
    Start-Zaslon
    if (-not (Wait-Heartbeat (Get-AppHash $Target) $started)) { Write-UpdateLog 'прежняя версия не ответила' }
    return
}

# --- 2. копия текущей версии -------------------------------------------------
if (Test-Path $Backup) { Remove-Item $Backup -Recurse -Force }
New-Item -ItemType Directory -Path $Backup | Out-Null
$saved = @(Get-ChildItem $Target -File | Where-Object { $_.Extension -in '.ps1', '.xaml', '.cmd', '.json' -and $_.Name -notin 'update-result.json', 'state.json' })
foreach ($file in $saved) { Copy-Item $file.FullName $Backup }

function Restore-Backup {
    foreach ($file in Get-ChildItem $Backup -File) { Copy-Item $file.FullName $Target -Force }
}

# --- 3. установка -------------------------------------------------------------
try {
    foreach ($file in $AppFiles) { Copy-Item (Join-Path $Source $file) (Join-Path $Target $file) -Force }
    # Настройки пользователя сохраняются, новые пункты добавляются со значениями по умолчанию.
    $targetConfig = Join-Path $Target 'config.json'
    $defaults = Get-Content (Join-Path $Source 'config.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    if (Test-Path $targetConfig) {
        $current = Get-Content $targetConfig -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($property in $defaults.PSObject.Properties) {
            if (-not $current.PSObject.Properties[$property.Name]) {
                $current | Add-Member -NotePropertyName $property.Name -NotePropertyValue $property.Value
            }
        }
    }
    else { $current = $defaults }
    $current | ConvertTo-Json -Depth 4 | Set-Content -Path $targetConfig -Encoding UTF8
}
catch {
    Restore-Backup
    Write-UpdateLog "не удалось скопировать файлы, вернул прежние: $($_.Exception.Message)"
    Save-Result $false "Не удалось скопировать файлы, установлена прежняя версия."
    Start-Zaslon
    return
}

# --- 4. запуск и проверка -----------------------------------------------------
. (Join-Path $Target 'zaslon-core.ps1')
$newHash = Get-AppHash $Target
Stop-Zaslon
$started = Get-Date
Start-Zaslon
if (Wait-Heartbeat $newHash $started) {
    Write-UpdateLog "новая версия запущена ($($newHash.Substring(0, 7)))"
    Save-Result $true 'Новая версия запустилась без ошибок.'
    return
}

Write-UpdateLog 'новая версия не запустилась, возвращаю прежнюю'
Stop-Zaslon
Restore-Backup
# Прежняя версия могла не знать правил программ: тогда их не снял бы ни ее off.cmd, ни удаление.
if (-not (Select-String -LiteralPath (Join-Path $Target 'zaslon-apps.ps1') -Pattern 'Zaslon Apps' -Quiet -ErrorAction SilentlyContinue)) {
    Get-NetFirewallRule -Group 'Zaslon Apps' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
}
$oldHash = Get-AppHash $Target
$started = Get-Date
Start-Zaslon
$back = Wait-Heartbeat $oldHash $started
Save-Result $false $(if ($back) { 'Новая версия не запустилась, возвращена прежняя.' } else { 'Новая версия не запустилась, прежняя тоже не ответила. Запустите install.cmd.' })
Write-UpdateLog $(if ($back) { 'прежняя версия снова работает' } else { 'прежняя версия не ответила' })
