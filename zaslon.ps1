# «Заслон»: защита от утечек мимо AmneziaVPN, щит у часов.
#
# Запрещающие правила брандмауэра действуют постоянно, даже когда программа
# не запущена: если VPN отключился, через Wi-Fi, кабель и модем в интернет выйти
# нельзя. Программа следит, чтобы правила были на месте и не изменились, сама
# проверяет, нет ли утечки, и закрывает интернет, если серверы Claude видят
# чужую страну.
#
#   zaslon.ps1             рабочий режим (нужны права администратора)
#   zaslon.ps1 -Mock       демо: ничего не меняет и в сеть не ходит
#   zaslon.ps1 -SelfTest   автопроверка демо-режима
#   zaslon.ps1 -Preview    показать, что видит программа, ничего не меняя
#   zaslon.ps1 -Off        выключить полностью (до повторного install.cmd)
#
# Саму Amnezia программа не выключает и не перенастраивает.

param(
    [switch]$Mock,
    [switch]$SelfTest,
    [switch]$Preview,
    [switch]$Off,
    [string]$ShotDir = '',                     # автопроверка: куда сохранить снимки окна
    [ValidateSet('Auto', 'Dark', 'Light')]
    [string]$Theme = 'Auto',
    [switch]$Heartbeat,
    [int]$TestHeight = 760,                    # автопроверка: высота окна (проверка на маленьких экранах)                        # проверка обновления: писать «пульс» и в демо-режиме
    [string]$UpdateSource = ''                 # откуда брать обновления (по умолчанию из source.txt)
)

$AppVersion = '3.17.13'

$ErrorActionPreference = 'Stop'
if ($SelfTest) { $Mock = $true }

. (Join-Path $PSScriptRoot 'zaslon-core.ps1')
. (Join-Path $PSScriptRoot 'zaslon-apps.ps1')

$ConfigFile = Join-Path $PSScriptRoot 'config.json'
$script:configHash = (Get-FileHash -LiteralPath $ConfigFile).Hash
$previousConfig = Join-Path $PSScriptRoot 'config.previous.json'
$setupMarker = Join-Path $PSScriptRoot 'setup.pending'
$Config = Get-Content $ConfigFile -Raw -Encoding UTF8 | ConvertFrom-Json
# Пункты, которых нет в старых настройках.
$defaults = [ordered]@{
    CheckCountry = $true; AllowedCountries = @('KZ'); CloseAppsOnForeign = $true; CloseApps = @('claude', 'ChatGPT')
    CloseAppsOnVpnDrop = $true; CloseAppsDelaySeconds = 5; OtherSourcesSeconds = 60; PulseSeconds = 3
    UpdateRepo = 'https://raw.githubusercontent.com/anlapaev/zaslon'
    CountrySources = @(
        [pscustomobject]@{ Name = 'Claude'; Url = 'https://claude.ai/cdn-cgi/trace'; Format = 'trace'; Primary = $true }
        [pscustomobject]@{ Name = 'Claude API'; Url = 'https://api.anthropic.com/cdn-cgi/trace'; Format = 'trace'; Primary = $true }
        [pscustomobject]@{ Name = 'country.is'; Url = 'https://api.country.is/'; Format = 'json'; Primary = $false }
        [pscustomobject]@{ Name = 'ipinfo.io'; Url = 'https://ipinfo.io/country'; Format = 'text'; Primary = $false }
    )
    IntervalSeconds = 5; LeakTestSeconds = 60; PauseMinutes = 15; RepairFirewall = $true; KeepLog = $false
    ExclusionsPolicy = 'ask'          # ask – спросить, allow – пропускать исключения Amnezia, block – не пропускать
}
foreach ($key in $defaults.Keys) {
    if (-not $Config.PSObject.Properties[$key]) { $Config | Add-Member -NotePropertyName $key -NotePropertyValue $defaults[$key] }
}
# Настройки прежних версий: проверки стали чаще.
$configMigrated = $false
if (-not $Config.PSObject.Properties['ConfigVersion'] -or $Config.ConfigVersion -lt 2) {
    if ($Config.LeakTestSeconds -gt 15) { $Config.LeakTestSeconds = 15 }
    if ($Config.IntervalSeconds -gt 3) { $Config.IntervalSeconds = 3 }
    if ($Config.PSObject.Properties['ConfigVersion']) { $Config.ConfigVersion = 2 }
    else { $Config | Add-Member -NotePropertyName ConfigVersion -NotePropertyValue 2 }
    $configMigrated = $true
}
if ($Config.ConfigVersion -lt 3) { $Config.ConfigVersion = 3; $configMigrated = $true }
if ($Config.ConfigVersion -lt 4) {
    if ($Config.LeakTestSeconds -gt 10) { $Config.LeakTestSeconds = 10 }
    $Config.ConfigVersion = 4
    $configMigrated = $true
}
if ($Config.ConfigVersion -lt 5) {
    # Раньше исключения подтверждались поадресно. «Без вопросов» переносится как «пропускать»;
    # согласие на отдельные адреса не расширяется до всех – Заслон спросит еще раз.
    if ($Config.PSObject.Properties['TrustAmneziaExclusions'] -and $Config.TrustAmneziaExclusions) { $Config.ExclusionsPolicy = 'allow' }
    foreach ($old in 'TrustAmneziaExclusions', 'BypassAllowed') { $Config.PSObject.Properties.Remove($old) }
    $Config.ConfigVersion = 5
    $configMigrated = $true
}
if ($Config.ConfigVersion -lt 6) {
    # ChatGPT закрывается вместе с Claude; кто потом уберет его из списка, тому он не вернется.
    if (@($Config.CloseApps) -notcontains 'ChatGPT') { $Config.CloseApps = @(@($Config.CloseApps) + 'ChatGPT') }
    $Config.ConfigVersion = 6
    $configMigrated = $true
}
if (Update-GuardConfig $Config) { $configMigrated = $true }
$StateFile = Join-Path $PSScriptRoot 'state.json'
$TaskName = 'Zaslon'
$ServerFile = Join-Path $PSScriptRoot 'servers.txt'
$LogFile = Join-Path $PSScriptRoot 'zaslon.log'
$Curl = Join-Path $env:SystemRoot 'System32\curl.exe'

# Выдуманный компьютер для демо-режима.
$demo = @{
    VpnUp = $true; Country = @($Config.AllowedCountries)[0]; FirewallOn = $true
    Modem = $false; Leak = $false; WifiUp = $true; TunnelDead = $false; OtherCountry = 'KZ'
    SplitRoutes = @(); Proxy = ''; AutoProxy = ''; ClaudeRunning = $true; TravelLeak = $false
    Servers = @('203.0.113.7'); Rules = @()
    Running = @(@{ Name = 'claude'; Window = 'Claude' }, @{ Name = 'chrome'; Window = 'Новая вкладка' })
    Programs = @("claude`tC:\Demo\claude.exe`tClaude`t1", "ChatGPT`tC:\Demo\ChatGPT.exe`tChatGPT`t1", "chrome`tC:\Demo\chrome.exe`tGoogle Chrome`t1"
        "Telegram`tC:\Demo\Telegram.exe`tTelegram`t1", "notepad`tC:\Demo\notepad.exe`tNotepad`t1", "Docker Desktop`tC:\Demo\Docker Desktop.exe`tDocker Desktop`t1")
}

# --- сеть: быстрые проверки через .NET -------------------------------------
function Get-RealNetwork {
    $list = foreach ($nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        $props = $nic.GetIPProperties()
        $v4 = @(foreach ($entry in $props.UnicastAddresses) {
            if ($entry.Address.AddressFamily -eq 'InterNetwork') { $entry.Address.ToString() }
        })
        $v6 = @(foreach ($entry in $props.UnicastAddresses) {
            if ($entry.Address.AddressFamily -eq 'InterNetworkV6' -and (($entry.Address.GetAddressBytes()[0] -band 0xE0) -eq 0x20 -or
                ($nic.Name -eq $Config.VpnAdapter -and ($entry.Address.GetAddressBytes()[0] -band 0xFE) -eq 0xFC))) {
                $entry.Address.ToString()
            }
        })
        $gateways = @(foreach ($entry in $props.GatewayAddresses) {
            if ($entry.Address.AddressFamily -eq 'InterNetwork' -and $entry.Address.ToString() -ne '0.0.0.0') { $entry.Address.ToString() }
        })
        $dns = @(foreach ($entry in $props.DnsAddresses) { if ($entry.AddressFamily -eq 'InterNetwork') { $entry.ToString() } })
        $index = try { $props.GetIPv4Properties().Index } catch { -1 }
        [pscustomobject]@{
            Name = $nic.Name; Description = $nic.Description; Type = "$($nic.NetworkInterfaceType)"
            Up = ($nic.OperationalStatus -eq 'Up'); IPv4 = $v4; IPv6 = $v6; Gateway = $gateways; Index = $index; Dns = $dns
        }
    }
    @($list)
}

function Get-DemoNetwork {
    $list = @([pscustomobject]@{ Name = 'Wi-Fi'; Description = 'Демо Wi-Fi'; Type = 'Wireless80211'; Up = [bool]$demo.WifiUp
            IPv4 = @('192.168.0.50'); IPv6 = @(); Gateway = @('192.168.0.1'); Index = 10 })
    if ($demo.VpnUp) {
        $list += [pscustomobject]@{ Name = $Config.VpnAdapter; Description = 'Демо туннель'; Type = '53'; Up = $true
            IPv4 = @('100.97.0.2'); IPv6 = @(); Gateway = @(); Index = 20 }
    }
    if ($demo.Modem) {
        $list += [pscustomobject]@{ Name = 'Сотовая сеть'; Description = 'Демо модем'; Type = 'Wwanpp'; Up = $true
            IPv4 = @('10.20.30.40'); IPv6 = @(); Gateway = @('10.20.30.1'); Index = 30 }
    }
    $list
}

function Get-Network { if ($Mock) { Get-DemoNetwork } else { Get-RealNetwork } }

function Get-NetworkFingerprint([object[]]$Net) {
    @(foreach ($nic in ($Net | Sort-Object { $_.Index },{ $_.Name })) { "$($nic.Name):$($nic.Index):$($nic.Up):$($nic.IPv4 -join ','):$($nic.IPv6 -join ','):$($nic.Gateway -join ',')" }) -join ';'
}

function Get-PhysicalNic([object[]]$Net) {
    foreach ($nic in $Net) { if ($nic.Up -and $nic.Name -ne $Config.VpnAdapter -and $nic.Type -ne 'Loopback') { $nic } }
}

# Windows возвращает счетчик и строки MIB_IPFORWARDROW по 14 DWORD.
# Читаем новый снимок на каждом опросе без создания объекта PowerShell на каждую строку.
function Initialize-RouteReader {
    if ('Zaslon.IPv4Routes' -as [type]) { return }
    Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Net;
using System.Runtime.InteropServices;

namespace Zaslon {
    public static class IPv4Routes {
        const int Width = 14;

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        static extern int GetIpForwardTable([Out] uint[] table, ref int bytes, bool sort);

        public static string[] Read(int[] physical, ulong[] starts, ulong[] ends) {
            int bytes = 4;
            for (int attempt = 0; attempt < 4; attempt++) {
                uint[] table = new uint[checked(bytes + 3) / 4];
                int status = GetIpForwardTable(table, ref bytes, false);
                if (status == 0) return Select(table, physical, starts, ends);
                if (status != 122) throw new System.ComponentModel.Win32Exception(status);
                // Таблица могла вырасти между запросом размера и чтением.
            }
            throw new InvalidOperationException();
        }

        public static string[] Select(uint[] table, int[] physical, ulong[] starts, ulong[] ends) {
            if (table.Length == 0 || table[0] > (table.Length - 1) / Width)
                throw new InvalidOperationException();
            var routes = new SortedSet<string>(StringComparer.CurrentCultureIgnoreCase);
            for (int row = 0; row < table[0]; row++) {
                int i = 1 + row * Width;
                uint mask = table[i+1];
                if (table[i+3] == 0 || mask == 0 || Array.IndexOf(physical, (int)table[i+4]) < 0) continue;
                uint address = unchecked((uint)IPAddress.NetworkToHostOrder((int)table[i]));
                int j = 0;
                while (j < ends.Length && ends[j] < address) j++;
                if (j < starts.Length && starts[j] <= address) continue;
                uint inverse = ~unchecked((uint)IPAddress.NetworkToHostOrder((int)mask));
                if ((inverse & (inverse + 1)) != 0) throw new InvalidOperationException();
                int bits = 32;
                while (inverse != 0) { bits--; inverse >>= 1; }
                string ip = new IPAddress((long)table[i]).ToString();
                routes.Add(bits == 32 ? ip : ip + "/" + bits);
            }
            var result = new string[routes.Count];
            routes.CopyTo(result);
            return result;
        }
    }
}
'@
}

# Amnezia держит отдельный маршрут до своего сервера через обычную сетевую карту.
# Все маршруты в интернет мимо туннеля: к серверу VPN и к сайтам-исключениям Amnezia.
# Отдельный адрес – «1.2.3.4», подсеть – «1.2.3.0/24».
function Find-OutsideRoutes([object[]]$Net) {
    if ($Mock) { return @(@($demo.Servers) + @($demo.SplitRoutes) | Where-Object { $_ }) }
    $physical = @(foreach ($nic in Get-PhysicalNic $Net) { if ($nic.Index -ge 0) { $nic.Index } })
    if (-not $physical.Count) { return @() }
    if (-not $script:routeReaderUnavailable) {
        try {
            Initialize-RouteReader
            return [Zaslon.IPv4Routes]::Read($physical, $NotServerSet.Starts, $NotServerSet.Ends)
        } catch {
            # При запрете компиляции используем штатную команду до перезапуска.
            if (-not ('Zaslon.IPv4Routes' -as [type])) { $script:routeReaderUnavailable = $true }
        }
    }
    @(Get-NetRoute -AddressFamily IPv4 -InterfaceIndex $physical -ErrorAction SilentlyContinue |
        Where-Object { $_.NextHop -ne '0.0.0.0' -and $_.DestinationPrefix -ne '0.0.0.0/0' } |
        ForEach-Object {
            $address, $bits = $_.DestinationPrefix -split '/'
            if (-not (Test-NotServerIp $address)) { if ([int]$bits -eq 32) { $address } else { "$address/$bits" } }
        } | Sort-Object -Unique)
}

# Публичные DNS-серверы, которые AmneziaVPN назначила туннелю.
function Get-VpnDns {
    @($run.Net | Where-Object { $_.Name -eq $Config.VpnAdapter -and $_.Up } | ForEach-Object { $_.Dns } |
        Where-Object { $_ -and -not (Test-NotServerIp $_) } | Sort-Object -Unique)
}

# Куда стучаться при проверках: только адреса, которые точно идут через туннель. DNS самого VPN не годится:
# его порт 53 открывает AmneziaVPN, см. Step-DnsHole.
function Get-ProbeTargets([int]$Count = 2) {
    $own = @(Get-VpnDns)
    @(@('1.0.0.1', '8.8.4.4', '9.9.9.9', '208.67.222.222') | Where-Object { $_ -notin $own -and -not (Test-SpanSet $run.BypassSet $_) } | Select-Object -First $Count)
}

function Read-ServerFile {
    if (Test-Path $ServerFile) {
        @(Get-Content $ServerFile | Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}$' -and -not (Test-NotServerIp $_) })
    }
}

function Start-Curl([string]$Arguments) {
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $Curl
    $info.Arguments = $Arguments
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    [System.Diagnostics.Process]::Start($info)
}

function Read-CurlText($Process) {
    $text = $Process.StandardOutput.ReadToEnd()
    $Process.Dispose()
    $text
}

# --- брандмауэр: чтение и запись через COM (в десятки раз быстрее командлетов) ---
$script:fw = $null
function Get-Fw {
    if (-not $script:fw) { $script:fw = New-Object -ComObject HNetCfg.FwPolicy2 }
    $script:fw
}

# Перебор всех правил Windows стоит около 100 мс, поэтому за такт он делается один раз:
# снимок живет только внутри такта и сбрасывается при любой записи в брандмауэр.
$script:inTick = $false
$script:fwSnap = $null
function Get-ZaslonFwRule {
    if ($script:inTick -and $null -ne $script:fwSnap) { return $script:fwSnap }
    $groups = @($LockGroup, $CountryGroup, $TravelGroup, $AppGroup) + $OldGroups
    if ($Mock) { $all = $demo.Rules } else { $all = (Get-Fw).Rules }
    $list = @(foreach ($rule in $all) { if ($groups -contains $rule.Grouping) { $rule } })
    if ($script:inTick) { $script:fwSnap = $list }
    $list
}

function Get-OurRule { @(Get-ZaslonFwRule | Where-Object { $_.Grouping -notin $TravelGroup,$AppGroup }) }

function Add-Rule($Spec) {
    $script:fwSnap = $null
    if ($Mock) {
        $demo.Rules += [pscustomobject]@{
            Name = $Spec.Name; Grouping = $Spec.Group; Direction = $(if ($Spec.Direction) { $Spec.Direction } else { 2 }); Action = 0; Protocol = $Spec.Protocol
            RemotePorts = $Spec.RemotePorts; RemoteAddresses = $Spec.RemoteAddresses; InterfaceTypes = $Spec.InterfaceTypes
            Profiles = 2147483647; ApplicationName = $null; ServiceName = $null; LocalAddresses = '*'
            LocalPorts = '*'; Interfaces = $null; Enabled = $Spec.Enabled
        }
        return
    }
    $rule = New-Object -ComObject HNetCfg.FWRule
    $rule.Name = $Spec.Name
    $rule.Grouping = $Spec.Group
    $rule.Description = 'Заслон: защита от утечек мимо VPN'
    $rule.Direction = if ($Spec.Direction) { $Spec.Direction } else { 2 }   # 2 – исходящие, 1 – входящие
    $rule.Action = 0               # запретить
    $rule.Protocol = $Spec.Protocol
    if ($Spec.RemotePorts -ne '*') { $rule.RemotePorts = $Spec.RemotePorts }
    if ($Spec.RemoteAddresses -ne '*') { $rule.RemoteAddresses = $Spec.RemoteAddresses }
    $rule.InterfaceTypes = $Spec.InterfaceTypes
    $rule.Profiles = 2147483647    # все профили сети
    $rule.Enabled = $Spec.Enabled
    (Get-Fw).Rules.Add($rule)
}

function Remove-RuleByName([string]$Name) {
    $script:fwSnap = $null
    if ($Mock) { $demo.Rules = @($demo.Rules | Where-Object { $_.Name -ne $Name }); return }
    (Get-Fw).Rules.Remove($Name)
}

function Set-RuleEnabled([string]$Name, [bool]$On) {
    $script:fwSnap = $null
    if ($Mock) { $demo.Rules | Where-Object { $_.Name -eq $Name } | ForEach-Object { $_.Enabled = $On }; return }
    (Get-Fw).Rules.Item($Name).Enabled = $On
}

function Remove-AllRules {
    foreach ($rule in @(Get-OurRule)) { Remove-RuleByName $rule.Name }
}

# --- предпросмотр ---------------------------------------------------------
if ($Preview) {
    $net = Get-RealNetwork
    $vpn = @($net | Where-Object { $_.Name -eq $Config.VpnAdapter -and $_.Up }).Count -gt 0
    $found = @(if ($vpn) { Find-OutsideRoutes $net | Where-Object { $_ -notmatch '/' } })
    $saved = @(Read-ServerFile)
    $fw = Get-Fw
    "VPN подключен: $(if ($vpn) { 'да' } else { 'нет' })"
    "Адрес VPN-сервера сейчас: $(if ($found) { $found -join ', ' } else { 'не найден' })"
    "Сохраненные серверы: $(if ($saved) { $saved -join ', ' } else { 'нет' })"
    "Брандмауэр (домен, частная, общая): $((1, 2, 4 | ForEach-Object { $fw.FirewallEnabled($_) }) -join ', ')"
    $uncovered = @(Get-UncoveredAdapter $net $Config.VpnAdapter)
    "Сети, которые правила могут не закрыть: $(if ($uncovered) { $uncovered -join ', ' } else { 'нет' })"
    "Правил Заслона сейчас: $(@(Get-OurRule).Count)"
    'Будут созданы правила:'
    foreach ($spec in Get-RuleSpec @($saved + $found) 'preview' $false) {
        "  $($spec.Name): протокол $($spec.Protocol), порты $($spec.RemotePorts), сети $($spec.InterfaceTypes), включено $($spec.Enabled)"
    }
    'Запрещенные адреса:'
    Get-BlockRange @($saved + $found) | ForEach-Object { "  $_" }
    'Ничего не изменено.'
    return
}

# --- права администратора -------------------------------------------------
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $Mock -and -not $isAdmin) {
    $arguments = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$PSCommandPath`""
    if ($Off) { $arguments += ' -Off' }
    Start-Process powershell.exe -Verb RunAs -WindowStyle Hidden -ArgumentList $arguments
    return
}

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Xaml

if ($Off) {
    Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue | Disable-ScheduledTask | Out-Null
    Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" |
        Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -like '*zaslon.ps1*' -and $_.CommandLine -notmatch '\s-Off\b' } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
    Remove-AllRules
    @((Get-Fw).Rules | Where-Object { $_.Grouping -in $TravelGroup,$AppGroup }) | ForEach-Object { (Get-Fw).Rules.Remove($_.Name) }
    try { [void](Sync-HostsFile $false) } catch { }
    $dnsNote = ''
    $dnsBackup = Join-Path $PSScriptRoot 'dns-restore.json'
    if (Test-Path -LiteralPath $dnsBackup) {
        $dns = try { & (Join-Path $PSScriptRoot 'zaslon-dns.ps1') -Action Undo -Restore Saved } catch { @{ Info = $_.Exception.Message } }
        $dnsNote = if (Test-Path -LiteralPath $dnsBackup) { "`n`nПрежние настройки DNS вернуть не удалось: $($dns.Info) Верните их на вкладке DNS после install.cmd." }
            else { "`n`nПрежние настройки DNS возвращены. Защищенный DNS можно снова включить на вкладке DNS." }
    }
    [void][System.Windows.Forms.MessageBox]::Show(
        "Заслон выключен, все запреты сняты. Интернет работает и без VPN.$dnsNote`n`nВключить снова: install.cmd.", 'Заслон')
    return
}

$created = $false
$mutexName = if ($Mock) { 'Local\ZaslonDemo' } else { 'Local\Zaslon' }
$mutex = New-Object System.Threading.Mutex($true, $mutexName, [ref]$created)
if (-not $created) { return }

# Журнал на диск ведется, только если его включили в настройках. Иначе прежний
# журнал удаляется: события видны лишь в окне и пропадают при перезапуске.
function Remove-LogFiles {
    if ($Mock) { return }
    foreach ($file in $LogFile, "$LogFile.old", (Join-Path $PSScriptRoot 'update-result.json')) {
        Remove-Item $file -Force -ErrorAction SilentlyContinue
    }
}
if (-not $Mock -and $Config.KeepLog -and (Test-Path $LogFile) -and (Get-Item $LogFile).Length -gt 1MB) {
    Move-Item $LogFile "$LogFile.old" -Force
}

$facts = New-Facts
$counter = @{ Failures = 0 }
function New-DayStats([datetime]$Now) { @{ Date = $Now.Date; Drops = 0; ClosedSeconds = 0.0; LeakChecks = 0; Leaks = 0; Launches = 0 } }

# Запрет запуска: фоновый поток ловит каждый новый процесс и сразу закрывает программы из
# списка, пока связь не в порядке. Условие задает такт, поток только смотрит на флаг.
$launchGuard = [hashtable]::Synchronized(@{ Block = $false; Names = @(); Stop = $false
        Killed = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList)) })
function Start-LaunchGuard {
    if ($Mock) { return }
    $shell = [powershell]::Create().AddScript({
            param($Shared)
            $watcher = New-Object System.Management.ManagementEventWatcher 'SELECT ProcessID, ProcessName FROM Win32_ProcessStartTrace'
            $watcher.Options.Timeout = [TimeSpan]::FromSeconds(1)
            while (-not $Shared.Stop) {
                try { $event = $watcher.WaitForNextEvent() } catch { continue }   # раз в секунду – проверка Stop
                if (-not $Shared.Block) { continue }
                $name = ([string]$event['ProcessName']) -replace '\.exe$', ''
                if (@($Shared.Names) -contains $name) {
                    try { Stop-Process -Id ([int]$event['ProcessID']) -Force -ErrorAction Stop; [void]$Shared.Killed.Add($name) } catch { }
                }
            }
            $watcher.Dispose()
        }).AddArgument($launchGuard)
    $script:launchJob = @{ Shell = $shell; Async = $shell.BeginInvoke() }
}

$run = @{
    Apps = New-AppState; LinkVerified = $false; Tunnel = @()
    Day = $null; LastTick = $null
    Servers = @(); Expected = @{}; CountryRule = $null; CountrySince = $null
    Net = @(); LastFp = ''; NextFull = Get-Date; NextServerScan = Get-Date; NextPolicy = Get-Date; Policy = @()
    LastLockAttempt = [datetime]::MinValue; ForceRelock = $false
    LeakJob = $null; LeakFound = @(); LeakDue = Get-Date; ManualLeak = $false
    Pending = @(); NextCountry = Get-Date; VerifyCountry = $false; NextSweep = Get-Date
    PauseUntil = Get-Date; ShieldKey = ''; RejectedWarned = $false; LastError = ''
    Notes = New-Object System.Collections.Generic.List[string]
    Events = New-Object System.Collections.Generic.List[object]; EventsChanged = $true
    Mode = 'Protect'; SavedState = $null; UiSync = $false
    VpnSince = [datetime]::MinValue; FirstFacts = $true; CurrentServer = ''
    CountrySeen = @(); CountryAt = [datetime]::MinValue; LeakAt = [datetime]::MinValue; RulesAt = [datetime]::MinValue
    VpnDownSince = Get-Date; NextDropSweep = Get-Date
    LeakStats = $null; LeakProof = ''; LeakProvenAt = [datetime]::MinValue; FactsReady = $false
    Pulse = @{ Fails = 0; Online = $true }; PulseJob = $null; NextPulse = Get-Date; PulseAt = [datetime]::MinValue
    OfflineSince = [datetime]::MinValue; WaitingSince = [datetime]::MinValue
    CountryBySource = @{}; NextOtherSources = Get-Date; ForeignBy = @(); ForeignCodes = @(); NotifiedVersion = ''
    Travel = $false; TravelSince = [datetime]::MinValue; TravelRule = $null; TravelFingerprint = ''; TravelAddresses = @()
    NextTravelResolve = Get-Date; NextTravelSweep = Get-Date; NextTravelProbe = Get-Date; TravelJob = $null; TravelProof = ''
    TravelProvenAt = [datetime]::MinValue; TravelCheckedAt = [datetime]::MinValue; TravelLeakWarned = $false
    NoProbeTargets = $false; StandIns = @()
    OtaMode = $false; OtaJob = $null; OtaResult = ''; OtaAt = $null; NextOta = Get-Date; OtaManifest = $null
    ActiveBypass = @(); BypassSet = $null; PendingBypass = @(); HugeRoutes = @(); AmbiguousRoutes = $false; RouteKey = ''
    TickMs = New-Object System.Collections.Generic.List[double]
    Warnings = @(); ProxyOther = @(); ProxyLan = @(); NextProxy = Get-Date; PacUrl = ''; AutoProxyJob = $null; AutoProxies = @(); AutoProxyLan = @(); AutoProxyAt = $null; NextAutoProxy = Get-Date; ClaudeIps = @(); NextClaudeResolve = Get-Date
    CountryOkAt = [datetime]::MinValue; ClaudeClosed = $false; ClaudeAppId = $null; NextClaudeCheck = Get-Date; ClaudeRunning = $true
    Programs = $null; ProgramsAt = [datetime]::MinValue; RunningApps = @(); RunningAt = [datetime]::MinValue
    LeakDoubt = $false; DnsHoleJob = $null; DnsHoles = @(); NextDnsHole = Get-Date
    InstalledHash = ''; SourceDir = ''; Update = $null; NextUpdateCheck = Get-Date; NextHeartbeat = Get-Date
}
$fullEvery = if ($Mock) { 0 } else { 1 }
$countryEvery = if ($Mock) { 1 } else { [int]$Config.IntervalSeconds }

# --- уведомления ----------------------------------------------------------
function Write-ZaslonLog([string]$Message) {
    $line = '{0:yyyy-MM-dd HH:mm:ss}  {1}' -f (Get-Date), $Message
    if ($Mock) { Write-Host $line }
    elseif ($Config.KeepLog) { try { Add-Content -Path $LogFile -Value $line -Encoding UTF8 } catch { } }
}

function Show-Note([string]$Title, [string]$Text, [string]$Kind = 'Info', [switch]$Quiet) {
    if ($Mock) { $Title = "ДЕМО. $Title" }
    $run.Notes.Add("$Title | $Text")
    if ($run.Notes.Count -gt 300) { $run.Notes.RemoveRange(0, 100) }
    $run.Events.Add([pscustomobject]@{ Time = Get-Date; Title = $Title; Text = $Text; Kind = $Kind })
    if ($run.Events.Count -gt 50) { $run.Events.RemoveAt(0) }
    $run.EventsChanged = $true
    Write-ZaslonLog "$Title | $Text"
    if (!$Quiet -and $script:tray -and -not $SelfTest) { $script:tray.ShowBalloonTip(6000, $Title, $Text, $Kind) }
}

# --- проверки ---------------------------------------------------------------
function Get-FirewallProblem {
    if ($Mock) {
        if (-not $demo.FirewallOn -and $Config.RepairFirewall) {
            $demo.FirewallOn = $true
            Show-Note 'Брандмауэр был выключен' 'Заслон включил его снова.' 'Warning'
        }
        if (-not $demo.FirewallOn) { return @('брандмауэр Windows выключен') }
        return @()
    }
    $problems = @()
    $fw = Get-Fw
    $off = @(1, 2, 4 | Where-Object { -not $fw.FirewallEnabled($_) })
    if ($off.Count -gt 0 -and $Config.RepairFirewall) {
        Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True
        $off = @(1, 2, 4 | Where-Object { -not $fw.FirewallEnabled($_) })
        if ($off.Count -eq 0) { Show-Note 'Брандмауэр был выключен' 'Заслон включил его снова.' 'Warning' }
    }
    if ($off.Count -gt 0) { $problems += 'брандмауэр Windows выключен' }

    # Групповая политика может отключить свои правила компьютера или исключить сеть.
    if ((Get-Date) -ge $run.NextPolicy) {
        $policy = @()
        try { $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop) }
        catch {
            if (!(Test-PolicyReadFailure $_ 'Get-NetFirewallProfile') -or $run.Policy.Count) {
                throw 'Windows не подтвердила состояние сетевых профилей.'
            }
            try { Assert-LocalPolicy (Get-Fw) $AppGroup }
            catch { throw 'Не удалось проверить профили брандмауэра. Повторяю проверку.' }
            $profiles = $null
        }
        if ($null -ne $profiles -and ($profiles.Count -ne 3 -or 'Domain' -notin $profiles.Name -or
            'Private' -notin $profiles.Name -or 'Public' -notin $profiles.Name)) { throw 'Windows вернула не все сетевые профили.' }
        foreach ($fwProfile in $profiles) {
            if ("$($fwProfile.Enabled)" -ne 'True') { $policy += 'брандмауэр Windows выключен' }
            if ("$($fwProfile.AllowLocalFirewallRules)" -ne 'True') { $policy += 'групповая политика отключает правила Заслона' }
            $excluded = @($fwProfile.DisabledInterfaceAliases | Where-Object { $_ -and "$_" -ne 'NotConfigured' })
            if ($excluded.Count -gt 0) { $policy += "брандмауэр не действует на: $($excluded -join ', ')" }
        }
        $run.Policy = @($policy | Sort-Object -Unique)
        $run.NextPolicy = (Get-Date).AddSeconds(10)
    }
    $problems + $run.Policy
}

# Прокси в домашней сети выпустил бы программы мимо VPN: это дыра.
# Остальные прокси и автонастройка (PAC) – предупреждение.
# Какой прокси Windows выберет на самом деле: с автоопределением (WPAD, его раздает сеть,
# например гостиничный Wi-Fi) и автонастройкой (PAC). Ответ может идти секунды, поэтому
# считается в фоне раз в минуту и при смене сети.
function Step-AutoProxy {
    if ($Mock) { $run.AutoProxies = @($demo.AutoProxy | Where-Object { $_ }); $run.AutoProxyAt = Get-Date; return }
    if ($run.AutoProxyJob -and $run.AutoProxyJob.Async.IsCompleted) {
        try { $run.AutoProxies = @($run.AutoProxyJob.Shell.EndInvoke($run.AutoProxyJob.Async) | ForEach-Object { "$_" }); $run.AutoProxyAt = Get-Date }
        catch { $run.AutoProxies = @() }
        $run.AutoProxyJob.Shell.Dispose()
        $run.AutoProxyJob = $null
        $run.NextProxy = Get-Date
    }
    if (-not $run.AutoProxyJob -and (Get-Date) -ge $run.NextAutoProxy) {
        $run.NextAutoProxy = (Get-Date).AddSeconds(60)
        $shell = [powershell]::Create().AddScript({
                foreach ($url in 'http://example.com/', 'https://example.com/') {
                    $proxy = [System.Net.WebRequest]::GetSystemWebProxy().GetProxy([uri]$url)
                    if ($proxy.Host -ne 'example.com') { $proxy.Authority }
                }
            })
        $run.AutoProxyJob = @{ Shell = $shell; Async = $shell.BeginInvoke() }
    }
}

function Get-ProxyProblem {
    Step-AutoProxy
    if ((Get-Date) -ge $run.NextProxy) {
        $run.NextProxy = (Get-Date).AddSeconds($(if ($Mock) { 0 } else { 10 }))
        $proxies = @()
        if ($Mock) { if ($demo.Proxy) { $proxies += $demo.Proxy }; $run.PacUrl = '' }
        else {
            $settings = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
            if ($settings.ProxyEnable -eq 1 -and $settings.ProxyServer) { $proxies += $settings.ProxyServer }
            $run.PacUrl = if ($settings.AutoConfigURL) { $settings.AutoConfigURL } else { '' }
            foreach ($name in 'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY') {
                foreach ($scope in 'User', 'Machine') { $value = [Environment]::GetEnvironmentVariable($name, $scope); if ($value) { $proxies += $value } }
            }
            $winHttp = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections' -ErrorAction SilentlyContinue).WinHttpSettings
            $proxies += Get-WinHttpProxy $winHttp
        }
        $risk = Get-ProxyRisk ($proxies -join ';')
        $run.ProxyLan = @($risk.Lan)
        $run.ProxyOther = @($risk.Other)
        $auto = Get-ProxyRisk (@($run.AutoProxies) -join ';')
        $run.AutoProxyLan = @($auto.Lan | Where-Object { $run.ProxyLan -notcontains $_ })
    }
    if (@($run.ProxyLan).Count) { "в Windows включен прокси в домашней сети ($($run.ProxyLan -join ', ')): через него программы выйдут мимо VPN" }
    if (@($run.AutoProxyLan).Count) {
        "сеть сама раздает прокси ($($run.AutoProxyLan -join ', ')): через него программы выйдут мимо VPN. Выключите «Определять параметры автоматически» в параметрах прокси Windows"
    }
}

# Живую связь проверяет Step-Pulse. При потере связи блокировка остается.
function Set-Lock {
    $run.LastLockAttempt = Get-Date
    $tag = 'g' + (Get-Date).ToString('yyMMddHHmmssfff')
    $old = @(Get-OurRule)
    $specs = @(Get-RuleSpec $run.Servers $tag $facts.Foreign $run.ActiveBypass)

    $added = @()
    $expected = @{}
    try {
        foreach ($spec in $specs) {
            Add-Rule $spec
            $added += $spec.Name
        }
        $now = @(Get-OurRule)
        foreach ($spec in $specs) {
            $rule = @($now | Where-Object { $_.Name -eq $spec.Name })
            if ($rule.Count -ne 1) { throw 'правило не создалось' }
            if ($spec.RemoteAddresses -ne '*' -and "$($rule[0].RemoteAddresses)" -in '', '*') { throw 'адреса не записались' }
            if ($spec.InterfaceTypes -ne 'All' -and "$($rule[0].InterfaceTypes)" -eq 'All') { throw 'типы сетей не записались' }
            if ([bool]$rule[0].Enabled -ne $spec.Enabled) { throw 'правило не включилось' }
            $expected[$spec.Name] = Get-RuleFingerprint $rule[0]
        }
    }
    catch {
        foreach ($name in $added) { try { Remove-RuleByName $name } catch { } }
        throw
    }
    foreach ($rule in $old) { Remove-RuleByName $rule.Name }
    $run.Expected = $expected
    $run.CountryRule = ($specs | Where-Object { $_.Group -eq $CountryGroup }).Name
    if (-not $Mock) { Set-Content -Path $ServerFile -Value $run.Servers -Encoding ascii }

    $run.NextPulse = Get-Date
    $run.LeakDue = Get-Date
}

function Update-Facts([bool]$NetChanged) {
    $wasUp = $facts.VpnUp
    $facts.VpnUp = @($run.Net | Where-Object { $_.Name -eq $Config.VpnAdapter -and $_.Up }).Count -gt 0
    # Время подключения известно, только если подключение случилось при нас.
    if (-not $facts.VpnUp) {
        $run.VpnSince = [datetime]::MinValue
        $run.CurrentServer = ''
        if ($wasUp -or $run.FirstFacts) { $run.VpnDownSince = Get-Date }
    }
    elseif (-not $wasUp -and -not $run.FirstFacts) { $run.VpnSince = Get-Date }
    if ($facts.VpnUp -and -not $wasUp) { Reset-Online }
    $run.FirstFacts = $false
    $problems = @()

    # Маршруты мимо туннеля: сервер VPN и сайты-исключения Amnezia.
    # Новый сервер разрешается сразу; исключения – по одному решению на все.
    # Разбор идет, только когда маршруты, серверы или решение изменились.
    $serversChanged = $false
    $routes = $null
    if ($facts.VpnUp -and ($NetChanged -or (Get-Date) -ge $run.NextServerScan)) {
        $run.NextServerScan = (Get-Date).AddSeconds($(if ($Mock) { 0 } else { 5 }))
        $routes = @(Find-OutsideRoutes $run.Net)
        $key = "$($routes -join ',')|$($run.Servers -join ',')|$($Config.ExclusionsPolicy)"
        if ($key -eq $run.RouteKey) { $routes = $null } else { $run.RouteKey = $key }
    }
    if ($null -ne $routes) {
        $classes = Get-RouteClasses $routes $run.Servers ($Config.ExclusionsPolicy -eq 'allow')
        $current = @($routes | Where-Object { $run.Servers -contains $_ })
        if ($classes.NewServer) {
            $current += $classes.NewServer
            Show-Note 'VPN-сервер разрешен' $classes.NewServer
        }
        $servers = @(Update-ServerList $run.Servers $current)
        if (($servers -join ',') -ne ($run.Servers -join ',')) {
            # Новый или забытый сервер меняет правила; новый порядок – только файл.
            if ($classes.NewServer -or @($run.Servers | Where-Object { $servers -notcontains $_ }).Count) { $serversChanged = $true }
            $run.Servers = $servers
            if (-not $Mock) { Set-Content -Path $ServerFile -Value $run.Servers -Encoding ascii }
        }
        $run.CurrentServer = $current -join ', '
        # Сервер сменился одновременно с исключениями: отличить нельзя. Без согласия
        # ничего не открывается, даже если из-за этого замолчит туннель.
        $active = @($classes.Bypass)
        if ((@($active) -join ',') -ne (@($run.ActiveBypass) -join ',')) {
            $run.ActiveBypass = $active
            $run.BypassSet = New-SpanSet $active
            $serversChanged = $true
            Write-ZaslonLog "Исключения | мимо VPN разрешено адресов: $($active.Count)"
        }
        $wasPending = @($run.PendingBypass).Count
        $run.PendingBypass = @($classes.Pending)
        $run.HugeRoutes = @($classes.Huge)
        $run.AmbiguousRoutes = [bool]$classes.Ambiguous
        if (-not $wasPending -and $run.PendingBypass.Count -and $Config.ExclusionsPolicy -eq 'ask') {
            Show-Note 'Amnezia пускает сайты мимо VPN' "Адресов: $($run.PendingBypass.Count). Пока они закрыты – решить можно в окне Заслона." 'Warning'
        }
    }
    elseif (-not $facts.VpnUp -and (@($run.ActiveBypass).Count -or @($run.PendingBypass).Count)) {
        # Без VPN исключений нет: Amnezia убирает их маршруты, Заслон – разрешения.
        $run.ActiveBypass = @()
        $run.BypassSet = $null
        $run.PendingBypass = @()
        $run.RouteKey = ''
        $serversChanged = $true
    }
    $facts.ServerCount = $run.Servers.Count

    $problems += @(Get-FirewallProblem)
    $problems += @(Get-ProxyProblem)
    $problems += @(Update-Travel)
    if ($run.Travel -and $run.TravelProof -eq 'Leak') { $problems += 'Claude доступен, хотя включен режим поездки' }
    $uncovered = @(Get-UncoveredAdapter $run.Net $Config.VpnAdapter)
    if ($uncovered.Count -gt 0) { $problems += "сеть мимо защиты: $($uncovered -join ', ')" }

    if ($facts.Paused) {
        $facts.LockOk = $false
        $facts.Problems = @($problems | Where-Object { $_ -match 'Claude' })
        $run.FactsReady = $true
        return
    }

    if ($facts.ServerCount -gt 0) {
        $mismatch = Compare-RuleSet @(Get-OurRule) $run.Expected $facts.Foreign
        # Изменение маршрутов применяем сразу. Задержка нужна только при повторных попытках.
        $calm = ((Get-Date) - $run.LastLockAttempt).TotalSeconds -ge $(if ($Mock) { 0 } else { 5 })
        if ($serversChanged -or (($mismatch -or $run.ForceRelock) -and $calm)) {
            $run.ForceRelock = $true
            $repair = $mismatch -and $run.Expected.Count -gt 0
            try {
                Set-Lock
                $mismatch = Compare-RuleSet @(Get-OurRule) $run.Expected $facts.Foreign
                $run.ForceRelock = [bool]$mismatch
                if ($repair -and !$mismatch) { Show-Note 'Правила Заслона восстановлены' 'Проверка прошла.' 'Warning' }
            }
            catch { $problems += "не удалось создать правила: $($_.Exception.Message)" }
        }
        $facts.LockOk = !$mismatch -and !$run.ForceRelock
        if ($facts.LockOk) { $run.RulesAt = Get-Date }
        elseif ($mismatch) { $problems += "правила Заслона: $mismatch" }
        else { $problems += 'ожидается повторная установка правил' }
    }

    if ($run.LeakFound.Count -gt 0) { $problems += "утечка мимо VPN: $($run.LeakFound -join ', ')" }
    Update-Warnings
    $facts.Problems = @($problems | Sort-Object -Unique)
    $run.FactsReady = $true
}

# --- режим «Поездка»: Claude закрыт и отрезан от сети на всех подключениях ----------------
# Для поездки туда, где Claude недоступен. Отдельное правило запрещает соединения с сетью
# Anthropic на любых подключениях, включая VPN; Claude и Claude Code закрываются, пока режим
# включен. Страна в это время только показывается и не закрывает интернет.
function Get-TravelRules { @(Get-ZaslonFwRule | Where-Object { $_.Grouping -eq $TravelGroup }) }

function Resolve-ClaudeAddresses {
    $run.NextTravelResolve = (Get-Date).AddMinutes(10)
    if ($Mock) { return @('160.79.104.10') }
    @(foreach ($name in $ClaudeDomains) {
            try { [System.Net.Dns]::GetHostAddresses($name) | ForEach-Object { $_.IPAddressToString } } catch { }
        }) | Where-Object { $_ -and $_ -notmatch '%' } | Sort-Object -Unique
}

function Set-TravelRule([string[]]$Addresses) {
    if (-not $Addresses) { $Addresses = @(Resolve-ClaudeAddresses) }
    $spec = Get-TravelSpec $Addresses ('t' + (Get-Date).ToString('yyMMddHHmmssfff'))
    $old = @(Get-TravelRules)
    Add-Rule $spec
    $rule = @(Get-TravelRules | Where-Object { $_.Name -eq $spec.Name })
    if ($rule.Count -ne 1 -or -not [bool]$rule[0].Enabled -or "$($rule[0].RemoteAddresses)" -in '', '*') {
        foreach ($item in $rule) { Remove-RuleByName $item.Name }
        throw 'правило не создалось'
    }
    foreach ($item in $old) { Remove-RuleByName $item.Name }
    $run.TravelRule = $spec.Name
    $run.TravelFingerprint = Get-RuleFingerprint $rule[0]
    $run.TravelAddresses = @($Addresses)
}

# Сверка правила поездки; возвращает текст проблемы или ничего.
function Update-HostsBlock {
    if ($Mock) { $demo.HostsBlocked = [bool]$run.Travel; return }
    try {
        if (Sync-HostsFile ([bool]$run.Travel)) {
            Write-ZaslonLog "Поездка | ChatGPT $(if ($run.Travel) { 'отрезан' } else { 'снова доступен' }) по именам сайтов"
        }
    }
    catch { if ($run.Travel) { "не удалось отрезать ChatGPT: $($_.Exception.Message)" } }
}

function Update-Travel {
    Update-HostsBlock
    if (-not $run.Travel) {
        foreach ($item in @(Get-TravelRules)) { Remove-RuleByName $item.Name }
        return
    }
    $rules = @(Get-TravelRules)
    $intact = $rules.Count -eq 1 -and $rules[0].Name -eq $run.TravelRule -and [bool]$rules[0].Enabled -and
        (Get-RuleFingerprint $rules[0]) -eq $run.TravelFingerprint
    $addresses = $null
    if ($intact -and (Get-Date) -ge $run.NextTravelResolve) {
        $addresses = @(Resolve-ClaudeAddresses)
        if (($addresses -join ',') -eq (@($run.TravelAddresses) -join ',')) { return }
        Write-ZaslonLog 'Поездка | адреса Claude сменились, обновляю блокировку'
    }
    elseif ($intact) { return }
    elseif ($run.TravelRule) { Show-Note 'Блокировка Claude восстановлена' 'Правило поездки было изменено или удалено.' 'Warning' }
    try { Set-TravelRule $addresses }
    catch { return "не удалось заблокировать Claude: $($_.Exception.Message)" }
}

function Get-TravelApps { @(@('claude') + @($Config.CloseApps) | Where-Object { $_ } | Sort-Object -Unique) }

function Set-Travel([bool]$On) {
    if ($On) {
        $run.Travel = $true
        $run.TravelSince = Get-Date
        Set-TravelRule
        if ($facts.Foreign) { Restore-Internet }   # в поездке страна не закрывает интернет
        Close-Apps 'Режим поездки' (Get-TravelApps)
        $run.NextTravelSweep = (Get-Date).AddSeconds(3)
        $run.TravelProof = ''
        $run.NextTravelProbe = Get-Date
        [void](Update-HostsBlock)
        Show-Note 'Режим поездки включен' 'Claude и ChatGPT закрыты и отрезаны от сети на всех подключениях, даже через VPN.'
    }
    else {
        $run.Travel = $false
        foreach ($item in @(Get-TravelRules)) { Remove-RuleByName $item.Name }
        [void](Update-HostsBlock)
        $run.TravelRule = $null
        $run.TravelProof = ''
        $counter.Failures = 0
        $run.NextCountry = Get-Date
        $run.NextOtherSources = Get-Date
        Show-Note 'Режим поездки выключен' 'Claude снова может подключаться – только при разрешенной стране.'
    }
    Save-State
}

# Проверка: попытка соединиться с Claude обычным путем (через VPN, если он есть).
# Windows должна отказать – это и есть доказательство, что блокировка держит.
function Start-TravelProbe {
    $run.NextTravelProbe = (Get-Date).AddSeconds($(if ($Mock) { 1 } else { $Config.LeakTestSeconds }))
    if ($Mock) { Complete-TravelProbe $(if ($demo.TravelLeak) { 'Answered' } else { 'Denied' }); return }
    $client = New-Object System.Net.Sockets.TcpClient
    try { $task = $client.ConnectAsync([System.Net.IPAddress]::Parse('160.79.104.10'), 443) }
    catch { $client.Dispose(); Complete-TravelProbe 'Denied'; return }
    $run.TravelJob = @{ Client = $client; Task = $task; Started = Get-Date }
}

function Step-TravelProbe {
    $job = $run.TravelJob
    if (-not $job) { return }
    if (-not $job.Task.IsCompleted -and ((Get-Date) - $job.Started).TotalSeconds -lt 3) { return }
    $outcome = Get-ProbeOutcome @{ Type = 'Tcp'; Task = $job.Task; Outcome = 'Silent' }
    try { $job.Client.Dispose() } catch { }
    $run.TravelJob = $null
    Complete-TravelProbe $outcome
}

function Complete-TravelProbe([string]$Outcome) {
    $run.TravelCheckedAt = Get-Date
    $run.TravelProof = switch ($Outcome) { 'Denied' { 'Proven' } 'Answered' { 'Leak' } default { 'Unknown' } }
    if ($run.TravelProof -eq 'Proven') { $run.TravelProvenAt = Get-Date }
    if ($run.TravelProof -eq 'Leak') {
        if (-not $run.TravelLeakWarned) {
            $run.TravelLeakWarned = $true
            Show-Note 'Claude доступен!' 'Режим поездки включен, но соединение с Claude прошло. Пересоздаю блокировку и закрываю Claude.' 'Error'
            $run.TravelRule = $null
            Close-Apps 'Режим поездки' (Get-TravelApps)
        }
    }
    else { $run.TravelLeakWarned = $false }
}

# --- предупреждения: не дыры, но о них стоит знать ---------------------------------
function Get-ClaudeIps {
    if ($Mock) { return @('160.79.104.10') }
    if ((Get-Date) -lt $run.NextClaudeResolve -and $run.ClaudeIps) { return $run.ClaudeIps }
    $run.NextClaudeResolve = (Get-Date).AddMinutes(5)
    $run.ClaudeIps = @(foreach ($name in 'claude.ai', 'api.anthropic.com') {
            try { [System.Net.Dns]::GetHostAddresses($name) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | ForEach-Object { $_.IPAddressToString } } catch { }
        })
    $run.ClaudeIps
}

function Update-Warnings {
    $list = @()
    if (@($run.ActiveBypass).Count) {
        $claudeOutside = @(Get-ClaudeIps | Where-Object { Test-SpanSet $run.BypassSet $_ })
        if ($claudeOutside.Count) { $list += 'Claude идет мимо VPN: его адрес в исключениях Amnezia. Claude увидит ваш настоящий адрес (страна та же).' }
    }
    if ($run.AmbiguousRoutes) {
        $list += if ($Config.ExclusionsPolicy -eq 'allow') {
            'Сервер VPN сменился вместе с исключениями: адреса пропущены по вашему решению, но новый сервер Заслон не запомнил. Выключите исключения в Amnezia на минуту, чтобы он его запомнил.'
        }
        else { 'Сервер VPN сменился, а в Amnezia включены исключения: отличить сервер не могу, поэтому ничего не открываю. Выключите исключения в Amnezia на минуту, чтобы Заслон запомнил новый сервер.' }
    }
    if (@($run.DnsHoles).Count) {
        $list += "AmneziaVPN пропускает DNS-запросы к $($run.DnsHoles -join ', ') мимо туннеля, правила Заслона их не останавливают. Обычные программы это не задевает. Чтобы закрыть обход, замените этот DNS в настройках AmneziaVPN."
    }
    if ($run.NoProbeTargets) { $list += 'Все адреса для проверки связи попали в исключения Amnezia: проверка связи и утечек через интернет сейчас не работает.' }
    if (@($run.HugeRoutes).Count) { $list += "Amnezia ведет мимо VPN слишком большие диапазоны ($($run.HugeRoutes -join ', ')): они закрыты." }
    if (@($run.ProxyOther).Count) { $list += "В Windows настроен прокси ($($run.ProxyOther -join ', ')). Страну, которую видят сайты, определит он." }
    if ($run.PacUrl -and -not $run.AutoProxyAt) { $list += 'Включена автонастройка прокси (PAC): Заслон еще не проверил, куда она ведет.' }
    $run.Warnings = $list
}

# --- проверка утечек: попытки выйти в сеть напрямую через сетевую карту ---------
# Каждая попытка привязана к адресу Wi-Fi или кабеля, то есть идет мимо туннеля.
# Windows отвечает на заблокированное соединение отказом «доступ запрещен»: это и есть
# доказательство, что брандмауэр держит. Попытка в домашнюю сеть (ее Заслон пропускает)
# показывает, чьи это правила: Заслона или самой Amnezia.
function Stop-LeakTest {
    $job = $run.LeakJob
    if (-not $job) { return }
    if ($job.Native) { [Zaslon.UdpDrops]::Reset($false) }
    Stop-UdpRead $job
    foreach ($probe in $job.Probes) { try { if ($probe.Client) { $probe.Client.Dispose() } } catch { } }
    $run.LeakJob = $null
}

function New-LeakProbe([string]$Type, [string]$Kind, [string]$Local, [string]$Remote, [int]$Port, [bool]$Control = $false) {
    $probe = @{ Type = $Type; Kind = $Kind; Control = $Control; Client = $null; Task = $null; Outcome = 'Silent'; Remote=$Remote; Port=$Port }
    try {
        $localEnd = New-Object System.Net.IPEndPoint ([System.Net.IPAddress]::Parse($Local)), 0
        $remoteIp = [System.Net.IPAddress]::Parse($Remote)
        if ($Type -eq 'Tcp') {
            $probe.Client = New-Object System.Net.Sockets.TcpClient $localEnd
            $probe.Task = $probe.Client.ConnectAsync($remoteIp, $Port)
        }
        else {
            $probe.Client = New-Object System.Net.Sockets.UdpClient $localEnd
            $query = New-DnsQuery 'example.com'
            $destination = New-Object System.Net.IPEndPoint $remoteIp, $Port
            $probe.Local = $Local
            $probe.LocalPort = $probe.Client.Client.LocalEndPoint.Port
            $sent = [datetime]::UtcNow
            [void]$probe.Client.Send($query, $query.Length, $destination)
            $probe.SentUtc = $sent
            $probe.Task = $probe.Client.ReceiveAsync()
        }
    }
    catch {
        $code = if ($_.Exception.InnerException) { "$($_.Exception.InnerException.SocketErrorCode)" } else { "$($_.Exception.SocketErrorCode)" }
        if ($code -eq 'AccessDenied') { $probe.Outcome = 'Denied' }
    }
    $probe
}

function Get-ProbeOutcome($Probe) {
    if (-not $Probe.Task) { return $Probe.Outcome }
    if ($Probe.Task.Status -eq 'RanToCompletion') { return 'Answered' }
    if ($Probe.Task.IsFaulted) {
        switch ("$($Probe.Task.Exception.InnerException.SocketErrorCode)") {
            'AccessDenied' { return 'Denied' }
            'ConnectionRefused' { return 'Answered' }
        }
    }
    'Silent'
}

# AmneziaVPN разрешает порт 53 своих DNS-серверов на всех сетевых картах, и это разрешение сильнее запретов
# брандмауэра Windows. Обычные запросы идут в туннель, но программа, привязанная к адресу Wi-Fi, пройдет мимо.
# Закрыть это правилом нельзя, поэтому Заслон проверяет и предупреждает. Проба – только TCP-подключение, без запроса.
function Step-DnsHole([datetime]$Now) {
    if ($Mock) { return }
    if ($run.DnsHoleJob) {
        $probes = @($run.DnsHoleJob.Probes)
        $open = @($probes | Where-Object { $_.Task -and -not $_.Task.IsCompleted }).Count
        if ($open -and ($Now - $run.DnsHoleJob.Started).TotalSeconds -lt 4) { return }
        $holes = @($probes | Where-Object { (Get-ProbeOutcome $_) -eq 'Answered' } | ForEach-Object { $_.Remote } | Sort-Object -Unique)
        foreach ($probe in $probes) { try { if ($probe.Client) { $probe.Client.Dispose() } } catch { } }
        $run.DnsHoleJob = $null
        if ($holes.Count -and ($holes -join ',') -ne (@($run.DnsHoles) -join ',')) {
            Show-Note 'DNS может пройти мимо VPN' "AmneziaVPN пропускает порт 53 к $($holes -join ', ') в обход туннеля. Замените этот DNS в настройках AmneziaVPN." 'Warning' -Quiet
        }
        $run.DnsHoles = $holes
        return
    }
    if (!$facts.VpnUp -or $facts.Paused) { $run.DnsHoles = @(); return }
    if ($Now -lt $run.NextDnsHole) { return }
    $run.NextDnsHole = $Now.AddMinutes(5)
    $servers = @(Get-VpnDns)
    $probes = @(foreach ($nic in Get-PhysicalNic $run.Net) {
        if (!@($nic.Gateway).Count) { continue }
        foreach ($ip in $nic.IPv4 | Where-Object { $_ -notlike '169.254.*' }) { foreach ($server in $servers) { New-LeakProbe 'Tcp' 'DNS VPN' $ip $server 53 } }
    })
    if ($probes.Count) { $run.DnsHoleJob = @{ Started = $Now; Probes = $probes } } else { $run.DnsHoles = @() }
}

function Complete-LeakTest([hashtable]$Verdict) {
    $found = @($Verdict.Found)
    # Проверка не нашла утечку, но и не подтвердила запрет. Если до этого он был подтвержден, один раз
    # повторяем сразу: правила сверяются каждый такт, а задержка проверки – еще не утечка.
    $trusted = $run.LeakProof -in 'Proven', 'Masked' -or ($run.LeakProof -eq 'Unknown' -and $run.LeakStats.ControlOnly)
    if ($Verdict.Proof -eq 'Unknown' -and !$Verdict.ControlOnly -and $trusted -and !$run.LeakDoubt) {
        $run.LeakDoubt = $true
        $run.LeakDue = (Get-Date).AddSeconds(1)
        Write-ZaslonLog "Проверка утечек | повторяю сразу: $($Verdict.Reason)"
        return
    }
    $run.LeakDoubt = $false
    if ($run.Day) { $run.Day.LeakChecks++; if ($found.Count) { $run.Day.Leaks++ } }
    $first = $found.Count -gt 0 -and $run.LeakFound.Count -eq 0
    $run.LeakFound = $found
    $run.LeakAt = Get-Date
    $previous=$run.LeakStats
    $run.LeakStats = $Verdict
    $delay=$Config.LeakTestSeconds
    if ($Verdict.Proof -eq 'Unknown') {
        if ($previous.Reason -ne $Verdict.Reason) { $run.LeakRetries=0 }
        $run.LeakRetries++
        if ($run.LeakRetries -le 2) { $delay=1 }
        elseif (!$Verdict.ControlOnly) { $delay=[math]::Min(3,[int]$delay) }
    } else { $run.LeakRetries=0 }
    $run.LeakDue=$run.LeakAt.AddSeconds($delay)
    if ($Verdict.Proof -eq 'Proven') { $run.LeakProvenAt = Get-Date }
    # В журнал – каждая смена итога, чтобы история проверок не терялась.
    if ($Verdict.Proof -ne $run.LeakProof -or $previous.Reason -ne $Verdict.Reason) {
        $run.LeakProof = $Verdict.Proof
        $text = switch ($Verdict.Proof) {
            'Proven' { "правила Заслона подтверждены: отбито $($Verdict.Denied) из $($Verdict.Total)" }
            'Masked' { 'контрольное подключение заблокировано, источник блокировки неизвестен' }
            'Leak' { "утечка: $($found -join ', ')" }
            default { "$($Verdict.Reason) Повтор через $delay с." }
        }
        if ($Verdict.Proof -eq 'Unknown') {
            Show-Note 'Повторная проверка утечек' $text $(if ($Verdict.ControlOnly) { 'Info' } else { 'Warning' }) -Quiet
        } elseif ($previous.Proof -eq 'Unknown' -and !$found.Count) {
            Show-Note 'Проверка завершена' $text -Quiet
        } else { Write-ZaslonLog "Проверка утечек | $text" }
    }
    if ($first) {
        Show-Note 'Утечка!' "Мимо VPN проходит: $($found -join ', '). Пересоздаю правила." 'Error'
        $run.ForceRelock = $true
    }
    if ($run.ManualLeak) {
        $run.ManualLeak = $false
        if ($found.Count -gt 0 -and -not $first) { Show-Note 'Утечка сохраняется' "Мимо VPN проходит: $($found -join ', ')." 'Error' }
        elseif ($found.Count -eq 0) {
            $text = switch ($Verdict.Proof) {
                'Proven' { "Брандмауэр отбил $($Verdict.Denied) из $($Verdict.Total) попыток, а домашняя сеть доступна: держат правила Заслона." }
                'Masked' { 'Контрольное подключение заблокировано. Нельзя отделить действие Заслона от других ограничений.' }
                default { "$($Verdict.Reason) Повтор через $delay с." }
            }
            Show-Note $(if ($Verdict.Proof -eq 'Proven') { 'Проверка пройдена' } else { 'Проверка не дала полного ответа' }) $text
        }
    }
}

function Start-LeakTest {
    if ($run.LeakJob) { return }
    if ($Mock) {
        $proof = if ($demo.Leak) { 'Leak' } elseif ($demo.VpnUp) { 'Masked' } else { 'Proven' }
        Complete-LeakTest @{ Found = @(if ($demo.Leak) { 'интернет (TCP)' }); Proof = $proof; Denied = 3; Total = 3 }
        return
    }
    if ($run.UdpEvents) { [Zaslon.UdpDrops]::Reset($true) }
    $probes = @()
    foreach ($nic in Get-PhysicalNic $run.Net) {
        foreach ($ip in $nic.IPv4 | Where-Object { $_ -notlike '169.254.*' }) {
            $target = @(Get-ProbeTargets 1)[0]
            # Адаптер без шлюза (Hyper-V, WSL, точка доступа) в интернет не ведет: «сеть недоступна»
            # с него – не довод против защиты, а «нет ответа» закрыло бы программам сеть.
            if ($target -and @($nic.Gateway).Count) {
                $probes += New-LeakProbe 'Tcp' 'интернет (TCP)' $ip $target 443
                $probes += New-LeakProbe 'Udp' 'интернет (UDP)' $ip $target 53
            }
            foreach ($gateway in $nic.Gateway) {
                foreach ($type in 'Tcp', 'Udp') {
                    $probe = New-LeakProbe $type "DNS роутера ($($type.ToUpper()))" $ip $gateway 53
                    $probe.Lan = $true
                    $probes += $probe
                }
                $probes += New-LeakProbe 'Tcp' 'домашняя сеть' $ip $gateway 80 $true
            }
        }
        foreach ($ip in $nic.IPv6) { $probes += New-LeakProbe 'Tcp' 'IPv6' $ip '2606:4700:4700::1001' 443 }
    }
    $run.LeakJob = @{ Started = Get-Date; Probes = $probes; Native = $run.UdpEvents }
}

function Step-LeakTest {
    $job = $run.LeakJob
    if (-not $job -or $Mock) { return }
    $age = ((Get-Date) - $job.Started).TotalSeconds
    $pending = @($job.Probes | Where-Object { $_.Type -eq 'Tcp' -and $_.Task -and -not $_.Task.IsCompleted }).Count
    # События сброса Windows хранит 30 с. По запоздавшей проверке вывод сделать нельзя, начинаем заново.
    $answered = $false
    foreach ($probe in $job.Probes) {
        $probe.Outcome = Get-ProbeOutcome $probe
        if (!$probe.Control -and $probe.Outcome -eq 'Answered') { $answered = $true }
    }
    if (!$answered) {
        if ($age -gt 25 -or $age -lt 0) { Stop-LeakTest; $run.LeakDue = Get-Date; return }
        $waiting = $age -lt 2.5 -or ($pending -gt 0 -and $age -lt 4)
        Step-UdpRead $job $waiting
        if ($waiting) { return }
    }
    foreach ($probe in $job.Probes) {
        $probe.Outcome = Get-ProbeOutcome $probe
        if ($probe.DropConfirmed -and $probe.Outcome -eq 'Silent') { $probe.Outcome='Denied' }
    }
    Stop-LeakTest
    Complete-LeakTest (Get-LeakVerdict $job.Probes)
}

# --- страна -----------------------------------------------------------------
function Stop-CountryCheck {
    foreach ($item in $run.Pending) { try { if (-not $item.Process.HasExited) { $item.Process.Kill() }; $item.Process.Dispose() } catch { } }
    $run.Pending = @()
}

# Демо: настоящее окно-заменитель Claude, которое Заслон по-настоящему закрывает и открывает.
# Блокнот не подходит: в Windows 11 все его окна – один процесс, закрылись бы и ваши заметки.
function Open-StandIn {
    $title = 'Заслон: демо вместо Claude'
    $text = 'Это окно изображает Claude в демо-режиме. Заслон закроет его, когда пропадет VPN или связь.'
    $process = Start-Process cmd.exe -ArgumentList "/k title $title & echo $text" -PassThru
    $run.StandIns = @(@($run.StandIns) + $process.Id)
}

function Get-StandIns { @($run.StandIns | ForEach-Object { Get-Process -Id $_ -ErrorAction SilentlyContinue }) }

function Close-Apps([string]$Reason, [string[]]$Names = @($Config.CloseApps)) {
    if ($Mock -and -not $SelfTest) {
        $alive = @(Get-StandIns)
        if (-not $alive.Count) { return }
        $alive | Stop-Process -Force -ErrorAction SilentlyContinue
        $run.StandIns = @()
        $run.ClaudeClosed = $true
        Show-Note 'Программы закрыты' "$Reason. Закрыто окно-заменитель Claude." 'Warning'
        return
    }
    if (-not $Names) { return }
    $targets = @(Get-Process -Name $Names -ErrorAction SilentlyContinue |
        Where-Object { $_.ProcessName -notmatch $NeverClose -and $_.ProcessName -notmatch $ProtectedApps -and $_.Id -ne $PID })
    if ($targets.Count -eq 0) { return }
    $names = ($targets | Group-Object ProcessName | ForEach-Object { $_.Name }) -join ', '
    if ($Mock) {
        Show-Note 'Программы' "$Reason. Закрыл бы: $names (процессов: $($targets.Count))" 'Warning'
        $demo.ClaudeRunning = $false
        $run.ClaudeClosed = $true
        return
    }
    $targets | Stop-Process -Force -ErrorAction SilentlyContinue
    if (@($targets | Where-Object { $_.ProcessName -eq 'claude' }).Count) { $run.ClaudeClosed = $true }
    Show-Note 'Программы закрыты' "$Reason. Закрыто: $names" 'Warning'
}

# Чужая страна: включается заранее созданное правило, это доли секунды.
function Set-Foreign([bool]$On) {
    $facts.Foreign = $On
    $name = $run.CountryRule
    if ($name -and @(Get-OurRule | Where-Object { $_.Name -eq $name }).Count -eq 1) {
        Set-RuleEnabled $name $On
        return [bool](@(Get-OurRule | Where-Object { $_.Name -eq $name -and [bool]$_.Enabled -eq $On }).Count)
    }
    if (-not $On) { return $true }
    # Набора правил нет: ставим одно правило на весь интернет.
    $spec = @(Get-RuleSpec $run.Servers ('f' + (Get-Date).ToString('HHmmssfff')) $true) |
        Where-Object { $_.Group -eq $CountryGroup }
    try { Add-Rule $spec; $run.CountryRule = $spec.Name; $true } catch { $false }
}

function Complete-CountryCheck([object[]]$Results) {
    foreach ($result in $Results) {
        $run.CountryBySource[$result.Name] = @{ Country = $result.Country; At = Get-Date; Primary = [bool]$result.Primary }
    }
    if ($run.VerifyCountry) {
        $run.VerifyCountry = $false
        if (@($Results | Where-Object { $_.Country }).Count -gt 0) {
            Show-Note 'Блокировка не сработала' 'Интернет все еще доступен через туннель.' 'Error'
        }
        return
    }
    if ($run.Travel) {
        # Claude заблокирован: страна только показывается и не закрывает интернет.
        $run.CountrySeen = @($Results | ForEach-Object { $_.Country })
        $run.CountryAt = Get-Date
        return
    }
    $run.CountrySeen = @($Results | Where-Object { $_.Primary } | ForEach-Object { $_.Country })
    $run.CountryAt = Get-Date
    $verdict = Get-SourceVerdict $Results $Config.AllowedCountries
    if ($verdict.Verdict -eq 'Ok') { $run.CountryOkAt = Get-Date }
    elseif ($verdict.Verdict -eq 'Foreign') { $run.CountryOkAt = [datetime]::MinValue }
    switch (Step-Country $counter $verdict.Verdict) {
        'Foreign' {
            $run.ForeignBy = @($verdict.By)
            $run.ForeignCodes = @($verdict.By | ForEach-Object { ($_ -split ': ')[-1] } | Sort-Object -Unique)
            $seen = ($verdict.By | ForEach-Object { $name, $code = $_ -split ': '; "$name – $(Get-CountryName $code)" }) -join ', '
            if (Set-Foreign $true) {
                $run.VerifyCountry = -not $Mock
                $what = if ($Mock) { 'Закрыл бы интернет.' } else { 'Интернет закрыт.' }
                Show-Note 'Чужая страна!' "$seen. $what" 'Error'
            }
            else { Show-Note 'Чужая страна!' "$seen. Интернет закрыть НЕ удалось." 'Error' }
            if ($Config.CloseAppsOnForeign) { Close-Apps 'Чужая страна' }
        }
        'Unknown' { Show-Note 'Не могу проверить страну' 'Серверы Claude не отвечают.' 'Warning' }
    }
}

function Step-CountryCheck {
    # Страна проверяется везде, где есть связь: через VPN или в режимах без защиты.
    # Адрес при этом может меняться (дома, у родителей) – важна только страна.
    $internetOpen = ($facts.VpnUp -or $facts.Paused) -and $facts.Online
    if (-not $Config.CheckCountry -or -not ($internetOpen -or $run.VerifyCountry)) { Stop-CountryCheck; return }
    if ($facts.Foreign -and -not $run.VerifyCountry) { return }

    if ($run.Pending.Count -gt 0) {
        if (@($run.Pending | Where-Object { -not $_.Process.HasExited }).Count -gt 0) { return }
        $results = @(foreach ($item in $run.Pending) {
                @{ Name = $item.Source.Name; Primary = [bool]$item.Source.Primary
                   Country = Get-CountryFromText (Read-CurlText $item.Process) $item.Source.Format }
            })
        $run.Pending = @()
        Complete-CountryCheck $results
    }
    elseif ((Get-Date) -ge $run.NextCountry) {
        $run.NextCountry = (Get-Date).AddSeconds($countryEvery)
        # Claude спрашиваем каждые несколько секунд, независимые сервисы – реже,
        # чтобы не упереться в их ограничения на число запросов.
        $others = (Get-Date) -ge $run.NextOtherSources
        if ($others) { $run.NextOtherSources = (Get-Date).AddSeconds($(if ($Mock) { 1 } else { $Config.OtherSourcesSeconds })) }
        $sources = @($Config.CountrySources | Where-Object { ($_.Primary -and -not $run.Travel) -or $others })
        if (-not $sources.Count) { return }
        if ($Mock) {
            Complete-CountryCheck @($sources | ForEach-Object {
                    @{ Name = $_.Name; Primary = [bool]$_.Primary; Country = $(if ($demo.CountryQuiet) { $null } elseif ($_.Primary) { $demo.Country } else { $demo.OtherCountry }) } })
        }
        else { $run.Pending = @($sources | ForEach-Object { @{ Source = $_; Process = Start-Curl "-s -m 4 `"$($_.Url)`"" } }) }
    }
}

# --- живая связь ------------------------------------------------------------------
# Значок VPN может гореть, когда связи уже нет: пропал Wi-Fi, а Amnezia еще минуты
# переподключается. Поэтому каждые несколько секунд Заслон открывает настоящие
# соединения: через туннель в режиме «Защита» или напрямую в режимах без защиты.
function Reset-Online {
    $run.Pulse.Fails = 0
    $run.Pulse.Online = $true
    $facts.Online = $true
    $run.NextPulse = Get-Date
}

function Stop-Pulse {
    $job = $run.PulseJob
    if (-not $job) { return }
    foreach ($probe in $job.Probes) { try { if ($probe.Client) { $probe.Client.Dispose() } } catch { } }
    $run.PulseJob = $null
}

function Complete-Pulse([bool]$Alive) {
    $run.LinkVerified = $Alive -and $facts.VpnUp -and !$facts.Paused
    $was = $facts.Online
    $facts.Online = Step-Online $run.Pulse $Alive $(if ($Mock) { 1 } else { 2 })
    $run.PulseAt = Get-Date
    if ($was -and -not $facts.Online) {
        $run.OfflineSince = Get-Date
        Write-ZaslonLog 'Связь | пропала: соединения не проходят'
    }
    if (-not $was -and $facts.Online) {
        Write-ZaslonLog 'Связь | вернулась'
        $run.NextCountry = Get-Date
        $run.LeakDue = Get-Date
    }
}

function Start-Pulse {
    $run.NextPulse = (Get-Date).AddSeconds($(if ($Mock) { 1 } else { $Config.PulseSeconds }))
    $targets = @(Get-ProbeTargets 2)
    $run.NoProbeTargets = $targets.Count -eq 0
    if ($run.NoProbeTargets) { return }   # стучаться некуда: связь не считаем потерянной
    if ($Mock) {
        $alive = $demo.WifiUp -and ($facts.Paused -or ($demo.VpnUp -and -not $demo.TunnelDead))
        Complete-Pulse $alive
        return
    }
    $local = $null
    if ($facts.VpnUp -and -not $facts.Paused) {
        $local = @($run.Net | Where-Object { $_.Name -eq $Config.VpnAdapter } | ForEach-Object { $_.IPv4 }) | Select-Object -First 1
    }
    $probes = foreach ($target in $targets) {
        $probe = @{ Client = $null; Task = $null }
        try {
            $probe.Client = if ($local) { New-Object System.Net.Sockets.TcpClient (New-Object System.Net.IPEndPoint ([System.Net.IPAddress]::Parse($local)), 0) }
                else { New-Object System.Net.Sockets.TcpClient }
            $probe.Task = $probe.Client.ConnectAsync([System.Net.IPAddress]::Parse($target), 443)
        }
        catch { }
        $probe
    }
    $run.PulseJob = @{ Started = Get-Date; Probes = @($probes) }
}

function Step-Pulse {
    $job = $run.PulseJob
    if (-not $job) { return }
    $alive = @($job.Probes | Where-Object {
            $_.Task -and ($_.Task.Status -eq 'RanToCompletion' -or
                ($_.Task.IsFaulted -and "$($_.Task.Exception.InnerException.SocketErrorCode)" -eq 'ConnectionRefused')) }).Count -gt 0
    $pending = @($job.Probes | Where-Object { $_.Task -and -not $_.Task.IsCompleted }).Count
    if (-not $alive -and $pending -gt 0 -and ((Get-Date) - $job.Started).TotalSeconds -lt 3) { return }
    Stop-Pulse
    Complete-Pulse $alive
}

# --- режимы: защита, пауза, без VPN ---------------------------------------
function Suspend-Protection {
    Close-AppNetwork 'Пауза или работа без VPN'
    Stop-CountryCheck
    Stop-LeakTest
    Remove-AllRules
    $run.Expected = @{}
    $run.CountryRule = $null
    $run.LeakFound = @()
    $facts.Paused = $true
    $facts.Foreign = $false
    $facts.LockOk = $false
    $facts.Problems = @()
    $run.NextFull = Get-Date
    Reset-Online
}

function Resume-Protection {
    $facts.Paused = $false
    $run.ForceRelock = $true
    $run.LastLockAttempt = [datetime]::MinValue
    $run.NextCountry = Get-Date
    # Правила ставятся сразу, чтобы щит ни на миг не показал «защита не работает».
    Update-Facts $false
    $run.NextFull = (Get-Date).AddSeconds($fullEvery)
}

function Save-State {
    $state = [ordered]@{ Mode = $run.Mode; PauseUntil = $run.PauseUntil.ToString('o'); NotifiedVersion = $run.NotifiedVersion
        Travel = [bool]$run.Travel; TravelSince = $run.TravelSince.ToString('o') }
    if ($Mock) { $run.SavedState = $state; return }
    try { $state | ConvertTo-Json | Set-Content -Path $StateFile -Encoding UTF8 } catch { }
}

function Read-State {
    if ($Mock -or -not (Test-Path $StateFile)) { return $null }
    try { Get-Content $StateFile -Raw -Encoding UTF8 | ConvertFrom-Json } catch { $null }
}

# Protect - только через VPN; Paused - без VPN на время; NoVpn - без VPN, пока не включат.
# Режим сохраняется на диске и переживает перезагрузку.
function Set-Mode([string]$Mode, [int]$Minutes = 0) {
    if ($Mode -eq 'Protect') {
        $run.Mode = 'Protect'
        Resume-Protection
    }
    else {
        if (-not $facts.Paused) { Suspend-Protection }
        $run.Mode = $Mode
        if ($Mode -eq 'Paused') {
            if ($Minutes -le 0) { $Minutes = $Config.PauseMinutes }
            $run.PauseUntil = (Get-Date).AddMinutes($Minutes)
        }
    }
    Save-State
}

function Restore-Internet {
    Stop-CountryCheck
    [void](Set-Foreign $false)
    $run.ForeignBy = @()
    $run.ForeignCodes = @()
    Reset-Online
    $run.VerifyCountry = $false
    $counter.Failures = 0
    $run.NextCountry = Get-Date
}

function Invoke-LeakCheck {
    if (-not $facts.LockOk) { Show-Note 'Проверка невозможна' 'Сейчас правила Заслона не действуют.' 'Warning'; return }
    $run.ManualLeak = $true
    Start-LeakTest
}

function Invoke-CountryCheck {
    if (-not $Config.CheckCountry) { Show-Note 'Проверка выключена' 'Слежение за страной выключено в настройках.' 'Warning'; return }
    if (-not $facts.Paused -and -not $facts.VpnUp) { Show-Note 'Проверка невозможна' 'Интернет закрыт, пока VPN не подключен.' 'Warning'; return }
    $counter.Failures = 0
    $run.NextCountry = Get-Date
}

# --- что показывать ---------------------------------------------------------
$palette = @{ Green = '#22C55E'; Red = '#EF4444'; Orange = '#F59E0B'; Gray = '#64748B'; Blue = '#3B82F6'; Indigo = '#6366F1' }
$marks = @{
    Check = 'M7.8,12.4 L10.8,15.4 L16.4,9.2'
    Cross = 'M9.2,9.2 L14.8,14.8 M14.8,9.2 L9.2,14.8'
    Bang  = 'M12,7.4 L12,12.6 M12,16.1 L12,16.3'
    Ask   = 'M9.7,9.7 C9.7,8.3 10.7,7.4 12,7.4 C13.4,7.4 14.3,8.3 14.3,9.5 C14.3,11.1 12,11.3 12,13.1 M12,16.1 L12,16.3'
    Pause = 'M10.2,8.8 L10.2,15.2 M13.8,8.8 L13.8,15.2'
    Wait  = 'M12,8.2 L12,12.3 L14.6,13.8'
}
$countryNames = @{
    KZ = 'Казахстан'; RU = 'Россия'; BY = 'Беларусь'; AM = 'Армения'; GE = 'Грузия'; KG = 'Кыргызстан'
    UZ = 'Узбекистан'; TJ = 'Таджикистан'; TM = 'Туркменистан'; AZ = 'Азербайджан'; MN = 'Монголия'
    TR = 'Турция'; DE = 'Германия'; NL = 'Нидерланды'; FI = 'Финляндия'; PL = 'Польша'; FR = 'Франция'
    GB = 'Великобритания'; IE = 'Ирландия'; US = 'США'; CA = 'Канада'; AE = 'ОАЭ'; LV = 'Латвия'; LT = 'Литва'
    EE = 'Эстония'; SE = 'Швеция'; NO = 'Норвегия'; DK = 'Дания'; CH = 'Швейцария'; AT = 'Австрия'
    CZ = 'Чехия'; SK = 'Словакия'; HU = 'Венгрия'; RO = 'Румыния'; BG = 'Болгария'; RS = 'Сербия'
    ME = 'Черногория'; HR = 'Хорватия'; GR = 'Греция'; CY = 'Кипр'; IT = 'Италия'; ES = 'Испания'
    PT = 'Португалия'; BE = 'Бельгия'; LU = 'Люксембург'; UA = 'Украина'; MD = 'Молдова'; IL = 'Израиль'
    EG = 'Египет'; TH = 'Таиланд'; VN = 'Вьетнам'; ID = 'Индонезия'; MY = 'Малайзия'; IN = 'Индия'
    JP = 'Япония'; KR = 'Южная Корея'; SG = 'Сингапур'; HK = 'Гонконг'; CN = 'Китай'; AU = 'Австралия'
    BR = 'Бразилия'; AR = 'Аргентина'; MX = 'Мексика'; QA = 'Катар'; SA = 'Саудовская Аравия'
}
# Понятные имена для программ, которые закрывает Заслон.
$appNames = @{
    claude = 'Claude и Claude Code'; chatgpt = 'ChatGPT'; codex = 'Codex'; chrome = 'Google Chrome'; msedge = 'Microsoft Edge'; firefox = 'Firefox'
    telegram = 'Telegram'; code = 'VS Code'; cursor = 'Cursor'; opera = 'Opera'; brave = 'Brave'; yandex = 'Яндекс Браузер'
}

function Get-CountryName([string]$Code) {
    if ($countryNames.ContainsKey($Code)) { $countryNames[$Code] } else { $Code }
}
function Get-AppName([string]$Name) {
    if ($appNames.ContainsKey($Name)) { return $appNames[$Name] }
    $known = @($run.Programs | Where-Object { $_.Name -eq $Name })[0]
    if ($known) { $known.Title } else { $Name }
}

function Format-Ago([datetime]$Time) {
    if ($Time -eq [datetime]::MinValue) { return 'еще не было' }
    $seconds = ((Get-Date) - $Time).TotalSeconds
    if ($seconds -lt 5) { 'только что' }
    elseif ($seconds -lt 60) { "$([int]$seconds) с назад" }
    elseif ($seconds -lt 3600) { "$([int][math]::Floor($seconds / 60)) мин назад" }
    else { "в $($Time.ToString('HH:mm'))" }
}

function Format-Span([timespan]$Span) {
    if ($Span.TotalMinutes -lt 1) { 'меньше минуты' }
    elseif ($Span.TotalHours -lt 1) { "$([int][math]::Ceiling($Span.TotalMinutes)) мин" }
    else { "$([int][math]::Floor($Span.TotalHours)) ч $($Span.Minutes) мин" }
}

function Get-NetTypeName($Nic) {
    if ($Nic.Name -eq $Config.VpnAdapter) { return 'туннель VPN' }
    switch ($Nic.Type) {
        'Wireless80211' { 'Wi-Fi' }
        { $_ -in 'Ethernet', 'GigabitEthernet', 'FastEthernetT', 'FastEthernetFx' } { 'кабель' }
        { $_ -like 'Wwan*' } { 'модем' }
        'Ppp' { 'PPPoE' }
        default { 'другая' }
    }
}

# Главная карточка: что происходит и что с этим сделать (до двух кнопок).
function Get-StatusView {
    $state = Get-ShieldState $facts
    $problems = @($facts.Problems)
    $codes = @($run.CountrySeen | Where-Object { $_ } | Sort-Object -Unique)
    $allowed = (@($Config.AllowedCountries) | ForEach-Object { Get-CountryName $_ }) -join ', '
    $apps = (@($Config.CloseApps) | ForEach-Object { Get-AppName $_ }) -join ', '
    $view = @{ State = $state }
    switch ($state) {
        'Protected' {
            $bypassCount = @($run.ActiveBypass).Count
            $text = if ($bypassCount) { "Мимо VPN идут только разрешенные сайты-исключения (адресов: $bypassCount)." }
                else { 'Соединение через VPN работает. Правила Windows проверены.' }
            $guard=$run.Apps
            if ($guard.Shared) { $text="Только наблюдение за общими процессами · $($guard.Shared). Подробности в журнале." }
            $view += @{ Color = $palette.Green; Mark = $marks.Check; Title = 'Защита работает'; Text = $text }
            if ($guard.Hold -or $guard.Error -or $guard.Missing.Count -or $guard.Alerts.Count) {
                $view.Color=$palette.Orange
                $view.Mark=$marks.Bang
                $view.Title=if ($guard.Error) { 'Ошибка проверки правил' }
                    elseif ($guard.Hold) { 'Доступ программ закрыт' } else { 'Проверьте программы' }
                $view.Text=if ($guard.Error) { $guard.Error } elseif ($guard.Hold) { $guard.Hold }
                    elseif ($guard.Alerts.Count) { $guard.Alerts -join ', ' }
                    else { "Запущены без правила · $($guard.Missing -join ', ')" }
            }
            if (Test-ClaudeReady) { $view.Primary = @{ Text = 'Открыть Claude'; Action = 'OpenClaude' } }
        }
        'Closed' {
            $closed = if ($Config.CloseAppsOnVpnDrop -and $apps) { " Пока связи нет, закрыто: $apps." } else { '' }
            $hasLink = @(Get-PhysicalNic $run.Net).Count -gt 0
            if (-not $hasLink) {
                $view += @{ Color = $palette.Gray; Mark = $marks.Wait; Title = 'Нет интернета'
                    Text = "Wi-Fi или кабель не подключены.$closed Когда сеть появится, VPN переподключится и все вернется само." }
            }
            elseif ($facts.VpnUp) {
                $view += @{ Color = $palette.Gray; Mark = $marks.Wait; Title = 'VPN не отвечает'
                    Text = "VPN включен, но через него ничего не проходит $(Format-Ago $run.OfflineSince): сеть пропала или сервер недоступен.$closed Если не пройдет само – переподключитесь в Amnezia."
                    Primary = @{ Text = 'Открыть Amnezia'; Action = 'OpenAmnezia' } }
            }
            else {
                $view += @{ Color = $palette.Gray; Mark = $marks.Wait; Title = 'Жду VPN'
                    Text = "VPN отключился $(Format-Ago $run.VpnDownSince), интернет закрыт.$closed Подключитесь в Amnezia, и все вернется само."
                    Primary = @{ Text = 'Открыть Amnezia'; Action = 'OpenAmnezia' }
                    Secondary = @{ Text = 'Работать без VPN'; Action = 'AskNoVpn' } }
            }
        }
        'Foreign' {
            $seen = if ($run.ForeignBy.Count) { ($run.ForeignBy | ForEach-Object { $name, $code = $_ -split ': '; "$name – $(Get-CountryName $code)" }) -join ', ' }
                elseif ($codes) { ($codes | ForEach-Object { Get-CountryName $_ }) -join ', ' } else { 'не ту страну' }
            $view += @{ Color = $palette.Red; Mark = $marks.Bang; Title = 'Чужая страна – интернет закрыт'
                Text = "Разрешено: $allowed. Смените сервер в Amnezia и проверьте снова."
                Tip = "Видят: $seen"
                Primary = @{ Text = 'Проверить страну'; Action = 'ReturnInternet' } }
            $foreign = @(@($run.ForeignCodes) + @($codes) | Where-Object { $_ -and @($Config.AllowedCountries) -notcontains $_ } | Sort-Object -Unique)
            if ($foreign.Count -eq 1) { $view.Secondary = @{ Text = "Разрешить: $(Get-CountryName $foreign[0])"; Action = 'AskAllowCountry'; Code = $foreign[0] } }
        }
        'CountryHold' {
            $view += @{ Color = $palette.Orange; Mark = $marks.Bang; Title = 'Страна не подтверждена'
                Text = 'Нет подтверждения 30 секунд. Заслон закрывает программы из списка, пока не получит ответ о разрешенной стране.'
                Primary = @{ Text = 'Проверить снова'; Action = 'RecheckNow' } }
        }
        'Broken' {
            $text = if ($problems.Count) { (($problems | ForEach-Object { $_.Substring(0, 1).ToUpper() + $_.Substring(1) }) -join '. ') + '.' } else { 'Правила Заслона не действуют.' }
            $hints = @(foreach ($problem in $problems) {
                    switch -regex ($problem) {
                        '^сеть мимо защиты: (.+)$' { "Отключите «$($Matches[1])» или выходите в интернет через Wi-Fi или кабель."; break }
                        'включен прокси в домашней сети' { 'Выключите прокси в параметрах Windows.'; break }
                        'брандмауэр' { 'Включите брандмауэр Windows или разрешите Заслону включать его сам в настройках.'; break }
                    }
                })
            if ($hints) { $text += ' ' + ($hints -join ' ') }
            $view += @{ Color = $palette.Orange; Mark = $marks.Bang; Title = 'Защита не работает'; Text = $text
                Primary = @{ Text = 'Проверить снова'; Action = 'RecheckNow' }
                Secondary = @{ Text = 'Открыть журнал'; Action = 'GoLog' } }
        }
        'NeedVpn' {
            $view += @{ Color = $palette.Orange; Mark = $marks.Ask; Title = 'Подключите Amnezia'
                Text = 'Один раз подключитесь к VPN: Заслон запомнит сервер и сам включит защиту.'
                Primary = @{ Text = 'Открыть Amnezia'; Action = 'OpenAmnezia' }
                Secondary = @{ Text = 'Работать без VPN'; Action = 'AskNoVpn' } }
        }
        'Paused' {
            if ($run.Mode -eq 'NoVpn') {
                $view += @{ Color = $palette.Indigo; Mark = $marks.Pause; Title = 'Работа без VPN'
                    Text = 'Программы из списка остаются без сети. Другие программы могут подключаться напрямую.'
                    Primary = @{ Text = 'Включить защиту'; Action = 'AskProtect' } }
                if (Test-ClaudeReady) { $view.Secondary = @{ Text = 'Открыть Claude'; Action = 'OpenClaude' } }
            }
            else {
                $view += @{ Color = $palette.Indigo; Mark = $marks.Pause; Title = "Пауза до $($run.PauseUntil.ToString('HH:mm'))"
                    Text = "Выбранным программам сеть закрыта. Общая защита вернется через $(Format-Span ($run.PauseUntil - (Get-Date)))."
                    Primary = @{ Text = 'Включить защиту'; Action = 'AskProtect' }
                    Secondary = @{ Text = '+15 минут'; Action = 'ExtendPause' } }
            }
        }
    }
    if ($run.Travel -and $state -ne 'Broken') { $view.Text += ' Режим поездки: Claude заблокирован.' }
    $view
}

# --- значок у часов ---------------------------------------------------------
$ShieldData = 'M12,2.4 L19.6,5.2 C19.85,5.3 20,5.55 20,5.8 L20,11.2 C20,16 16.7,19.9 12.3,21.5 C12.1,21.57 11.9,21.57 11.7,21.5 C7.3,19.9 4,16 4,11.2 L4,5.8 C4,5.55 4.15,5.3 4.4,5.2 Z'
function New-ShieldIcon([string]$Hex, [string]$Mark) {
    $visual = New-Object System.Windows.Media.DrawingVisual
    $context = $visual.RenderOpen()
    $context.PushTransform((New-Object System.Windows.Media.ScaleTransform (32 / 24), (32 / 24)))
    $fill = New-Object System.Windows.Media.SolidColorBrush ([System.Windows.Media.ColorConverter]::ConvertFromString($Hex))
    $context.DrawGeometry($fill, $null, [System.Windows.Media.Geometry]::Parse($ShieldData))
    $pen = New-Object System.Windows.Media.Pen ([System.Windows.Media.Brushes]::White), 2.5
    $pen.StartLineCap = 'Round'; $pen.EndLineCap = 'Round'; $pen.LineJoin = 'Round'
    $context.DrawGeometry($null, $pen, [System.Windows.Media.Geometry]::Parse($Mark))
    $context.Pop()
    $context.Close()
    $image = New-Object System.Windows.Media.Imaging.RenderTargetBitmap 32, 32, 96, 96, ([System.Windows.Media.PixelFormats]::Pbgra32)
    $image.Render($visual)
    $encoder = New-Object System.Windows.Media.Imaging.PngBitmapEncoder
    $encoder.Frames.Add([System.Windows.Media.Imaging.BitmapFrame]::Create($image))
    $stream = New-Object System.IO.MemoryStream
    $encoder.Save($stream)
    $stream.Position = 0
    [System.Drawing.Icon]::FromHandle((New-Object System.Drawing.Bitmap $stream).GetHicon())
}

# Цвета значка – яркие: панель задач бывает и темной, и светлой.
$trayLooks = @{
    Protected = @('#2FBF71', $marks.Check, 'Info'); Closed = @('#7D8796', $marks.Wait, 'Warning')
    Foreign = @('#EF4D49', $marks.Bang, 'Error'); Broken = @('#F2A23A', $marks.Bang, 'Error')
    NeedVpn = @('#F2A23A', $marks.Ask, 'Warning'); Paused = @('#7C80F2', $marks.Pause, 'Warning')
    CountryHold = @('#F2A23A', $marks.Bang, 'Warning')
}
$icons = @{}
foreach ($key in $trayLooks.Keys) { $icons[$key] = New-ShieldIcon $trayLooks[$key][0] $trayLooks[$key][1] }

function Update-Tray {
    if (-not $run.FactsReady) { return }
    $view = Get-StatusView
    $script:tray.Icon = if ($view.State -eq 'Protected' -and $view.Mark -eq $marks.Bang) { $icons.Broken } else { $icons[$view.State] }
    $title = "Заслон$(if ($Mock) { ' ДЕМО' }): $($view.Title)$(if ($run.Travel) { ' · поездка' })"
    $script:tray.Text = $title.Substring(0, [math]::Min(63, $title.Length))
    $trayProtect.Checked = $run.Mode -eq 'Protect'
    $trayPause.Checked = $run.Mode -eq 'Paused'
    $trayOff.Checked = $run.Mode -eq 'NoVpn'
    $trayReturn.Visible = $facts.Foreign
    $trayAmnezia.Visible = $view.State -in 'Closed', 'NeedVpn'
    $trayClaude.Visible = Test-ClaudeReady
    $trayTravel.Checked = [bool]$run.Travel
    $trayUpdate.Visible = [bool]$run.Update

    $key = "$($view.State)|$($run.Mode)|$(@($facts.Problems) -join ';')"
    if ($key -ne $run.ShieldKey) {
        $run.ShieldKey = $key
        $short = if ($view.State -eq 'Broken') { $view.Text } else { ($view.Text -split '(?<=\.)\s')[0] }
        # О чужой стране уведомление уже показано вместе с причиной.
        if ($view.State -ne 'Foreign') { Show-Note $view.Title $short $trayLooks[$view.State][2] }
    }
}

# --- окно -------------------------------------------------------------------
$xaml = Get-Content (Join-Path $PSScriptRoot 'zaslon-ui.xaml') -Raw -Encoding UTF8
$window = [System.Windows.Markup.XamlReader]::Parse($xaml)
$ui = @{}
foreach ($match in [regex]::Matches($xaml, 'x:Name="(\w+)"')) {
    $element = $window.FindName($match.Groups[1].Value)
    if ($element) { $ui[$match.Groups[1].Value] = $element }
}

function New-Brush([string]$Hex) {
    $brush = New-Object System.Windows.Media.SolidColorBrush ([System.Windows.Media.ColorConverter]::ConvertFromString($Hex))
    $brush.Freeze()
    $brush
}
function ConvertTo-Tint([string]$Hex, [string]$Alpha) { "#$Alpha$($Hex.TrimStart('#'))" }
function Get-Visibility([bool]$Show) { if ($Show) { 'Visible' } else { 'Collapsed' } }

$themes = @{
    Dark  = @{ Bg = '#101216'; Card = '#181B21'; Card2 = '#21252D'; Line = '#2A2F38'; Text = '#EEF1F5'; Sub = '#9AA3B2'
               Track = '#3A404C'; Hover = '#14FFFFFF'; Shade = '#B3000000' }
    Light = @{ Bg = '#F3F5F8'; Card = '#FFFFFF'; Card2 = '#EBEEF3'; Line = '#DCE1E8'; Text = '#14171C'; Sub = '#566070'
               Track = '#C3CAD5'; Hover = '#0D000000'; Shade = '#66101828' }
}
# Цвета состояний: в светлой теме темнее, чтобы текст и значки читались на белом.
$statePalette = @{
    Dark  = @{ Green = '#3DCB80'; Red = '#F0544F'; Orange = '#F2A93B'; Gray = '#7D8796'; Blue = '#5B9CF5'; Indigo = '#8B8FF7' }
    Light = @{ Green = '#13915A'; Red = '#D23B37'; Orange = '#B76C00'; Gray = '#667085'; Blue = '#2F6FD8'; Indigo = '#5559D8' }
}

# Акцент – цвет, выбранный в Windows: кнопки и переключатели выглядят как в системе.
# В темной теме Windows берет светлый оттенок акцента, в светлой – темный.
function Get-AccentColor([bool]$Dark) {
    try {
        $bytes = (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Accent' -ErrorAction Stop).AccentPalette
        $i = if ($Dark) { 1 } else { 4 }
        '#{0:X2}{1:X2}{2:X2}' -f $bytes[$i * 4], $bytes[$i * 4 + 1], $bytes[$i * 4 + 2]
    }
    catch { if ($Dark) { '#60CDFF' } else { '#005FB8' } }
}
function Get-OnColor([string]$Hex) {
    $c = [System.Windows.Media.ColorConverter]::ConvertFromString($Hex)
    if ((0.299 * $c.R + 0.587 * $c.G + 0.114 * $c.B) -gt 150) { '#000000' } else { '#FFFFFF' }
}
$isDark = switch ($Theme) {
    'Dark' { $true }
    'Light' { $false }
    default {
        try { (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize' -Name AppsUseLightTheme).AppsUseLightTheme -eq 0 }
        catch { $true }
    }
}
$colors = if ($isDark) { $themes.Dark.Clone() } else { $themes.Light.Clone() }
$accent = Get-AccentColor $isDark
$colors.Accent = $accent; $colors.Primary = $accent; $colors.OnPrimary = Get-OnColor $accent
foreach ($key in $colors.Keys) { $window.Resources[$key] = (New-Brush $colors[$key]).PSObject.BaseObject }
$palette = if ($isDark) { $statePalette.Dark } else { $statePalette.Light }
$tintAlpha = if ($isDark) { '26' } else { '1F' }
# Цвет состояния живет в двух кистях: щит и подкраска верха окна. Смена плавная.
$stateBrush = New-Object System.Windows.Media.SolidColorBrush ([System.Windows.Media.ColorConverter]::ConvertFromString($palette.Gray))
$bandBrush = New-Object System.Windows.Media.SolidColorBrush ([System.Windows.Media.ColorConverter]::ConvertFromString((ConvertTo-Tint $palette.Gray $tintAlpha)))
$ui.HeroCircle.Fill = $stateBrush
$ui.TitleShield.Fill = $stateBrush
$ui.HeaderBand.Background = $bandBrush
$ui.WarnCard.Background = New-Brush (ConvertTo-Tint $palette.Orange $tintAlpha)
$ui.WarnCard.BorderBrush = New-Brush (ConvertTo-Tint $palette.Orange '66')
$ui.WarnIcon.Stroke = New-Brush $palette.Orange
$ui.TravelBadge.Background = New-Brush (ConvertTo-Tint $palette.Indigo $tintAlpha)
$ui.TravelBadge.BorderBrush = New-Brush (ConvertTo-Tint $palette.Indigo '66')
$ui.TravelBadgeText.Foreground = New-Brush $palette.Indigo
$ui.Step1.BorderBrush = $window.Resources['Accent']
$ui.Step1Text.Foreground = $window.Resources['Accent']

$flyout = [System.Windows.Markup.XamlReader]::Parse((Get-Content (Join-Path $PSScriptRoot 'zaslon-flyout.xaml') -Raw -Encoding UTF8))
$flyout.Resources.MergedDictionaries.Add($window.Resources)
$fly = @{}
foreach ($match in [regex]::Matches((Get-Content (Join-Path $PSScriptRoot 'zaslon-flyout.xaml') -Raw -Encoding UTF8), 'x:Name="(\w+)"')) {
    $element = $flyout.FindName($match.Groups[1].Value)
    if ($element) { $fly[$match.Groups[1].Value] = $element }
}
$fly.FlyShield.Fill = $stateBrush
$fly.FlyBand.Background = $bandBrush
$run.FlyHiddenAt = [datetime]::MinValue
$ui.DemoBadge.Visibility = Get-Visibility $Mock
$ui.DemoCard.Visibility = Get-Visibility $Mock
$run.Tab = 'Main'
$run.DialogPrimary = $null
$run.ChipButtons = @{}

function Get-ToneBrush([string]$Tone) {
    switch ($Tone) {
        'ok' { New-Brush $palette.Green }
        'warn' { New-Brush $palette.Orange }
        'bad' { New-Brush $palette.Red }
        'info' { New-Brush $palette.Blue }
        default { New-Brush $palette.Gray }
    }
}

function Set-Row([string]$Name, [string]$Tone, [string]$Title, [string]$Detail, [string]$Tip = $Detail) {
    $ui["${Name}Dot"].Stroke = Get-ToneBrush $Tone
    $ui["${Name}Title"].Text = $Title
    $ui["${Name}Detail"].Text = $Detail
    $ui["${Name}Detail"].ToolTip = $Tip
    $ui["${Name}Detail"].Visibility = Get-Visibility ([bool]$Detail)
}

# --- вкладки ------------------------------------------------------------------
$run.DnsWatchPath = Join-Path $PSScriptRoot 'dns-watch.json'
$run.DnsAuto = !$Mock -and [IO.File]::Exists($run.DnsWatchPath)
$run.NextDnsWatch = (Get-Date).AddSeconds(8)

function Show-SiteResult($Result) {
    $ui.SiteTitle.Text = $Result.Title
    $ui.SiteInfo.Text = $Result.Info
    if ($Result.Domain) { $ui.SiteInput.Text = $Result.Domain }
    for ($i=0; $i -lt 5; $i++) {
        $ui["SiteStep$i"].Text = if ($Result.Steps) { $Result.Steps[$i] } else { 'Нет данных' }
    }
}

function Test-DnsProtection([switch]$Recovery) {
    # Без DNS нельзя подтвердить страну. Восстановление не снимает запрет запуска программ.
    $run.Mode -eq 'Protect' -and $facts.VpnUp -and $facts.LockOk -and !$facts.Foreign -and ($Recovery -or !$facts.CountryHold)
}

function Update-DnsWatch([datetime]$Now, [bool]$Changed) {
    if ($Mock) { return }
    if (!$run.DnsAuto) {
        if ($Now -lt $run.NextDnsWatch -or $run.DnsJob) { return }
        $run.DnsAuto = [IO.File]::Exists($run.DnsWatchPath)
        if (!$run.DnsAuto) { $run.NextDnsWatch = $Now.AddSeconds(30); return }
    }
    if ($Changed -or ($run.LastWatchTick -and ($Now - $run.LastWatchTick).TotalSeconds -gt 20)) {
        $run.NextDnsWatch = $Now.AddSeconds(5)
    }
    $run.LastWatchTick = $Now
    if ($Now -lt $run.NextDnsWatch -or $run.DnsJob -or !(Test-DnsProtection -Recovery)) { return }
    $run.NextDnsWatch = $Now.AddMinutes(5)
    Start-DnsTask 'Watch'
}

function Update-DnsToggle {
    if (!$Mock) { $run.DnsAuto = [IO.File]::Exists($run.DnsWatchPath) }
    $ui.DnsAuto.IsChecked = [bool]$run.DnsAuto
    $ui.DnsAuto.IsEnabled = $run.DnsAuto -or [bool]$ui.DnsUndo.Tag
    $ui.DnsAutoInfo.Text = if ($run.DnsAuto) {
        if ($run.DnsProblem) { 'Последняя проверка не прошла. Откройте журнал и проверьте настройки.' }
        else { 'Проверка при смене сети, после сна и каждые пять минут.' }
    } elseif ($ui.DnsUndo.Tag) { 'Заслон сможет вернуть удаленное правило и включить шифрование после сбоя.' }
    else { 'Сначала настройте защищенный DNS.' }
}

# Проверка DNS выполняется отдельно от секундного цикла защиты.
function Show-DnsResult($Result) {
    $ui.DnsTitle.Text = $Result.Title
    $ui.DnsInfo.Text = $Result.Info
    $ui.DnsCheck.IsEnabled = $true
    $ui.DnsApply.IsEnabled = [bool]$Result.CanApply
    $ui.DnsApply.Visibility = Get-Visibility ([bool]$Result.CanApply)
    $ui.DnsCheck.Style = $window.FindResource($(if ($Result.CanApply) { 'Btn' } else { 'BtnPrimary' }))
    $ui.DnsUndo.Visibility = Get-Visibility ([bool]$Result.Restore)
    $ui.DnsUndo.IsEnabled = [bool]$Result.Restore
    $ui.DnsUndo.Tag = $Result.Restore
    $ui.DnsBackup.Text = switch ($Result.Restore) {
        'Legacy' { 'Заслон распознал настройки прежних скриптов. Можно вернуть параметры, которые действовали до их запуска.' }
        'Saved' { 'Исходные параметры Windows сохранены на этом компьютере.' }
        default { if ($Result.CanApply) { 'Перед настройкой Заслон сохранит параметры DNS этого компьютера.' } else { 'Нет сохраненных настроек для восстановления.' } }
    }
    for ($i = 0; $i -lt 3; $i++) {
        $ui["DnsServer$i"].Text = if ($Result.Servers) { $Result.Servers[$i] } else { 'Нет данных' }
    }
}

function Start-DnsTask([string]$Action) {
    if ($run.DnsJob) { return }
    if ($Action -in 'Apply','Check','Enable','Site' -and !(Test-DnsProtection)) {
        if ($Action -eq 'Site') {
            Show-SiteResult @{ Title='Проверьте подключение'; Info='Сначала подключите AmneziaVPN и дождитесь подтверждения защиты.' }
            return
        }
        $ui.DnsTitle.Text = 'Проверьте подключение'
        $ui.DnsInfo.Text = 'Подключите AmneziaVPN и дождитесь подтверждения защиты на главной вкладке.'
        foreach ($i in 0..2) { $ui["DnsServer$i"].Text = 'Нет данных' }
        return
    }
    if ($Mock) {
        if ($Action -eq 'Site') {
            Show-SiteResult @{ Title='Сайт ответил'; Info='Демонстрация без подключения к сайту.'; Steps=@('AmneziaVPN','192.0.2.5','Через VPN','Установлено','HTTP 200') }
            return
        }
        if ($Action -eq 'Enable') { $run.DnsAuto=$true }
        if ($Action -in 'Undo','Disable') { $run.DnsAuto=$false }
        if ($Action -eq 'Apply') { $demo.DnsOn = $true }
        if ($Action -eq 'Undo') { $demo.DnsOn = $false }
        if ($demo.DnsOn) {
            Show-DnsResult @{ Title='DNS через HTTPS включен'; Info='Все три сервера ответили через AmneziaVPN. Windows определила адреса сайтов.'; Restore='Saved'; Servers=@('Доступен') * 3 }
        } else {
            Show-DnsResult @{ Title='DNS не настроен'; Info='Подключите AmneziaVPN и запустите настройку.'; CanApply=$true }
        }
        Update-DnsToggle
        return
    }
    $shell = [powershell]::Create()
    try {
        $null = $shell.AddCommand((Join-Path $PSScriptRoot 'zaslon-dns.ps1')).AddParameter('Action',$Action).AddParameter('Adapter',$Config.VpnAdapter)
        if ($Action -eq 'Undo') { $null = $shell.AddParameter('Restore',$ui.DnsUndo.Tag) }
        if ($Action -eq 'Site') { $null = $shell.AddParameter('Site',$ui.SiteInput.Text) }
        $run.DnsJob = @{ Shell=$shell; Async=$shell.BeginInvoke(); Action=$Action }
    } catch { $shell.Dispose(); throw }
    $ui.SiteCheck.IsEnabled = $false
    if ($Action -eq 'Site') {
        $ui.SiteInput.IsEnabled = $false
        Show-SiteResult @{ Title='Проверка сайта'; Info='Проверяем DNS, маршрут и соединение по HTTPS.' }
        return
    }
    $ui.DnsAuto.IsEnabled = $false
    $ui.DnsApply.IsEnabled = $ui.DnsCheck.IsEnabled = $ui.DnsUndo.IsEnabled = $false
    $ui.DnsTitle.Text = switch ($Action) {
        'Apply' { 'Настройка DNS' }
        'Undo' { 'Восстановление DNS' }
        'Check' { 'Проверка серверов' }
        'Watch' { 'Проверка профиля DNS' }
        'Enable' { 'Включение автовосстановления' }
        'Disable' { 'Отключение автовосстановления' }
        default { 'Чтение настроек Windows' }
    }
    $ui.DnsInfo.Text = 'Подождите несколько секунд. Защита продолжает работать.'
    foreach ($i in 0..2) { $ui["DnsServer$i"].Text = 'Нет данных' }
}

function Complete-DnsTask {
    $job = $run.DnsJob
    if (-not $job -or -not $job.Async.IsCompleted) { return }
    try {
        $results = @($job.Shell.EndInvoke($job.Async))
        if ($results.Count -ne 1 -or !$results[0].Title) { throw 'Не удалось получить результат проверки.' }
        $result = $results[0]
    } catch {
        $result = @{ Title='Ошибка проверки'; Info='Не удалось завершить проверку. Повторите попытку.'; Failed=$true }
    } finally { $job.Shell.Dispose(); $run.DnsJob = $null }
    $ui.SiteInput.IsEnabled = $ui.SiteCheck.IsEnabled = $true
    if ($job.Action -eq 'Site') {
        Show-SiteResult $result
        if ($run.Tab -eq 'Dns') { Start-DnsTask 'Inspect' }
        return
    }
    if ($job.Action -eq 'Watch') {
        if (!$result.Failed -and !$result.Quiet) { $run.NextCountry = Get-Date }
        if ($result.Failed -and $run.DnsProblem -ne $result.Info) {
            Show-Note 'Проверьте DNS' $result.Info 'Warning'
        } elseif (!$result.Failed -and !$result.Quiet) { Show-Note $result.Title $result.Info }
        $run.DnsProblem = if ($result.Failed) { $result.Info } else { '' }
    } elseif ($job.Action -ne 'Inspect') {
        if (!$result.Failed) { $run.DnsProblem = '' }
        Write-ZaslonLog "DNS | $($result.Title)"
    }
    Show-DnsResult $result
    Update-DnsToggle
    if ($job.Export) {
        $ui.SetupExport.IsEnabled = $true
        if ($result.Failed) { Show-SetupMessage 'Экспорт не выполнен' $result.Info; return }
        $mode = if (!$result.ProfileReady) { 'Keep' } elseif ($run.DnsAuto) { 'Auto' } else { 'Https' }
        Export-Setup $mode
    }
    if ($job.Action -eq 'Apply' -and $run.SetupAuto) {
        $run.SetupAuto = $false
        if (!$result.Failed) { Start-DnsTask 'Enable' }
    }
}

function Set-Tab([string]$Name, [switch]$SkipInspect) {
    if ($run.Draft) {
        $ui.SetupPane.Visibility = 'Collapsed'
        $ui.TabStrip.IsEnabled = $true
        $run.Draft = $null
    }
    $run.Tab = $Name
    foreach ($tab in 'Main', 'Log', 'Dns', 'Site', 'Settings') {
        $on = $tab -eq $Name
        $ui["Page$tab"].Visibility = Get-Visibility $on
        $ui["Tab$tab"].BorderBrush = if ($on) { $window.Resources['Text'] } else { [System.Windows.Media.Brushes]::Transparent }
        $ui["Tab$tab"].Foreground = if ($on) { $window.Resources['Text'] } else { $window.Resources['Sub'] }
    }
    $ui.HeroCard.Visibility = Get-Visibility ($Name -eq 'Main')
    if ($Name -eq 'Log') { $run.EventsChanged = $true }
    if ($Name -eq 'Settings') { Sync-Settings }
    if ($Name -eq 'Dns' -and !$SkipInspect) { Start-DnsTask 'Inspect' }
    Update-Ui
}

# --- диалог поверх окна ---------------------------------------------------------
# Кнопки: @{ Text; Primary; Do }. Список (необязательно): функция, которая по тексту
# фильтра возвращает строки @{ Text; Sub; Do }.
function Show-Dialog([string]$Title, [string]$Text, [object[]]$Buttons, [scriptblock]$Options = $null, [string]$FilterHint = '') {
    $ui.OverlayTitle.Text = $Title
    $ui.OverlayText.Text = $Text
    $ui.OverlayTextScroll.Visibility = Get-Visibility ([bool]$Text)
    $ui.OverlayTextScroll.ScrollToTop()
    $height = if ($ui.Root.ActualHeight -gt 0) { $ui.Root.ActualHeight } else { $window.Height - 28 }
    $ui.OverlayCard.MaxHeight = [math]::Max(240, $height - 36)
    $star = New-Object System.Windows.GridLength 1, ([System.Windows.GridUnitType]::Star)
    $auto = [System.Windows.GridLength]::Auto
    $ui.OverlayTextRow.Height = if ($Options) { $auto } else { $star }
    $ui.OverlayListRow.Height = if ($Options) { $star } else { $auto }
    $ui.OverlayButtons.Children.Clear()
    $run.DialogPrimary = $null
    foreach ($button in $Buttons) {
        $element = New-Object System.Windows.Controls.Button
        $element.Style = $window.FindResource($(if ($button.Primary) { 'BtnPrimary' } else { 'Btn' }))
        $element.Content = $button.Text
        $element.Margin = '0,0,0,8'
        $element.Tag = $button.Do
        $element.add_Click({ param($source) $action = $source.Tag; Hide-Dialog; Invoke-Safe $action })
        [void]$ui.OverlayButtons.Children.Add($element)
        if ($button.Primary -and -not $run.DialogPrimary) { $run.DialogPrimary = $element }
    }
    $run.DialogKind = ''
    $run.DialogOptions = $Options
    $ui.OverlayFilter.Text = ''
    $ui.OverlayFilter.Visibility = Get-Visibility ([bool]$Options)
    $ui.OverlayFilter.ToolTip = $FilterHint
    $ui.OverlayListScroll.Visibility = Get-Visibility ([bool]$Options)
    if ($Options) { Update-DialogOptions }
    $ui.Overlay.Visibility = 'Visible'
    if ($Options) { [void]$ui.OverlayFilter.Focus() }
    elseif ($run.DialogPrimary) { [void]$run.DialogPrimary.Focus() }
}

function Update-DialogOptions {
    $ui.OverlayList.Children.Clear()
    $rows = @(& $run.DialogOptions $ui.OverlayFilter.Text.Trim())
    if ($rows.Count -eq 0) {
        $empty = New-Object System.Windows.Controls.TextBlock
        $empty.Text = 'Ничего не найдено'
        $empty.Foreground = $window.Resources['Sub']
        $empty.Margin = '4,6'
        [void]$ui.OverlayList.Children.Add($empty)
        return
    }
    foreach ($row in $rows) {
        if (!$row.Do) {
            $note = New-Object System.Windows.Controls.TextBlock
            $note.Text = $row.Text
            $note.TextWrapping = 'Wrap'
            $note.Foreground = $window.Resources['Sub']
            $note.Margin = '4,6'
            [void]$ui.OverlayList.Children.Add($note)
            continue
        }
        $element = New-Object System.Windows.Controls.Button
        $element.Style = $window.FindResource('Btn')
        $element.HorizontalContentAlignment = 'Left'
        $element.Margin = '0,0,0,6'
        $panel = New-Object System.Windows.Controls.StackPanel
        $title = New-Object System.Windows.Controls.TextBlock
        $title.Text = $row.Text
        $title.FontWeight = 'SemiBold'
        [void]$panel.Children.Add($title)
        if ($row.Sub) {
            $sub = New-Object System.Windows.Controls.TextBlock
            $sub.Text = $row.Sub
            $sub.FontSize = 11.5
            $sub.Foreground = $window.Resources['Sub']
            $sub.TextTrimming = 'CharacterEllipsis'
            [void]$panel.Children.Add($sub)
        }
        $element.Content = $panel
        $element.Tag = $row.Do
        $element.add_Click({ param($source) $action = $source.Tag; Hide-Dialog; Invoke-Safe $action })
        [void]$ui.OverlayList.Children.Add($element)
    }
}

function Hide-Dialog {
    $ui.Overlay.Visibility = 'Collapsed'
    $run.DialogOptions = $null
    $run.DialogKind = ''
}

# --- действия пользователя ---------------------------------------------------------
function Open-Amnezia {
    $path = if ($Config.PSObject.Properties['AmneziaPath'] -and $Config.AmneziaPath) { $Config.AmneziaPath } else { Join-Path $env:ProgramFiles 'AmneziaVPN\AmneziaVPN.exe' }
    if ($Mock) { Show-Note 'Amnezia' 'В демо-режиме открыл бы Amnezia.'; return }
    if (-not (Test-Path $path)) { Show-Note 'Amnezia не найдена' "Нет файла $path." 'Warning'; return }
    # Через проводник: Amnezia откроется с обычными правами, как при запуске вручную.
    Start-Process explorer.exe "`"$path`""
}

# Связь та, что нужна: защита работает (или режим без VPN и интернет есть),
# а страна недавно проверена и разрешена.
function Test-ConnectionGood {
    $state = Get-ShieldState $facts
    $stateOk = $state -eq 'Protected' -or ($state -eq 'Paused' -and $facts.Online)
    $countryOk = -not $Config.CheckCountry -or ((Get-Date) - $run.CountryOkAt).TotalSeconds -lt 30
    $stateOk -and $countryOk -and !$run.Apps.Hold -and !$run.Apps.Error -and 'claude' -notin $run.Apps.Missing
}
function Test-ClaudeReady { (Test-ConnectionGood) -and -not $run.ClaudeRunning -and -not $run.Travel }

function Update-ClaudeRunning {
    $run.NextClaudeCheck = (Get-Date).AddSeconds(3)
    $run.ClaudeRunning = if ($Mock -and -not $SelfTest) { @(Get-StandIns).Count -gt 0 }
        elseif ($Mock) { [bool]$demo.ClaudeRunning }
        # Приложение Claude: из Microsoft Store или обычным установщиком; Claude Code (тоже claude.exe) не в счет.
        else { @(Get-Process claude -ErrorAction SilentlyContinue | Where-Object { "$($_.Path)" -match 'WindowsApps\\Claude_|\\AnthropicClaude\\' }).Count -gt 0 }
}

function Open-Claude {
    if ($Mock -and -not $SelfTest) { Open-StandIn; Update-ClaudeRunning; return }
    if ($Mock) { Show-Note 'Claude' 'В демо-режиме открыл бы Claude.'; $demo.ClaudeRunning = $true; Update-ClaudeRunning; return }
    if (-not $run.ClaudeAppId) {
        $run.ClaudeAppId = @(Get-StartApps | Where-Object { $_.Name -eq 'Claude' } | ForEach-Object { $_.AppID })[0]
    }
    if (-not $run.ClaudeAppId) { Show-Note 'Claude не найден' 'В меню «Пуск» нет приложения Claude.' 'Warning'; return }
    # Через проводник: Claude откроется с обычными правами, как при запуске вручную.
    Start-Process explorer.exe "shell:AppsFolder\$($run.ClaudeAppId)"
    $run.NextClaudeCheck = (Get-Date).AddSeconds(2)
}

function Set-ExclusionsPolicy([string]$Policy) {
    $Config.ExclusionsPolicy = $Policy
    Save-Config
    $run.RouteKey = ''
    $run.NextServerScan = Get-Date
    $run.NextFull = Get-Date
    if ($Policy -eq 'allow') { Show-Note 'Исключения Amnezia пропускаются' 'Мимо VPN идут только адреса, которые Amnezia сама ведет мимо туннеля. Остальное – только через VPN.' }
    else { Show-Note 'Исключения Amnezia закрыты' 'Все идет только через VPN; сайты-исключения не откроются.' }
    Sync-Settings
}

# Имена сайтов по адресам – чтобы было понятно, что разрешаете. Не дольше полутора секунд.
function Get-AddressNames([string[]]$Items) {
    $names = @{}
    if ($Mock) { return $names }
    $tasks = @{}
    foreach ($item in @($Items | Where-Object { $_ -notmatch '/' } | Select-Object -First 20)) {
        try { $tasks[$item] = [System.Net.Dns]::GetHostEntryAsync($item) } catch { }
    }
    if ($tasks.Count) { try { [void][System.Threading.Tasks.Task]::WaitAll(@($tasks.Values), 1500) } catch { } }
    foreach ($key in $tasks.Keys) { if ($tasks[$key].Status -eq 'RanToCompletion') { $names[$key] = $tasks[$key].Result.HostName } }
    $names
}

# Одно решение на все исключения Amnezia, сколько бы их ни было.
function Request-Exclusions {
    $list = @(@($run.PendingBypass) + @($run.ActiveBypass) | Sort-Object -Unique)
    $names = Get-AddressNames @($list | Select-Object -First 8)
    $lines = ($list | Select-Object -First 8 | ForEach-Object { "• $_$(if ($names[$_]) { ' – ' + $names[$_] })" }) -join "`n"
    if ($list.Count -gt 8) { $lines += "`n• и еще $($list.Count - 8)" }
    $claude = @(Get-ClaudeIps | Where-Object { Test-SpanSet (New-SpanSet $list) $_ })
    $warn = if ($claude.Count) { "`n`nСреди них адрес Claude: он увидит ваш настоящий адрес (страна та же)." } else { '' }
    Show-Dialog 'Пропускать исключения Amnezia?' ("Amnezia ведет мимо туннеля адресов: $($list.Count) – это сайты из ваших исключений. " +
        'Решение одно на все: Заслон пропустит ровно те адреса, которые Amnezia сама ведет мимо туннеля, и только пока VPN подключен. ' +
        "Сайты на них увидят ваш настоящий адрес; все остальное – только через VPN.`n`n$lines$warn") @(
        @{ Text = 'Пропускать исключения Amnezia'; Primary = $true; Do = { Set-ExclusionsPolicy 'allow' } }
        @{ Text = 'Не пропускать'; Do = { Set-ExclusionsPolicy 'block' } }
        @{ Text = 'Отмена'; Do = { } })
}

function Show-ExclusionList {
    $list = @($run.ActiveBypass)
    $text = if ($list.Count) { (($list | Select-Object -First 200) -join "`n") + $(if ($list.Count -gt 200) { "`n… и еще $($list.Count - 200)" }) } else { 'Сейчас Amnezia не ведет мимо туннеля ни одного адреса.' }
    Show-Dialog "Мимо VPN: $($list.Count)" $text @(@{ Text = 'Закрыть'; Primary = $true; Do = { } })
}

function Request-Travel {
    if ($run.Travel) {
        Show-Dialog 'Выключить режим поездки?' ('Выключайте, когда вернетесь туда, где Claude доступен. Claude снова сможет подключаться, ' +
            'а если Заслон увидит не разрешенную страну – закроет интернет и Claude.') @(
            @{ Text = 'Выключить'; Primary = $true; Do = { Set-Travel $false } }
            @{ Text = 'Отмена'; Do = { } })
        return
    }
    Show-Dialog 'Включить режим поездки?' ('Claude и Claude Code закроются и не смогут соединиться с Anthropic ни через Wi-Fi, ни через VPN – ' +
        'пока вы сами не выключите режим. Страна в это время только показывается и не закрывает интернет. ' +
        'Если вы сейчас общаетесь с Claude, это окно тоже закроется.') @(
        @{ Text = 'Включить режим поездки'; Primary = $true; Do = { Set-Travel $true } }
        @{ Text = 'Отмена'; Do = { } })
}

function Request-NoVpn {
    Show-Dialog 'Работать без VPN?' 'Для программ из списка доступ к сети останется закрыт. Остальные смогут подключаться напрямую. Чтобы вернуть защиту, выберите «Защита».' @(
        @{ Text = 'Работать без VPN'; Primary = $true; Do = { Set-Mode 'NoVpn' } }
        @{ Text = 'Отмена'; Do = { } })
}

function Request-Pause {
    $dnsOn = if ($Mock) { [bool]$demo.DnsOn } else { Test-Path -LiteralPath (Join-Path $PSScriptRoot 'dns-restore.json') }
    $text = 'Программам из списка сеть останется закрыта. Остальные смогут работать без VPN до конца паузы.'
    if ($dnsOn) { $text += ' Включен защищенный DNS: страница входа в Wi-Fi гостиницы может не открыться. Тогда сначала верните настройки на вкладке DNS.' }
    Show-Dialog 'Пауза: на сколько?' $text @(
        @{ Text = '5 минут – войти в Wi-Fi гостиницы'; Do = { Set-Mode 'Paused' 5 } }
        @{ Text = '15 минут'; Primary = $true; Do = { Set-Mode 'Paused' 15 } }
        @{ Text = '1 час'; Do = { Set-Mode 'Paused' 60 } }
        @{ Text = '3 часа'; Do = { Set-Mode 'Paused' 180 } }
        @{ Text = 'Отмена'; Do = { } })
}

function Request-Protect {
    if ($run.Mode -eq 'Protect') { return }
    if ($facts.VpnUp) { Set-Mode 'Protect'; return }
    Show-Dialog 'Включить защиту?' 'VPN сейчас не подключен, поэтому интернет закроется, пока вы не подключите Amnezia.' @(
        @{ Text = 'Включить'; Primary = $true; Do = { Set-Mode 'Protect' } }
        @{ Text = 'Включить и открыть Amnezia'; Do = { Set-Mode 'Protect'; Open-Amnezia } }
        @{ Text = 'Отмена'; Do = { } })
}

function Add-AllowedCountry([string]$Code) {
    if (@($Config.AllowedCountries) -contains $Code) { return }
    $Config.AllowedCountries = @(@($Config.AllowedCountries) + $Code)
    Save-Config
    Show-Note 'Страна разрешена' (Get-CountryName $Code)
    Sync-Settings
    if ($facts.Foreign) { Restore-Internet }
    $counter.Failures = 0
    $run.NextCountry = Get-Date
}

function Remove-AllowedCountry([string]$Code) {
    $rest = @($Config.AllowedCountries | Where-Object { $_ -ne $Code })
    if ($rest.Count -eq 0) { Show-Note 'Нужна хотя бы одна страна' 'Последнюю страну убрать нельзя.' 'Warning'; return }
    $Config.AllowedCountries = $rest
    Save-Config
    Show-Note 'Страна убрана' (Get-CountryName $Code)
    Sync-Settings
    $counter.Failures = 0
    $run.NextCountry = Get-Date
}

function Request-AllowCountry([string]$Code) {
    $name = Get-CountryName $Code
    Show-Dialog "Разрешить: $name?" ("Заслон перестанет закрывать интернет, когда Claude видит эту страну. Удобно в поездке. " +
        'Убрать страну можно во вкладке «Настройки».') @(
        @{ Text = "Разрешить $name"; Primary = $true; Do = [scriptblock]::Create("Add-AllowedCountry '$Code'") }
        @{ Text = 'Отмена'; Do = { } })
}

function Request-AddCountry {
    Show-Dialog 'Добавить страну' 'Начните вводить название или двухбуквенный код.' @(@{ Text = 'Отмена'; Do = { } }) {
        param($Filter)
        $taken = @($Config.AllowedCountries)
        $list = @($countryNames.GetEnumerator() | Where-Object { $taken -notcontains $_.Key } |
            Where-Object { -not $Filter -or $_.Value -like "*$Filter*" -or $_.Key -eq $Filter.ToUpper() } |
            Sort-Object Value | ForEach-Object {
                @{ Text = $_.Value; Sub = $_.Key; Do = [scriptblock]::Create("Add-AllowedCountry '$($_.Key)'") } })
        $code = $Filter.ToUpper()
        if ($code -match '^[A-Z]{2}$' -and -not $countryNames.ContainsKey($code) -and $taken -notcontains $code) {
            $list += @{ Text = "Код $code"; Sub = 'страны нет в списке, добавить по коду'; Do = [scriptblock]::Create("Add-AllowedCountry '$code'") }
        }
        $list
    } 'Название или код страны'
}

function Add-CloseApp([string]$Name) {
    $Name = $Name.Trim() -replace '\.exe$', ''
    if ($Name -notmatch $AppNamePattern -or $Name -match $ProtectedApps -or $Name -match $NeverClose) { Show-Note 'Эту программу закрывать нельзя' $Name 'Warning'; return }
    if (@($Config.CloseApps) -contains $Name) { return }
    $Config.CloseApps = @(@($Config.CloseApps) + $Name)
    Save-Config
    Show-Note 'Программа добавлена' (Get-AppName $Name)
    Sync-Settings
}

function Remove-CloseApp([string]$Name) {
    $Config.CloseApps = @($Config.CloseApps | Where-Object { $_ -ne $Name })
    Save-Config
    Show-Note 'Программа убрана' (Get-AppName $Name)
    Sync-Settings
}

# Список установленных программ собирается в фоне и обновляется, когда открывают поиск.
function Update-Programs([switch]$Force) {
    if ($Mock) { if (!$run.Programs) { $run.Programs = @(ConvertFrom-ProgramLines $demo.Programs) }; return }
    $done = Receive-AppBackground $run.Apps 'programs'
    if ($done) {
        $run.Programs = @(ConvertFrom-ProgramLines $done.Items)
        $run.ProgramsAt = Get-Date
        $known = @{}
        foreach ($program in $run.Programs) { $known[$program.Name] = $program.Paths }
        $run.Apps.Known = $known
        if ($run.DialogKind -eq 'Apps') { Update-DialogOptions }
        Sync-Settings
    }
    elseif (!$run.Apps.Jobs['programs'] -and ($null -eq $run.Programs -or ($Force -and ((Get-Date) - $run.ProgramsAt).TotalMinutes -ge 5))) {
        $script = [scriptblock]::Create("param(`$AppNamePattern,`$ProtectedApps,`$NeverClose)`nfunction New-ProgramLine {`n${function:New-ProgramLine}`n}`nfunction Get-InstalledPrograms {`n${function:Get-InstalledPrograms}`n}`nGet-InstalledPrograms")
        Start-AppBackground $run.Apps 'programs' $script @($AppNamePattern, $ProtectedApps, $NeverClose)
    }
}

function Get-RunningApps {
    if ($Mock) { return $demo.Running }
    if (((Get-Date) - $run.RunningAt).TotalSeconds -lt 3) { return $run.RunningApps }
    $session = [Diagnostics.Process]::GetCurrentProcess().SessionId
    $run.RunningApps = @(Get-Process | Where-Object { $_.SessionId -eq $session -and $_.ProcessName -match $AppNamePattern -and
                $_.ProcessName -notmatch $ProtectedApps -and $_.ProcessName -notmatch $NeverClose } |
            Group-Object ProcessName | ForEach-Object { @{ Name = $_.Name; Window = "$(@($_.Group | ForEach-Object { $_.MainWindowTitle } | Where-Object { $_ })[0])" } })
    $run.RunningAt = Get-Date
    $run.RunningApps
}

# Строки поиска: программы, пометка об уже добавленных и, если ничего не нашлось, ввод имени вручную.
function Get-AppOptions([string]$Filter) {
    $Filter = $Filter -replace '\.exe$', ''
    # Codex запускается из пакета ChatGPT или из терминала, ярлыка у него нет. Основные программы предлагаем всегда.
    $main = @('claude', 'ChatGPT', 'codex' | Where-Object { $_ -notin $run.Programs.Name } |
        ForEach-Object { [pscustomobject]@{ Name = $_; Title = $appNames[$_]; Titles = @() } })
    $found = @(Select-Programs (@($run.Programs) + $main) (Get-RunningApps) $Config.CloseApps $Filter $appNames)
    $free = @($found | Where-Object { !$_.Taken })
    foreach ($item in $free | Select-Object -First 30) {
        $state = if ($item.Open) { 'открыта' } elseif ($item.Name -in $run.Programs.Name) { 'установлена' } else { 'рекомендуем' }
        @{ Text = $item.Title; Sub = "$state · процесс $($item.Name)"; Do = [scriptblock]::Create("Add-CloseApp '$($item.Name)'") }
    }
    if ($free.Count -gt 30) { @{ Text = "Еще $($free.Count - 30). Введите часть названия." } }
    $taken = @($found | Where-Object { $_.Taken -and $_.Rank -le 2 } | ForEach-Object { $_.Title })
    if ($Filter -and $taken.Count) { @{ Text = "Уже в списке: $($taken -join ', ')" } }
    if ($null -eq $run.Programs) { @{ Text = 'Ищу установленные программы…' } }
    elseif ($Filter -and !@($found | Where-Object { $_.Rank -le 2 }).Count -and $Filter -match $AppNamePattern -and $Filter -notmatch $ProtectedApps -and $Filter -notmatch $NeverClose) {
        @{ Text = 'Программа не найдена. Попробуйте другое название или выберите файл.' }
        @{ Text = "Все равно добавить «$Filter»"; Sub = 'сработает, только если процесс в диспетчере задач называется точно так'
            Do = [scriptblock]::Create("Add-CloseApp '$Filter'") }
    }
}

function Add-CloseAppFile {
    if ($Mock) { Show-Note 'Выбор файла' 'В демо-режиме открыл бы окно выбора файла.'; return }
    $picker = New-Object Microsoft.Win32.OpenFileDialog
    $picker.Title = 'Какую программу защищать?'
    $picker.Filter = 'Программы (*.exe)|*.exe'
    $picker.InitialDirectory = $env:ProgramFiles
    if (!$picker.ShowDialog($window)) { return }
    $name = [IO.Path]::GetFileNameWithoutExtension($picker.FileName)
    Add-CloseApp $name
    if (@($Config.CloseApps) -contains $name -and $picker.FileName -match '^[a-z]:\\[^*?%"<>|:]+\.exe$') { $run.Apps.Learned[$picker.FileName] = $true }
}

function Request-AddApp {
    Update-Programs -Force
    Show-Dialog 'Добавить программу' 'Введите часть названия, можно по-русски. Поиск идет по открытым и установленным программам.' @(
        @{ Text = 'Выбрать файл программы…'; Do = { Add-CloseAppFile } }
        @{ Text = 'Отмена'; Do = { } }) { param($Filter) Get-AppOptions $Filter } 'Название программы'
    $run.DialogKind = 'Apps'
}

function Get-DemoManyRoutes {
    @(1..1000 | ForEach-Object { "$(20 + ($_ * 37) % 70).$(($_ * 53) % 250).$(($_ * 97) % 250).$(($_ * 13) % 250 + 1)" })
}

function Get-DemoUpdate {
    $changelog = Join-Path $PSScriptRoot 'CHANGELOG.md'
    $notes = @(if (Test-Path $changelog) { Get-ReleaseNotes (Get-Content $changelog -Raw -Encoding UTF8) '0.0' })
    @{ Hash = 'demo'; Version = $(if ($notes) { $notes[0].Version } else { $AppVersion }); Build = 'demo000'; Source = 'D:\Zaslon'; Notes = $notes; Newer = $true }
}

function Request-Update {
    $update = $run.Update
    if (-not $update) { Show-Note 'Обновлений нет' 'Установлена последняя версия.'; return }
    $latest = @($update.Notes)[0]
    if ($latest) {
        $items = @($latest.Items)
        $notes = "Что нового:`n" + (($items | Select-Object -First 4 | ForEach-Object { "• $_" }) -join "`n")
        if ($items.Count -gt 4) { $notes += "`n• и еще $($items.Count - 4)" }
        $older = @($update.Notes | Select-Object -Skip 1 | ForEach-Object { $_.Version })
        if ($older.Count) { $notes += "`n`nВместе с ней – изменения версий $($older -join ', ')." }
    }
    else { $notes = "Изменения внутри версии $($update.Version), без описания." }
    Show-Dialog "Обновить до $($update.Version)?" ("$notes`n`nЗащита не прервется: правила брандмауэра остаются на месте. " +
        'Если новая версия не запустится, вернется прежняя.') @(
        @{ Text = 'Обновить'; Primary = $true; Do = { Start-Update } }
        @{ Text = 'Позже'; Do = { } })
}

function Invoke-HeroAction([string]$Action, $Data) {
    switch ($Action) {
        'OpenAmnezia' { Open-Amnezia }
        'OpenClaude' { Open-Claude }
        'AskNoVpn' { Request-NoVpn }
        'ReturnInternet' { Restore-Internet }
        'AskAllowCountry' { Request-AllowCountry $Data }
        'RecheckNow' { $run.ForceRelock = $true; $run.NextFull = Get-Date; $run.LeakDue = Get-Date; $run.NextCountry = Get-Date }
        'GoLog' { Set-Tab 'Log' }
        'AskProtect' { Request-Protect }
        'ExtendPause' { $run.PauseUntil = $run.PauseUntil.AddMinutes(15); Save-State; Show-Note 'Пауза продлена' "до $($run.PauseUntil.ToString('HH:mm'))" }
    }
}

function Set-HeroButton($Button, $Spec) {
    $Button.Visibility = Get-Visibility ([bool]$Spec)
    if ($Spec) { $Button.Content = $Spec.Text; $Button.Tag = $Spec }
    else { $Button.Content = $null; $Button.Tag = $null }
}

# --- отрисовка ------------------------------------------------------------------
function Update-EventList {
    $list = $ui.EventList
    $list.Children.Clear()
    $items = @($run.Events | Select-Object -Last 50)
    [array]::Reverse($items)
    if ($items.Count -eq 0) {
        $empty = New-Object System.Windows.Controls.TextBlock
        $empty.Text = 'Пока событий нет'
        $empty.Foreground = $window.Resources['Sub']
        $empty.Margin = '0,8'
        [void]$list.Children.Add($empty)
        return
    }
    foreach ($event in $items) {
        $grid = New-Object System.Windows.Controls.Grid
        $grid.Margin = '0,7'
        $grid.ColumnDefinitions.Add((New-Object System.Windows.Controls.ColumnDefinition -Property @{ Width = 'Auto' }))
        $grid.ColumnDefinitions.Add((New-Object System.Windows.Controls.ColumnDefinition))
        $grid.ColumnDefinitions.Add((New-Object System.Windows.Controls.ColumnDefinition -Property @{ Width = 'Auto' }))
        $dot = New-Object System.Windows.Shapes.Ellipse
        $dot.Width = 7; $dot.Height = 7; $dot.Margin = '0,6,12,0'; $dot.VerticalAlignment = 'Top'
        $dot.Fill = Get-ToneBrush $(switch ($event.Kind) { 'Error' { 'bad' } 'Warning' { 'warn' } default { 'info' } })
        $text = New-Object System.Windows.Controls.TextBlock
        $text.TextWrapping = 'Wrap'
        $text.Foreground = $window.Resources['Text']
        $title = New-Object System.Windows.Documents.Run ($event.Title -replace '^ДЕМО\. ', '')
        $title.FontWeight = 'SemiBold'
        $time = New-Object System.Windows.Controls.TextBlock -Property @{ Text = $event.Time.ToString('HH:mm:ss'); FontSize = 11.5
            Foreground = $window.Resources['Sub']; Margin = '12,1,0,0'; VerticalAlignment = 'Top' }
        $body = New-Object System.Windows.Documents.Run $event.Text
        $body.Foreground = $window.Resources['Sub']; $body.FontSize = 12
        $text.Inlines.Add($title)
        if ($event.Text) { $text.Inlines.Add((New-Object System.Windows.Documents.LineBreak)); $text.Inlines.Add($body) }
        [System.Windows.Controls.Grid]::SetColumn($text, 1)
        [System.Windows.Controls.Grid]::SetColumn($time, 2)
        [void]$grid.Children.Add($dot); [void]$grid.Children.Add($text); [void]$grid.Children.Add($time)
        [void]$list.Children.Add($grid)
    }
}

function Update-MainPage {
    $view = Get-StatusView
    $ui.HeroTitle.Text = $view.Title
    $ui.HeroText.Text = $view.Text
    $ui.HeroText.ToolTip = $view.Tip
    $ui.HeroMark.Data = [System.Windows.Media.Geometry]::Parse($view.Mark)
    $firstRun = $view.State -eq 'NeedVpn'
    $ui.SetupCard.Visibility = Get-Visibility $firstRun
    $ui.ChecksPanel.Visibility = Get-Visibility (-not $firstRun)
    Set-HeroButton $ui.HeroPrimary $view.Primary
    Set-HeroButton $ui.HeroSecondary $view.Secondary
    $ui.HeroActions.Visibility = Get-Visibility ([bool]($view.Primary -or $view.Secondary))
    $ui.UpdateCard.Visibility = Get-Visibility ([bool]$run.Update)
    $ui.TravelBadge.Visibility = Get-Visibility $run.Travel
    if ($run.Travel) {
        $proof = switch ($run.TravelProof) {
            'Proven' { "Соединение отбито · $(Format-Ago $run.TravelCheckedAt)" }
            'Leak' { 'ВНИМАНИЕ: соединение прошло, Заслон пересоздает блокировку' }
            default { 'Проверяю, что соединения нет…' }
        }
        $ui.TravelTitle.Text = 'Claude заблокирован'
        $ui.TravelCard.ToolTip = 'Claude закрыт и отрезан от сети на всех подключениях, даже через VPN.'
        $ui.TravelText.Visibility = 'Visible'
        $ui.TravelText.Text = $proof
        $ui.TravelButton.Content = 'Выключить'
        $ui.TravelCard.Background = New-Brush (ConvertTo-Tint $palette.Indigo $tintAlpha)
        $ui.TravelCard.BorderBrush = New-Brush (ConvertTo-Tint $palette.Indigo '66')
        $ui.TravelIcon.Stroke = New-Brush $palette.Indigo
    }
    else {
        # Выключенный режим – одна строка: пояснение во всплывающей подсказке.
        $ui.TravelTitle.Text = 'Режим поездки'
        $ui.TravelText.Text = ''
        $ui.TravelText.Visibility = 'Collapsed'
        $ui.TravelCard.ToolTip = 'Для поездки туда, где Claude недоступен: Claude закроется и будет отрезан от сети на всех подключениях.'
        $ui.TravelButton.Content = 'Включить'
        $ui.TravelCard.Background = $window.Resources['Card']
        $ui.TravelCard.BorderBrush = $window.Resources['Line']
        $ui.TravelIcon.Stroke = $window.Resources['Sub']
    }
    $pendingCount = @($run.PendingBypass).Count
    if ($pendingCount -and $Config.ExclusionsPolicy -eq 'ask' -and -not $facts.Paused) {
        $ui.WarnTitle.Text = 'Amnezia пускает сайты мимо VPN'
        $ui.WarnText.Text = "Адресов в исключениях: $pendingCount. Пока они закрыты: эти сайты не откроются. Решение одно на все."
        $ui.WarnPrimary.Content = 'Пропускать'
        $ui.WarnSecondary.Content = 'Не пропускать'
        $ui.WarnActions.Visibility = 'Visible'
        $ui.WarnCard.Visibility = 'Visible'
    }
    elseif (@($run.Warnings).Count -and -not $facts.Paused) {
        $ui.WarnTitle.Text = 'Обратите внимание'
        $ui.WarnText.Text = (@($run.Warnings) | ForEach-Object { "• $_" }) -join "`n"
        $ui.WarnActions.Visibility = 'Collapsed'
        $ui.WarnCard.Visibility = 'Visible'
    }
    else { $ui.WarnCard.Visibility = 'Collapsed' }
    if ($run.Update) {
        $first = if ($run.Update.Notes.Count) { @($run.Update.Notes[0].Items)[0] } else { '' }
        $ui.UpdateText.Text = if ($run.Update.Newer) { "Версия $($run.Update.Version)$(if ($first) { ": $first" })" }
            else { "Изменения внутри версии $($run.Update.Version) (сборка $($run.Update.Build))." }
    }

    $never = [datetime]::MinValue
    $open = ($facts.VpnUp -or $facts.Paused) -and $facts.Online

    # VPN и связь
    $hasLink = @(Get-PhysicalNic $run.Net).Count -gt 0
    if (-not $hasLink) {
        Set-Row 'Vpn' 'warn' 'Нет сети' "Wi-Fi и кабель отключены$(if ($facts.VpnUp) { ', значок VPN еще горит' }) · $(Format-Ago $run.OfflineSince)"
    }
    elseif ($facts.VpnUp -and $facts.Foreign) { Set-Row 'Vpn' 'ok' 'VPN подключен' 'связь закрыта Заслоном из-за страны' }
    elseif ($facts.VpnUp -and -not $facts.Online -and -not $facts.Paused) {
        Set-Row 'Vpn' 'warn' 'VPN не отвечает' "значок включен, но соединения не проходят · $(Format-Ago $run.OfflineSince)"
    }
    elseif ($facts.VpnUp) {
        $detail = if ($run.CurrentServer) { "сервер $($run.CurrentServer)" } else { 'сервер определяется' }
        if ($run.VpnSince -ne $never) { $detail += " · уже $(Format-Span ((Get-Date) - $run.VpnSince))" }
        Set-Row 'Vpn' 'ok' 'VPN подключен' $detail
    }
    elseif ($run.Mode -eq 'Protect') { Set-Row 'Vpn' 'warn' 'VPN отключен' 'интернет закрыт, жду переподключения' }
    elseif (-not $facts.Online) { Set-Row 'Vpn' 'warn' 'Нет интернета' "VPN не нужен в этом режиме, но связи нет · $(Format-Ago $run.OfflineSince)" }
    else { Set-Row 'Vpn' 'muted' 'VPN не подключен' 'сейчас это разрешено режимом' }

    # страна
    $codes = @($run.CountrySeen | Where-Object { $_ } | Sort-Object -Unique)
    $allowed = (@($Config.AllowedCountries) | ForEach-Object { Get-CountryName $_ }) -join ', '
    if ($run.Travel) {
        $seenNames = if ($codes) { ($codes | ForEach-Object { Get-CountryName $_ }) -join ', ' } else { '–' }
        Set-Row 'Country' 'muted' "Страна: $seenNames" "по независимым сервисам · $(Format-Ago $run.CountryAt)" 'В поездке страна только показывается: интернет из-за нее не закрывается.'
    }
    elseif (-not $Config.CheckCountry) { Set-Row 'Country' 'warn' 'Страна не проверяется' 'включите во вкладке «Настройки»' }
    elseif ($facts.Foreign) {
        $foreignNames = (@($run.ForeignCodes) | ForEach-Object { Get-CountryName $_ }) -join ', '
        if (-not $foreignNames) { $foreignNames = 'не из списка' }
        $who = if ($run.ForeignBy.Count) { "видят: $((@($run.ForeignBy) | ForEach-Object { ($_ -split ': ')[0] }) -join ', ')" } else { 'видит Claude' }
        $claude = if ($codes) { " · Claude видит: $(($codes | ForEach-Object { Get-CountryName $_ }) -join ', ')" } else { '' }
        Set-Row 'Country' 'bad' "Чужая страна: $foreignNames" "разрешено: $allowed" "$who$claude · разрешено: $allowed"
    }
    elseif (-not $open) { Set-Row 'Country' 'muted' 'Страна: проверю, когда будет связь' 'пока интернет закрыт' }
    elseif ($facts.CountryHold) { Set-Row 'Country' 'warn' 'Страна не подтверждена' 'запуск программ из списка ограничен' }
    elseif ($run.CountryAt -eq $never) { Set-Row 'Country' 'muted' 'Проверяю страну…' 'спрашиваю серверы Claude' }
    elseif ($codes.Count -eq 0) { Set-Row 'Country' 'warn' 'Страна: нет ответа' "серверы Claude не ответили · $(Format-Ago $run.CountryAt)" }
    else {
        $how = if ($facts.VpnUp) { 'через VPN' } else { 'без VPN' }
        $fresh = @($run.CountryBySource.GetEnumerator() | Where-Object { $_.Value.Country -and ((Get-Date) - $_.Value.At).TotalMinutes -lt 3 })
        $odd = @($fresh | Where-Object { @($Config.AllowedCountries) -notcontains $_.Value.Country })
        if ($odd.Count) {
            Set-Row 'Country' 'warn' "Страна: $(($codes | ForEach-Object { Get-CountryName $_ }) -join ', '), но не везде" (
                ($odd | ForEach-Object { "$($_.Key) видит: $(Get-CountryName $_.Value.Country)" }) -join '; ')
        }
        else {
            $names = ($fresh | Sort-Object { -[int]$_.Value.Primary }, Key | ForEach-Object { $_.Key }) -join ', '
            Set-Row 'Country' 'ok' "Страна: $(($codes | ForEach-Object { Get-CountryName $_ }) -join ', ')" "источников: $($fresh.Count) · $how · $(Format-Ago $run.CountryAt)" "Так видят: $names"
        }
    }
    $ui.CountryCheck.IsEnabled = $Config.CheckCountry -and $open -and -not $run.Pending.Count -and -not $facts.Foreign

    # утечки
    if ($facts.Paused) { Set-Row 'Leak' 'muted' 'Утечки не проверяются' 'защита выключена режимом' }
    elseif ($run.LeakFound.Count) { Set-Row 'Leak' 'bad' "Утечка: $($run.LeakFound -join ', ')" "Заслон пересоздает правила · $(Format-Ago $run.LeakAt)" }
    elseif ($run.LeakJob -and $run.LeakProof -ne 'Unknown') { Set-Row 'Leak' 'muted' 'Проверяю утечки…' 'проверка TCP и UDP вне туннеля' }
    elseif ($run.LeakAt -eq $never) { Set-Row 'Leak' 'muted' 'Утечки еще не проверялись' "проверка каждые $($Config.LeakTestSeconds) с" }
    else {
        $stats = $run.LeakStats
        switch ($run.LeakProof) {
            'Proven' { Set-Row 'Leak' 'ok' 'Проверенные подключения запрещены' "$(Format-Ago $run.LeakAt) · TCP и UDP: $($stats.Denied) из $($stats.Total)" }
            'Masked' { Set-Row 'Leak' 'ok' 'Попытки обхода заблокированы' 'Источник блокировки определить не удалось' }
            default {
                $title=if ($stats.ControlOnly) { 'Попытки обхода заблокированы' } else { 'Проверяю блокировку повторно' }
                Set-Row 'Leak' $(if ($stats.ControlOnly) { 'ok' } else { 'warn' }) $title $stats.Reason
            }
        }
    }
    $ui.LeakCheck.IsEnabled = $facts.LockOk -and -not $facts.Paused -and -not $run.LeakJob

    $guard=$run.Apps
    if ($guard.Error) { Set-Row 'Strict' 'bad' 'Не удалось проверить запреты' $guard.Error }
    elseif ($guard.Alerts.Count) { Set-Row 'Strict' 'bad' 'Сокет вне VPN' ($guard.Alerts -join ', ') }
    elseif (!$Config.CloseApps.Count) { Set-Row 'Strict' 'muted' 'Программы не выбраны' 'Добавьте их в настройках' }
    elseif ($guard.Missing.Count) { Set-Row 'Strict' 'warn' 'Не все программы под защитой' ("Запущены без правила · " + ($guard.Missing -join ', ')) }
    elseif ($guard.Hold) { Set-Row 'Strict' 'warn' 'Программам сеть закрыта' $guard.Hold }
    else {
        $detail = if ($guard.Shared) { "Правил $($guard.Count) · только наблюдение за процессами: $($guard.Shared)" }
                  else { "Правил $($guard.Count) · дочерних процессов $($guard.Children)" }
        Set-Row 'Strict' 'ok' 'Строгий режим программ' $detail 'Правила действуют для файлов и пакетов. Общие дочерние процессы проверяются отдельно.'
    }
    # правила и брандмауэр
    $firewallIssue = @($facts.Problems | Where-Object { $_ -match 'брандмауэр|политик' })
    if ($run.Mode -ne 'Protect') { Set-Row 'Guard' 'muted' 'Общая защита на паузе' 'Отдельные запреты программ остаются в силе' }
    elseif ($firewallIssue) { Set-Row 'Guard' 'bad' 'Брандмауэр не в порядке' ($firewallIssue -join '; ') }
    elseif ($facts.LockOk -and @($facts.Problems).Count) { Set-Row 'Guard' 'bad' 'Правила на месте, но есть обход' ($facts.Problems -join '; ') }
    elseif ($facts.LockOk) {
        $bypassNote = if (@($run.ActiveBypass).Count) { " · сайтов без VPN: $(@($run.ActiveBypass).Count)" } else { '' }
        Set-Row 'Guard' 'ok' 'Брандмауэр и правила в порядке' "правил: $($run.Expected.Count)$bypassNote · сверены $(Format-Ago $run.RulesAt)"
    }
    elseif ($facts.ServerCount -eq 0) { Set-Row 'Guard' 'warn' 'Правил пока нет' 'появятся после первого подключения VPN' }
    else { Set-Row 'Guard' 'bad' 'Правила не в порядке' 'Заслон восстанавливает их' }

    $nets = @($run.Net | Where-Object { $_.Up -and $_.Type -ne 'Loopback' } | ForEach-Object {
            $kind = Get-NetTypeName $_
            if ($_.Name -eq $kind) { $_.Name } else { "$($_.Name) ($kind)" }
        })
    $ui.NetworksText.Text = if ($nets) { "Сети сейчас: $($nets -join ' · ')" } else { 'Сейчас нет ни одной сети' }

    foreach ($pair in @(@('ModeProtect', 'Protect'), @('ModePause', 'Paused'), @('ModeOff', 'NoVpn'))) {
        $on = $run.Mode -eq $pair[1]
        $ui[$pair[0]].Background = if ($on) { $window.Resources['Card'] } else { [System.Windows.Media.Brushes]::Transparent }
        $ui[$pair[0]].BorderBrush = if ($on) { $window.Resources['Line'] } else { [System.Windows.Media.Brushes]::Transparent }
    }
    $ui.PauseHint.Text = if ($run.Mode -eq 'Paused') { "еще $(Format-Span ($run.PauseUntil - (Get-Date)))" } else { 'на время' }
    $ui.ModeText.Text = switch ($run.Mode) {
        'Protect' { 'В интернет – только через VPN. Отключился VPN: интернет закрыт, пока он не вернется.' }
        'Paused' { "Интернет работает без VPN до $($run.PauseUntil.ToString('HH:mm')), потом защита включится сама." }
        'NoVpn' { 'Интернет без VPN сколько угодно, даже после перезагрузки. Защита вернется, когда вы выберете «Защита».' }
    }
}

# Строки «что – значение»: подпись слева, значение справа.
function Set-SummaryRows($Panel, [object[]]$Rows) {
    $Panel.Children.Clear()
    foreach ($row in $Rows) {
        $grid = New-Object System.Windows.Controls.Grid
        $grid.Margin = '0,6'
        $grid.ColumnDefinitions.Add((New-Object System.Windows.Controls.ColumnDefinition -Property @{ Width = 'Auto' }))
        $grid.ColumnDefinitions.Add((New-Object System.Windows.Controls.ColumnDefinition))
        $label = New-Object System.Windows.Controls.TextBlock -Property @{ Text = $row[0].Trim(); Foreground = $window.Resources['Sub']; FontSize = 12.5 }
        if ($row[0] -match '^\s') { $label.Margin = '14,0,0,0' }
        $value = New-Object System.Windows.Controls.TextBlock -Property @{ Text = $row[1]; Foreground = $window.Resources['Text']; FontSize = 12.5
            TextAlignment = 'Right'; TextWrapping = 'Wrap'; Margin = '16,0,0,0' }
        [System.Windows.Controls.Grid]::SetColumn($value, 1)
        [void]$grid.Children.Add($label); [void]$grid.Children.Add($value)
        [void]$Panel.Children.Add($grid)
    }
}

function Update-LogPage {
    $never = [datetime]::MinValue
    $codes = @($run.CountrySeen | Where-Object { $_ } | Sort-Object -Unique)
    $rows = @(
        , @('Страна', "$(if ($codes) { ($codes | ForEach-Object { Get-CountryName $_ }) -join ', ' } else { '–' }) · $(Format-Ago $run.CountryAt)")
    )
    foreach ($item in ($run.CountryBySource.GetEnumerator() | Sort-Object { -[int]$_.Value.Primary }, Key)) {
        $rows += , @("    $($item.Key)", "$(if ($item.Value.Country) { Get-CountryName $item.Value.Country } else { 'нет ответа' }) · $(Format-Ago $item.Value.At)")
    }
    $rows += @(
        , @('Строгий режим', $(if ($run.Apps.Error) { $run.Apps.Error } elseif ($run.Apps.Hold) { $run.Apps.Hold } else { "Правил Windows: $($run.Apps.Count)$(if ($run.Apps.Runtime.Count) { " · для среды Codex: $($run.Apps.Runtime.Count)" })" }))
        , @('Дочерние процессы', "Всего $($run.Apps.Children) · только наблюдение $($run.Apps.Shared)")
        , @('Только наблюдение', $(if ($run.Apps.SharedNames) { $run.Apps.SharedNames -join ', ' } else { 'Нет общих процессов' }))
        , @('Исключения AmneziaVPN', $(if ($run.Apps.Bypassed.Count) { "Без VPN обращались: $($run.Apps.Bypassed -join ', ')" } else { 'Помощники не обращались при опросе' }))
        , @('UDP вне туннеля', $(if ($run.Apps.Watched.Count) { "Под запретом правил: $($run.Apps.Watched -join ', ')" } else { 'Не обнаружен при опросе' }))
        , @('Сокеты вне VPN', $(if ($run.Apps.Alerts.Count) { $run.Apps.Alerts -join ', ' } else { 'Не обнаружены при опросе' }))
        , @('Запущены без правила', $(if ($run.Apps.Missing) { $run.Apps.Missing -join ', ' } else { 'Нет' }))
        , @('Не установлены', $(if ($run.Apps.NotInstalled) { $run.Apps.NotInstalled -join ', ' } else { 'Все установлены' }))
        , @('Утечки', "$(switch ($run.LeakProof) { 'Proven' { 'пробы заблокированы' } 'Masked' { 'пробы заблокированы, источник неизвестен' } 'Leak' { 'Ответ вне VPN' } 'Unknown' { $run.LeakStats.Reason } default { 'ожидается проверка' } }) · $(Format-Ago $run.LeakAt)")
        , @('Без VPN правила держат', $(if ($run.LeakProvenAt -ne $never) { Format-Ago $run.LeakProvenAt } else { 'еще не проверено' }))
        , @('Правила сверены', (Format-Ago $run.RulesAt))
        , @('Связь', "$(if ($facts.Online) { 'есть' } else { 'нет' }) · $(Format-Ago $run.PulseAt)")
        , @('Сети', ($ui.NetworksText.Text -replace '^Сети сейчас: ', ''))
    )
    $day = $run.Day
    $closed = if (-not $day -or $day.ClosedSeconds -lt 60) { "$([int]$(if ($day) { $day.ClosedSeconds } else { 0 })) с" } else { "$([int]($day.ClosedSeconds / 60)) мин" }
    Set-SummaryRows $ui.DaySummary @(
        , @('Обрывы VPN и связи', "$(if ($day) { $day.Drops } else { 0 })")
        , @('Интернет был закрыт', $closed)
        , @('Проверок утечек', "$(if ($day) { $day.LeakChecks } else { 0 }) · утечек: $(if ($day) { $day.Leaks } else { 0 })")
        , @('Остановлено запусков', "$(if ($day) { $day.Launches } else { 0 })"))
    Set-SummaryRows $ui.LogSummary $rows
    $ui.OpenLogButton.Visibility = Get-Visibility ($Config.KeepLog -and -not $Mock)
    $ui.LogDiskText.Text = if ($Config.KeepLog) { 'Журнал сохраняется на диск. Выключить можно во вкладке «Настройки».' }
        else { 'Журнал на диск не сохраняется: события видны только здесь и исчезают при перезапуске Заслона.' }
    if ($run.EventsChanged) {
        $run.EventsChanged = $false
        Update-EventList
    }
}

function Set-StateColor([string]$Hex) {
    if ($run.StateHex -eq $Hex) { return }
    $first = -not $run.StateHex
    $run.StateHex = $Hex
    $targets = @(
        @($stateBrush, [System.Windows.Media.ColorConverter]::ConvertFromString($Hex)),
        @($bandBrush, [System.Windows.Media.ColorConverter]::ConvertFromString((ConvertTo-Tint $Hex $tintAlpha))))
    foreach ($target in $targets) {
        $animation = New-Object System.Windows.Media.Animation.ColorAnimation $target[1], ([TimeSpan]::FromMilliseconds($(if ($first) { 1 } else { 450 })))
        $animation.EasingFunction = New-Object System.Windows.Media.Animation.CubicEase -Property @{ EasingMode = 'EaseOut' }
        $target[0].BeginAnimation([System.Windows.Media.SolidColorBrush]::ColorProperty, $animation)
    }
}

# Панель у часов показывает то же, что главная: данные берутся из ее строк.
function Update-Flyout {
    if (-not $run.FactsReady) { return }
    if (-not ($window.IsVisible -and $run.Tab -eq 'Main')) { Update-MainPage }
    $fly.FlyTitle.Text = $ui.HeroTitle.Text
    $fly.FlyText.Text = $ui.HeroText.Text
    $fly.FlyText.ToolTip = $ui.HeroText.Text
    $fly.FlyMark.Data = $ui.HeroMark.Data
    foreach ($name in 'Vpn', 'Country', 'Leak') {
        $fly["Fly$name"].Text = $ui["${name}Title"].Text
        $fly["Fly$name"].ToolTip = $ui["${name}Detail"].Text
        $fly["Fly${name}Ico"].Stroke = $ui["${name}Dot"].Stroke
    }
    foreach ($name in 'Primary', 'Secondary') {
        $fly["Fly$name"].Visibility = $ui["Hero$name"].Visibility
        $fly["Fly$name"].Content = $ui["Hero$name"].Content
        $fly["Fly$name"].Tag = $ui["Hero$name"].Tag
    }
    $fly.FlyActions.Visibility = $ui.HeroActions.Visibility
    foreach ($pair in @(@('FlyProtect', 'Protect'), @('FlyPause', 'Paused'), @('FlyOff', 'NoVpn'))) {
        $on = $run.Mode -eq $pair[1]
        $fly[$pair[0]].Background = if ($on) { $window.Resources['Card'] } else { [System.Windows.Media.Brushes]::Transparent }
        $fly[$pair[0]].BorderBrush = if ($on) { $window.Resources['Line'] } else { [System.Windows.Media.Brushes]::Transparent }
        $fly[$pair[0]].FontWeight = if ($on) { 'SemiBold' } else { 'Normal' }
    }
}

function Show-Flyout {
    Update-Flyout
    $area = [System.Windows.SystemParameters]::WorkArea
    $flyout.Left = $area.Right - $flyout.Width
    $flyout.Opacity = 0
    $flyout.Show()
    $flyout.UpdateLayout()
    $flyout.Top = $area.Bottom - $flyout.ActualHeight
    $flyout.Opacity = 1
    if (-not $SelfTest) { [void]$flyout.Activate() }
}

function Switch-Flyout {
    # Щелчок по щиту при открытой панели сначала снимает с нее фокус и прячет ее:
    # второй раз открывать не нужно.
    if ($flyout.IsVisible) { $flyout.Hide(); return }
    if (((Get-Date) - $run.FlyHiddenAt).TotalMilliseconds -lt 300) { return }
    Show-Flyout
}

function Update-Ui {
    $flyOpen = $flyout.IsVisible
    if (-not $window.IsVisible -and -not $flyOpen) { return }
    if ($run.FactsReady) { Set-StateColor (Get-StatusView).Color }
    if ($flyOpen) { Update-Flyout }
    if (-not $window.IsVisible) { return }
    switch ($run.Tab) {
        'Main' { Update-MainPage }
        'Log' { Update-LogPage }
        'Settings' { Update-BypassSummary }
    }
}

# --- настройки -----------------------------------------------------------------
function New-Chip([string]$Text, [string]$Hint, [scriptblock]$OnRemove, [bool]$CanRemove, [string]$Key) {
    $chip = New-Object System.Windows.Controls.Border
    $chip.Background = $window.Resources['Card2']
    $chip.BorderBrush = $window.Resources['Line']
    $chip.BorderThickness = 1
    $chip.CornerRadius = 8
    $chip.Padding = '12,1,1,1'
    $chip.Margin = '0,0,6,6'
    $chip.ToolTip = $Hint
    $panel = New-Object System.Windows.Controls.StackPanel
    $panel.Orientation = 'Horizontal'
    $label = New-Object System.Windows.Controls.TextBlock
    $label.Text = $Text
    $label.Foreground = $window.Resources['Text']
    $label.VerticalAlignment = 'Center'
    $remove = New-Object System.Windows.Controls.Button
    $remove.Style = $window.FindResource('IconBtn')
    $cross = New-Object System.Windows.Shapes.Path -Property @{ Style = $window.FindResource('Ico'); Data = $window.FindResource('IcoClose'); Width = 9; Height = 9; StrokeThickness = 1.8 }
    [void]$cross.SetBinding([System.Windows.Shapes.Shape]::StrokeProperty, (New-Object System.Windows.Data.Binding 'Foreground' -Property @{
                RelativeSource = New-Object System.Windows.Data.RelativeSource ([System.Windows.Data.RelativeSourceMode]::FindAncestor, [System.Windows.Controls.Button], 1) }))
    $remove.Content = $cross
    $remove.Padding = '8,7'
    $remove.Margin = '2,0,0,0'
    $remove.IsEnabled = $CanRemove
    $remove.ToolTip = if ($CanRemove) { 'Убрать' } else { 'Нужна хотя бы одна страна' }
    $remove.Tag = $OnRemove
    $remove.add_Click({ param($source) Invoke-Safe $source.Tag })
    [void]$panel.Children.Add($label)
    [void]$panel.Children.Add($remove)
    $chip.Child = $panel
    $run.ChipButtons[$Key] = $remove
    $chip
}

function Update-BypassSummary {
    $ui.BypassSummary.Text = switch ($Config.ExclusionsPolicy) {
        'allow' { "Сейчас мимо VPN: адресов $(@($run.ActiveBypass).Count)." }
        'block' { "Закрыто адресов: $(@($run.PendingBypass).Count). Все идет только через VPN." }
        default { if (@($run.PendingBypass).Count) { "Ждут решения адресов: $(@($run.PendingBypass).Count)." } else { 'Исключений нет: все идет только через VPN.' } }
    }
    $ui.BypassShow.Visibility = Get-Visibility (@($run.ActiveBypass).Count -gt 0)
}

# Мастер изменяет только черновик до подтверждения на последнем шаге.
function Get-SetupSummary($Profile) {
    $labels = @{ AllowedCountries='Страны'; CloseApps='Программы'; CheckCountry='Проверка страны'
        CloseAppsOnForeign='Закрывать при запрете'; CloseAppsOnVpnDrop='Закрывать при обрыве'
        CloseAppsDelaySeconds='Задержка, с'; RepairFirewall='Восстановление брандмауэра'
        KeepLog='Журнал на диске'; ExclusionsPolicy='Исключения VPN' }
    $modes = @{ ask='спрашивать'; allow='разрешать'; block='закрывать' }
    foreach ($key in 'AllowedCountries','CloseApps','CheckCountry','CloseAppsOnForeign','CloseAppsOnVpnDrop','CloseAppsDelaySeconds','RepairFirewall','KeepLog','ExclusionsPolicy') {
        $pair = foreach ($obj in $Config,$Profile) {
            if ($key -eq 'ExclusionsPolicy') { $modes[$obj.$key] }
            elseif ($key -in $profileFlags) { if ($obj.$key) { 'да' } else { 'нет' } }
            elseif ($key -eq 'CloseApps' -and !$obj.CloseApps.Count) { 'нет' }
            else { $obj.$key -join ', ' }
        }
        $value = if ($pair[0] -ceq $pair[1]) { $pair[1] } else { $pair -join ' → ' }
        "$($labels[$key]) · $value"
    }
    switch ($Profile.Dns) {
        'Keep' { 'DNS · оставить как есть' }
        'Https' { 'DNS · настроить HTTPS' }
        'Auto' { 'DNS · HTTPS и автовосстановление' }
    }
}

function Show-SetupStep([int]$Step) {
    $run.SetupStep = $Step
    $ui.SetupStep.Text = "$($run.SetupSource)   /   Шаг $Step из 3"
    $ui.SetupError.Text = ''
    $ui.SetupBack.Visibility = Get-Visibility ($Step -gt 1)
    $ui.SetupNext.Content = @('Далее','К проверке','Применить')[$Step-1]
    $ui.SetupTitle.Text = @('Страны и программы','Правила защиты','Проверьте настройки')[$Step-1]
    $ui.SetupHint.Text = @('Укажите страны, через которые вы выходите в интернет, и программы, которые нужно закрыть при сбое.',
        'Выберите, как действовать при потере связи, запрете по стране и появлении исключений VPN.',
        'Стрелка показывает, что изменится. Прежние настройки Заслона можно будет вернуть. DNS восстанавливается отдельно.')[$Step-1]
    $ui.SetupBasics.Visibility = Get-Visibility ($Step -eq 1)
    $ui.SetupRules.Visibility = Get-Visibility ($Step -eq 2)
    $ui.SetupReview.Visibility = Get-Visibility ($Step -eq 3)
    if ($Step -eq 3) {
        $p = $run.Draft
        $ui.SetupSummary.Text = (Get-SetupSummary $p) -join [Environment]::NewLine
        $warnings = @(
            if (!$p.CheckCountry -or !$p.CloseAppsOnForeign -or !$p.CloseAppsOnVpnDrop -or !$p.RepairFirewall -or !$p.CloseApps.Count) {
                'Часть защиты выключена. Проверьте выбор на предыдущем шаге.'
            }
            if ($p.ExclusionsPolicy -eq 'allow') { 'Сайты из исключений AmneziaVPN увидят ваш адрес вне VPN.' }
            if ($p.CloseApps.Count -and ($p.CloseAppsOnForeign -or $p.CloseAppsOnVpnDrop)) { 'При срабатывании защиты можно потерять несохраненную работу.' }
        )
        $ui.SetupRisk.Text = $warnings -join [Environment]::NewLine
    }
    $ui.SetupScroll.ScrollToTop()
}

function Start-Setup($Profile, [string]$Source = 'Мастер', [int]$Step = 1) {
    if (!$Profile) { $Profile = New-ZaslonProfile $Config }
    Assert-ZaslonProfile $Profile
    Set-Tab 'Settings'
    $run.SetupSource = $Source
    $run.Draft = $Profile
    $run.SetupHash = $script:configHash
    $ui.SetupCountries.Text = $Profile.AllowedCountries -join ', '
    $ui.SetupApps.Text = $Profile.CloseApps -join ', '
    $ui.SetupDelay.Text = [string]$Profile.CloseAppsDelaySeconds
    foreach ($key in $profileFlags) { $ui["Setup$key"].IsChecked = $Profile.$key }
    $ui.SetupAsk.IsChecked = $Profile.ExclusionsPolicy -eq 'ask'
    $ui.SetupAllow.IsChecked = $Profile.ExclusionsPolicy -eq 'allow'
    $ui.SetupBlock.IsChecked = $Profile.ExclusionsPolicy -eq 'block'
    $ui.SetupDns.IsChecked = $Profile.Dns -ne 'Keep'
    $ui.SetupAuto.IsChecked = $Profile.Dns -eq 'Auto'
    $ui.TabStrip.IsEnabled = $false
    $ui.PageSettings.Visibility = 'Collapsed'
    $ui.SetupPane.Visibility = 'Visible'
    Show-SetupStep $Step
}

function Close-Setup {
    Set-Tab 'Settings'
    $ui.PageSettings.ScrollToTop()
}

function Apply-Setup {
    if ($run.DnsJob) { throw 'Дождитесь окончания проверки сети и нажмите «Применить» еще раз.' }
    $p = $run.Draft
    $next = Merge-ZaslonProfile $Config $p
    if (!$Mock) {
        if ($script:configHash -ne $run.SetupHash) { throw 'Настройки изменились. Откройте мастер заново.' }
        $script:configHash = Write-ZaslonConfig $ConfigFile $run.SetupHash $next $previousConfig
    }
    $script:Config = $next
    $run.CountryOkAt = [datetime]::MinValue
    Stop-CountryCheck
    $run.RouteKey = ''
    $run.NextServerScan = $run.NextFull = $run.NextCountry = Get-Date
    $counter.Failures = 0
    $launchGuard.Names = @(if ($run.Travel) { Get-TravelApps } else { @($Config.CloseApps) })
    Close-Setup
    if ($facts.Foreign -and $run.ForeignCodes.Count -and !@($run.ForeignCodes | Where-Object { $_ -notin $Config.AllowedCountries }).Count) { Restore-Internet }
    if (!$Mock -and [IO.File]::Exists($setupMarker)) { [IO.File]::Delete($setupMarker) }
    Show-Note 'Настройки Заслона сохранены' 'Проверка защиты продолжится с новыми параметрами.'
    if ($p.Dns -ne 'Keep') {
        Set-Tab 'Dns' -SkipInspect
        $run.SetupAuto = $p.Dns -eq 'Auto' -and !$run.DnsAuto
        Start-DnsTask 'Apply'
        if ($Mock -and $run.SetupAuto -and $demo.DnsOn) { Start-DnsTask 'Enable' }
        if (!$run.DnsJob) { $run.SetupAuto = $false }
    }
}

function Step-Setup {
    try {
        $p = $run.Draft
        switch ($run.SetupStep) {
            1 {
                $p.AllowedCountries = @($ui.SetupCountries.Text.ToUpperInvariant() -split '[,;\s]+' | Where-Object { $_ })
                $p.CloseApps = @($ui.SetupApps.Text -split '[,;\r\n]+' | ForEach-Object { $_.Trim() -replace '\.exe$','' } | Where-Object { $_ })
                Assert-ZaslonProfile $p
                Show-SetupStep 2
            }
            2 {
                if ($ui.SetupDelay.Text -notmatch '^[0-9]{1,2}$') { throw 'Укажите задержку в секундах от 0 до 60.' }
                $p.CloseAppsDelaySeconds = [int]$ui.SetupDelay.Text
                foreach ($key in $profileFlags) { $p.$key = [bool]$ui["Setup$key"].IsChecked }
                $p.ExclusionsPolicy = if ($ui.SetupAllow.IsChecked) { 'allow' } elseif ($ui.SetupBlock.IsChecked) { 'block' } else { 'ask' }
                $p.Dns = if (!$ui.SetupDns.IsChecked) { 'Keep' } elseif ($ui.SetupAuto.IsChecked) { 'Auto' } else { 'Https' }
                Assert-ZaslonProfile $p
                Show-SetupStep 3
            }
            3 { Apply-Setup }
        }
    } catch { $ui.SetupError.Text = $_.Exception.Message }
}

function Show-SetupMessage($Title,$Text) {
    Show-Dialog $Title $Text @(@{Text='Закрыть'; Primary=$true; Do={}})
}

function Import-Setup {
    try {
        $dialog = New-Object Microsoft.Win32.OpenFileDialog
        $dialog.Title = 'Импорт настроек Заслона'
        $dialog.Filter = 'Профиль Заслона (*.json)|*.json'
        if ($dialog.ShowDialog($window)) { Start-Setup (Read-ZaslonProfile $dialog.FileName) 'Импорт' 3 }
    } catch { Show-SetupMessage 'Импорт не выполнен' $_.Exception.Message }
}

function Export-Setup([string]$Dns) {
    try {
        $dialog = New-Object Microsoft.Win32.SaveFileDialog
        $dialog.Title = 'Экспорт настроек Заслона'
        $dialog.FileName = 'Zaslon-' + (Get-Date -Format 'yyyy-MM-dd-HHmmss') + '.json'
        $dialog.DefaultExt = '.json'
        $dialog.Filter = 'Профиль Заслона (*.json)|*.json'
        $dialog.OverwritePrompt = $false
        $dialog.InitialDirectory = [Environment]::GetFolderPath('MyDocuments')
        if (!$dialog.ShowDialog($window)) { return }
        Write-ZaslonProfile $dialog.FileName (New-ZaslonProfile $Config $Dns)
        Show-SetupMessage 'Настройки экспортированы' 'Откройте этот файл через «Настройки» → «Импорт» на другом компьютере. Системные правила Windows остаются на этом компьютере.'
    } catch { Show-SetupMessage 'Экспорт не выполнен' $_.Exception.Message }
}

function Sync-Settings {
    $ui.SetupRestore.Visibility = Get-Visibility (!$Mock -and [IO.File]::Exists($previousConfig))
    $run.UiSync = $true
    $run.ChipButtons = @{}
    $ui.SetCountry.IsChecked = [bool]$Config.CheckCountry
    $ui.SetClose.IsChecked = [bool]$Config.CloseAppsOnForeign
    $ui.SetCloseDrop.IsChecked = [bool]$Config.CloseAppsOnVpnDrop
    $ui.SetRepair.IsChecked = [bool]$Config.RepairFirewall
    $ui.SetKeepLog.IsChecked = [bool]$Config.KeepLog
    $ui.SetTrustBypass.IsChecked = $Config.ExclusionsPolicy -eq 'allow'
    Update-BypassSummary
    $ui.CountryChips.Children.Clear()
    $countries = @($Config.AllowedCountries)
    foreach ($code in $countries) {
        [void]$ui.CountryChips.Children.Add((New-Chip (Get-CountryName $code) $code ([scriptblock]::Create("Remove-AllowedCountry '$code'")) ($countries.Count -gt 1) "country:$code"))
    }
    $ui.AppChips.Children.Clear()
    foreach ($name in @($Config.CloseApps)) {
        $lost = $run.Programs -and $name -in $run.Apps.NotInstalled -and $name -notin $run.Programs.Name
        $text = if ($lost) { "$(Get-AppName $name) · не найдена" } else { Get-AppName $name }
        $hint = if ($lost) { "Процесса $name нет ни среди открытых, ни среди установленных программ, поэтому защищать нечего. Если имя неверное, уберите его и добавьте программу через поиск." } else { "процесс $name" }
        [void]$ui.AppChips.Children.Add((New-Chip $text $hint ([scriptblock]::Create("Remove-CloseApp '$name'")) $true "app:$name"))
    }
    if (@($Config.CloseApps).Count -eq 0) {
        $empty = New-Object System.Windows.Controls.TextBlock
        $empty.Text = 'Список пуст: закрывать нечего'
        $empty.Foreground = $window.Resources['Sub']
        [void]$ui.AppChips.Children.Add($empty)
    }
    $ui.VersionText.Text = "Заслон $AppVersion · сборка $($run.InstalledHash.Substring(0, [math]::Min(7, $run.InstalledHash.Length)))"
    $ui.SourceText.Text = if ($run.OtaMode) { "Обновления приходят с GitHub, подпись автора проверяется. $(if ($run.OtaResult) { "Последняя проверка: $($run.OtaResult)." })" }
        elseif ($run.SourceDir) { "Обновления берутся из папки $($run.SourceDir)" } elseif ($Mock) { 'В демо-режиме обновления не проверяются.' } else { 'Папка обновлений не задана: запустите install.cmd из папки с программой.' }
    $run.UiSync = $false
}

function Save-Config {
    if ($Mock) { return }
    try { $script:configHash = Write-ZaslonConfig $ConfigFile $script:configHash $Config }
    catch { Show-Note 'Настройки не сохранены' $_.Exception.Message 'Error' }
}

function Show-Window {
    $area = [System.Windows.SystemParameters]::WorkArea
    $window.Height = [math]::Min(760, $area.Height - 8)
    $window.Left = $area.Right - $window.Width - 4
    $window.Top = $area.Bottom - $window.Height - 4
    $window.Show()
    [void]$window.Activate()
    $run.EventsChanged = $true
    Update-Ui
}

function Invoke-Safe([scriptblock]$Action) {
    try { & $Action; Update-Tray; Update-Ui }
    catch { Show-Note 'Ошибка Заслона' $_.Exception.Message 'Error' }
}

function Stop-App {
    $run.Exiting = $true
    $window.Dispatcher.InvokeShutdown()
}

# --- обновление ----------------------------------------------------------------
# «Пульс»: по нему помощник обновления понимает, что новая версия запустилась.
function Write-Heartbeat {
    $run.NextHeartbeat = (Get-Date).AddSeconds(10)
    if ($Mock -and -not $Heartbeat) { return }
    try { Set-Content -Path (Join-Path $PSScriptRoot 'heartbeat.txt') -Value "$($run.InstalledHash)|$PID|$((Get-Date).ToString('o'))" -Encoding ascii }
    catch { }
}

function Update-UpdateInfo([switch]$Force) {
    $run.NextUpdateCheck = (Get-Date).AddSeconds(60)
    $source = $run.SourceDir
    if (-not $source -or -not (Test-Path (Join-Path $source 'zaslon.ps1'))) { $run.Update = $null; return }
    if ((Resolve-Path $source).Path.TrimEnd('\') -ieq $PSScriptRoot.TrimEnd('\')) { $run.Update = $null; return }
    $hash = Get-AppHash $source
    if ($hash -eq $run.InstalledHash) { $run.Update = $null; return }
    if ($run.Update -and $run.Update.Hash -eq $hash) { return }
    # Файлы в папке еще меняются – подождем, пока все уляжется, чтобы не предлагать
    # полуготовую версию и не сообщать о каждой правке.
    $latest = (Get-ChildItem $source -File | Where-Object { $AppFiles -contains $_.Name } | Measure-Object LastWriteTime -Maximum).Maximum
    if (-not $Force -and $latest -and ((Get-Date) - $latest).TotalSeconds -lt 120) { $run.NextUpdateCheck = (Get-Date).AddSeconds(30); return }
    $text = Get-Content (Join-Path $source 'zaslon.ps1') -Raw -Encoding UTF8
    $version = if ($text -match "(?m)^\`$AppVersion = '([^']+)'") { $Matches[1] } else { '?' }
    $changelog = Join-Path $source 'CHANGELOG.md'
    $notes = @(if (Test-Path $changelog) { Get-ReleaseNotes (Get-Content $changelog -Raw -Encoding UTF8) $AppVersion })
    $newer = try { [version]$version -gt [version]$AppVersion } catch { $false }
    $run.Update = @{ Hash = $hash; Version = $version; Build = $hash.Substring(0, 7); Source = $source; Notes = $notes; Newer = $newer }
    # Сообщаем один раз на версию; правки внутри той же версии – тихо, только карточка в окне.
    if ($newer -and $run.NotifiedVersion -ne $version) {
        $run.NotifiedVersion = $version
        Save-State
        $first = if ($notes.Count) { @($notes[0].Items)[0] } else { '' }
        Show-Note "Доступен Заслон $version" $(if ($first) { $first } else { 'Обновить можно в окне Заслона.' })
    }
}

# --- обновление по воздуху: скачать, проверить подпись и файлы, предложить ------------------
# Работает, когда программа установлена не из папки разработчика (нет source.txt).
# Скачивание идет фоновым curl в папку download, окно не ждет. В папку ready попадают только
# проверенные файлы и только целиком; неудачная проверка ее не трогает. Обе папки – внутри папки
# программы, куда пишет только администратор; перед установкой суммы сверяются еще раз.
$OtaDir = if ($Mock) { Join-Path ([IO.Path]::GetTempPath()) 'zaslon-ota-demo' } else { Join-Path $PSScriptRoot 'incoming' }
$script:TestReleaseKey = $null
function Get-ReleaseKey {
    if ($script:TestReleaseKey) { return $script:TestReleaseKey }
    if (Test-Path $ReleaseKeyFile) { Get-Content $ReleaseKeyFile -Raw -Encoding UTF8 } else { '' }
}

function Start-OtaCheck([switch]$Manual) {
    $run.NextOta = (Get-Date).AddHours(6)
    if ($run.OtaJob -or -not $Config.UpdateRepo) { return }
    if (-not $facts.Online -and -not $Mock) {
        $run.NextOta = (Get-Date).AddMinutes(30)
        if ($Manual) { Show-Note 'Обновления' 'Сейчас нет связи: проверю, когда она появится.' }
        return
    }
    $download = Join-Path $OtaDir 'download'
    Remove-Item $download -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory (Join-Path $download 'files') -Force | Out-Null
    $base = "$($Config.UpdateRepo.TrimEnd('/'))/main/release"
    $run.OtaJob = @{ Stage = 'manifest'; Manual = [bool]$Manual; Started = Get-Date
        Process = Start-Curl "-fsSL --max-time 30 -o `"$download\manifest.json`" `"$base/manifest.json`" -o `"$download\manifest.sig`" `"$base/manifest.sig`"" }
}

function Stop-Ota([string]$Reason, [switch]$Rejected, [switch]$Retry) {
    $job = $run.OtaJob
    $run.OtaJob = $null
    $run.OtaResult = $Reason
    $run.OtaAt = Get-Date
    if ($Retry) { $run.NextOta = (Get-Date).AddMinutes(30) }
    Write-ZaslonLog "Обновление | $Reason"
    if ($Rejected) { Show-Note 'Обновление отклонено' "$Reason. Ничего не установлено." 'Warning' }
    elseif ($job -and $job.Manual) { Show-Note 'Обновления' $Reason }
}

function Step-Ota {
    $job = $run.OtaJob
    if (-not $job) {
        if ($run.OtaMode -and (Get-Date) -ge $run.NextOta) { Start-OtaCheck }
        return
    }
    if (-not $job.Process.HasExited) {
        if (((Get-Date) - $job.Started).TotalSeconds -gt 150) { try { $job.Process.Kill() } catch { }; Stop-Ota 'GitHub не ответил вовремя' -Retry }
        return
    }
    $code = $job.Process.ExitCode
    $job.Process.Dispose()
    if ($code -ne 0) { Stop-Ota "не удалось скачать с GitHub (curl $code)" -Retry; return }
    $download = Join-Path $OtaDir 'download'
    if ($job.Stage -eq 'manifest') {
        $data = [IO.File]::ReadAllBytes((Join-Path $download 'manifest.json'))
        $signature = Get-Content (Join-Path $download 'manifest.sig') -Raw
        if (-not (Test-ReleaseSignature $data $signature (Get-ReleaseKey))) { Stop-Ota 'подпись описания версии не сходится с ключом автора' -Rejected; return }
        try { $manifest = Read-ReleaseManifest $data $AppVersion }
        catch {
            if ($_.Exception.Message -match 'не новее') { Stop-Ota "новых версий нет, установлена последняя ($AppVersion)" }
            else { Stop-Ota "описание версии с ошибкой: $($_.Exception.Message)" -Rejected }
            return
        }
        $base = "$($Config.UpdateRepo.TrimEnd('/'))/$($manifest.ref)"
        $pairs = @($manifest.files.PSObject.Properties | ForEach-Object { "-o `"$download\files\$($_.Name)`" `"$base/$($_.Name)`"" }) -join ' '
        $job.Manifest = $manifest
        $job.Stage = 'files'
        $job.Started = Get-Date
        $job.Process = Start-Curl "-fsSL --max-time 120 $pairs"
        return
    }
    $bad = @(Get-ReleaseMismatch (Join-Path $download 'files') $job.Manifest)
    if ($bad.Count) { Stop-Ota "скачанные файлы не совпали с подписанным описанием: $($bad -join ', ')" -Rejected; return }
    $ready = Join-Path $OtaDir 'ready'
    $run.Update = $null
    Remove-Item $ready -Recurse -Force -ErrorAction SilentlyContinue
    Move-Item (Join-Path $download 'files') $ready
    $run.OtaManifest = $job.Manifest
    $run.SourceDir = $ready
    Stop-Ota "готова версия $($job.Manifest.version), подпись и файлы проверены"
    Update-UpdateInfo -Force
}

function Start-Update {
    if ($run.DnsJob) { Show-Note 'Обновление' 'Дождитесь завершения работы с DNS.'; return }
    $update = $run.Update
    if (-not $update) { return }
    if ($run.OtaMode) {
        $bad = @(if ($run.OtaManifest) { Get-ReleaseMismatch $update.Source $run.OtaManifest } else { 'нет описания' })
        if ($bad.Count) { $run.Update = $null; $run.SourceDir = ''; Show-Note 'Обновление отклонено' "Файлы изменились после проверки: $($bad -join ', ')." 'Warning'; return }
    }
    if ($Mock) { Show-Note 'Обновление' 'В демо-режиме обновление не выполняется.'; return }
    $helper = Join-Path $PSScriptRoot 'update.ps1'
    Start-Process powershell.exe -WindowStyle Hidden -ArgumentList (
        "-NoProfile -ExecutionPolicy Bypass -File `"$helper`" -Source `"$($update.Source)`" -Target `"$PSScriptRoot`" -WaitPid $PID")
    Write-ZaslonLog 'Обновление | запускаю помощника и перезапускаюсь'
    Stop-App
}

# Итог прошлого обновления: его записывает помощник.
function Read-UpdateResult {
    $file = Join-Path $PSScriptRoot 'update-result.json'
    if ($Mock -or -not (Test-Path $file)) { return }
    try {
        $result = Get-Content $file -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($result.Ok) { Show-Note 'Заслон обновлен' "Версия $AppVersion. $($result.Message)" }
        else { Show-Note 'Обновление не удалось' $result.Message 'Warning' }
    }
    catch { }
    Remove-Item $file -Force -ErrorAction SilentlyContinue
}

# --- обработчики окна ------------------------------------------------------------
$ui.HeaderBand.add_MouseLeftButtonDown({ try { $window.DragMove() } catch { } })
$ui.HideButton.add_Click({ $window.Hide() })
$window.add_Closing({ param($s, $e) if (-not $run.Exiting) { $e.Cancel = $true; $window.Hide() } })
$window.add_KeyDown({
    param($s, $e)
    if ($e.Key -eq 'Escape') {
        $e.Handled = $true
        if ($ui.Overlay.Visibility -eq 'Visible') { Hide-Dialog } elseif ($run.Draft) { Close-Setup } else { $window.Hide() }
    }
    elseif ($e.Key -eq 'Return' -and $ui.Overlay.Visibility -eq 'Visible' -and $run.DialogPrimary -and -not $run.DialogOptions) {
        $e.Handled = $true
        $run.DialogPrimary.RaiseEvent((New-Object System.Windows.RoutedEventArgs ([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent)))
    }
})
$ui.Overlay.add_MouseLeftButtonDown({ param($s, $e) if ($e.OriginalSource -eq $ui.Overlay) { Hide-Dialog } })
$ui.OverlayFilter.add_TextChanged({ if ($run.DialogOptions) { Update-DialogOptions } })
$ui.SetupStart.add_Click({ Invoke-Safe { Start-Setup } })
$ui.SetupNext.add_Click({ Invoke-Safe { Step-Setup } })
$ui.SetupBack.add_Click({ Invoke-Safe { Show-SetupStep ($run.SetupStep - 1) } })
$ui.SetupCancel.add_Click({ Invoke-Safe { Close-Setup } })
$ui.SetupCountries.add_TextChanged({
    $countries = @($ui.SetupCountries.Text.ToUpperInvariant() -split '[,;\s]+' | Where-Object { $_ -match '^[A-Z]{2}$' } | ForEach-Object { Get-CountryName $_ })
    $ui.SetupCountryNames.Text = 'Коды через запятую, например KZ, RU.' + $(if ($countries) { [Environment]::NewLine + ($countries -join ', ') })
})
$ui.SetupImport.add_Click({ Invoke-Safe { Import-Setup } })
$ui.SetupLoad.add_Click({ Invoke-Safe { Import-Setup } })
$ui.SetupRestore.add_Click({ Invoke-Safe {
    $old = Get-Content -LiteralPath $previousConfig -Encoding UTF8 -Raw | ConvertFrom-Json
    Start-Setup (New-ZaslonProfile $old) 'Восстановление' 3
} })
$ui.SetupExport.add_Click({ Invoke-Safe {
    if ($run.DnsJob) { Show-SetupMessage 'Проверка сети' 'Дождитесь окончания проверки и повторите экспорт.'; return }
    if ($Mock) { Show-SetupMessage 'Демонстрация' 'В демо-режиме файл не создается.'; return }
    Start-DnsTask 'Inspect'
    if ($run.DnsJob) { $run.DnsJob.Export = $true; $ui.SetupExport.IsEnabled = $false }
} })
$ui.TabMain.add_Click({ Invoke-Safe { Set-Tab 'Main' } })
$ui.TabLog.add_Click({ Invoke-Safe { Set-Tab 'Log' } })
$ui.TabDns.add_Click({ Invoke-Safe { Set-Tab 'Dns' } })
$ui.TabSite.add_Click({ Invoke-Safe { Set-Tab 'Site'; [void]$ui.SiteInput.Focus() } })
$ui.SiteInput.add_TextChanged({
    if ($ui.SiteInput.IsEnabled -and $ui.SiteStep0.Text -ne 'Нет данных') {
        Show-SiteResult @{ Title='Адрес изменен'; Info='Нажмите «Проверить», чтобы получить новый результат.' }
    }
})
$ui.SiteCheck.add_Click({ Invoke-Safe { Start-DnsTask 'Site' } })
$ui.SiteInput.add_KeyDown({ param($s,$e) if ($e.Key -eq 'Return') { $e.Handled=$true; Invoke-Safe { Start-DnsTask 'Site' } } })
$ui.DnsAuto.add_Click({ Invoke-Safe {
    $ui.DnsAuto.IsChecked = [bool]$run.DnsAuto
    if ($run.DnsAuto) { Start-DnsTask 'Disable'; return }
    Show-Dialog 'Включить автовосстановление?' 'Заслон будет возвращать удаленное правило DNS и включать шифрование. Если хотите изменить DNS вручную, сначала выключите эту функцию. Чужие правила Заслон не меняет.' @(
        @{ Text='Включить'; Do={ Start-DnsTask 'Enable' } }
        @{ Text='Отмена'; Primary=$true; Do={} })
} })
$ui.DnsCheck.add_Click({ Invoke-Safe { Start-DnsTask 'Check' } })
$ui.DnsApply.add_Click({ Invoke-Safe {
    Show-Dialog 'Настроить защищенный DNS?' 'Заслон сохранит текущие параметры и настроит Google и Cloudflare для всей Windows. Если проверка не пройдет, Заслон вернет прежние параметры.' @(
        @{ Text='Настроить DNS'; Do={ Start-DnsTask 'Apply' } }
        @{ Text='Отмена'; Primary=$true; Do={} })
} })
$ui.DnsUndo.add_Click({ Invoke-Safe {
    $detail = if ($ui.DnsUndo.Tag -eq 'Legacy') { 'Заслон удалит правило прежних скриптов и отключит автоматический переход на HTTPS для трех серверов.' }
        else { 'Заслон отменит свои изменения и вернет сохраненные параметры DNS.' }
    Show-Dialog 'Вернуть прежние настройки?' "$detail Часть сайтов может перестать открываться. Шифрование запросов больше не гарантировано." @(
        @{ Text='Вернуть настройки'; Do={ Start-DnsTask 'Undo' } }
        @{ Text='Отмена'; Primary=$true; Do={} })
} })
$ui.TabSettings.add_Click({ Invoke-Safe { Set-Tab 'Settings' } })
$ui.HeroPrimary.add_Click({ param($s) $spec = $s.Tag; Invoke-Safe { Invoke-HeroAction $spec.Action $spec.Code } })
$ui.HeroSecondary.add_Click({ param($s) $spec = $s.Tag; Invoke-Safe { Invoke-HeroAction $spec.Action $spec.Code } })
$ui.ModeProtect.add_Click({ Invoke-Safe { Request-Protect } })
$flyout.add_Deactivated({ $run.FlyHiddenAt = Get-Date; $flyout.Hide() })
$flyout.add_KeyDown({ param($s, $e) if ($e.Key -eq 'Escape') { $flyout.Hide() } })
$fly.FlyOpen.add_Click({ Invoke-Safe { $flyout.Hide(); Show-Window } })
$fly.FlyProtect.add_Click({ Invoke-Safe { $flyout.Hide(); if ($run.Mode -ne 'Protect') { Show-Window; Request-Protect } } })
$fly.FlyPause.add_Click({ Invoke-Safe { $flyout.Hide(); Show-Window; Request-Pause } })
$fly.FlyOff.add_Click({ Invoke-Safe { $flyout.Hide(); if ($run.Mode -ne 'NoVpn') { Show-Window; Request-NoVpn } } })
$flyAction = {
    param($s) $spec = $s.Tag
    Invoke-Safe {
        $flyout.Hide()
        # Быстрые действия – сразу; с вопросом (например, разрешить страну) – в главном окне.
        if ($spec.Action -notin 'OpenAmnezia', 'OpenClaude', 'ReturnInternet', 'RecheckNow', 'ExtendPause') { Show-Window }
        Invoke-HeroAction $spec.Action $spec.Code
    }
}
$fly.FlyPrimary.add_Click($flyAction)
$fly.FlySecondary.add_Click($flyAction)
$ui.MoreToggle.add_Click({
        Invoke-Safe {
            $open = $ui.MoreSettings.Visibility -ne 'Visible'
            $ui.MoreSettings.Visibility = Get-Visibility $open
            $ui.MoreHint.Visibility = Get-Visibility (-not $open)
            $ui.MoreChevron.RenderTransform.Angle = if ($open) { 180 } else { 0 }
        }
    })
$ui.ModePause.add_Click({ Invoke-Safe { Request-Pause } })
$ui.ModeOff.add_Click({ Invoke-Safe { if ($run.Mode -ne 'NoVpn') { Request-NoVpn } } })
$ui.UpdateButton.add_Click({ Invoke-Safe { Request-Update } })
$ui.CountryCheck.add_Click({ Invoke-Safe { Invoke-CountryCheck } })
$ui.LeakCheck.add_Click({ Invoke-Safe { Invoke-LeakCheck } })
$ui.OpenLogButton.add_Click({ Invoke-Safe { if (Test-Path $LogFile) { Start-Process notepad.exe $LogFile } } })
$ui.AddCountry.add_Click({ Invoke-Safe { Request-AddCountry } })
$ui.AddApp.add_Click({ Invoke-Safe { Request-AddApp } })
$ui.CheckUpdates.add_Click({
        Invoke-Safe {
            if ($run.OtaMode -and -not $run.Update) { Show-Note 'Обновления' 'Проверяю GitHub…'; Start-OtaCheck -Manual }
            else { Update-UpdateInfo -Force; Request-Update }
        }
    })
$ui.SetCountry.add_Click({
    Invoke-Safe {
        if ($run.UiSync) { return }
        $Config.CheckCountry = [bool]$ui.SetCountry.IsChecked
        Save-Config
        $run.CountryOkAt=[datetime]::MinValue
        if ($Config.CheckCountry) { $counter.Failures = 0; $run.NextCountry = Get-Date } else { Stop-CountryCheck }
    }
})
$ui.SetClose.add_Click({ Invoke-Safe { if (-not $run.UiSync) { $Config.CloseAppsOnForeign = [bool]$ui.SetClose.IsChecked; Save-Config } } })
$ui.SetCloseDrop.add_Click({ Invoke-Safe { if (-not $run.UiSync) { $Config.CloseAppsOnVpnDrop = [bool]$ui.SetCloseDrop.IsChecked; Save-Config } } })
$ui.SetKeepLog.add_Click({
    Invoke-Safe {
        if ($run.UiSync) { return }
        $Config.KeepLog = [bool]$ui.SetKeepLog.IsChecked
        Save-Config
        if (-not $Config.KeepLog) { Remove-LogFiles; Show-Note 'Журнал удален' 'На диск он больше не записывается.' }
        else { Show-Note 'Журнал включен' 'События будут сохраняться на диск.' }
    }
})
$ui.SetTrustBypass.add_Click({ Invoke-Safe { if (-not $run.UiSync) { Set-ExclusionsPolicy $(if ($ui.SetTrustBypass.IsChecked) { 'allow' } else { 'block' }) } } })
$ui.BypassShow.add_Click({ Invoke-Safe { Show-ExclusionList } })
$ui.TravelButton.add_Click({ Invoke-Safe { Request-Travel } })
$ui.WarnPrimary.add_Click({ Invoke-Safe { Request-Exclusions } })
$ui.WarnSecondary.add_Click({ Invoke-Safe { Set-ExclusionsPolicy 'block' } })
$ui.ClearEventsButton.add_Click({ Invoke-Safe { $run.Events.Clear(); $run.Notes.Clear(); $run.EventsChanged = $true } })
$ui.SetRepair.add_Click({ Invoke-Safe { if (-not $run.UiSync) { $Config.RepairFirewall = [bool]$ui.SetRepair.IsChecked; Save-Config } } })

# --- ситуации для демо: во вкладке «Настройки» -----------------------------------------
if ($Mock) {
    $choices = @(
        @{ Text = 'Все хорошо'; Do = {
                $demo.VpnUp = $true; $demo.Country = 'KZ'; $demo.FirewallOn = $true
                $demo.Modem = $false; $demo.Leak = $false; $demo.WifiUp = $true; $demo.TunnelDead = $false; $demo.OtherCountry = 'KZ' } }
        @{ Text = 'VPN отключился'; Do = { $demo.VpnUp = $false } }
        @{ Text = 'Пропал Wi-Fi'; Do = { $demo.WifiUp = $false } }
        @{ Text = 'Wi-Fi вернулся'; Do = { $demo.WifiUp = $true } }
        @{ Text = 'VPN не отвечает'; Do = { $demo.TunnelDead = -not $demo.TunnelDead } }
        @{ Text = 'Сервисы видят Россию'; Do = { $demo.OtherCountry = 'RU' } }
        @{ Text = 'Amnezia: сайты мимо VPN'; Do = { $demo.SplitRoutes = @('198.18.5.10', '198.18.5.11', '198.18.6.0/24') } }
        @{ Text = 'Amnezia: 1000 сайтов'; Do = { $demo.SplitRoutes = Get-DemoManyRoutes } }
        @{ Text = 'Amnezia: без исключений'; Do = { $demo.SplitRoutes = @() } }
        @{ Text = 'Прокси в домашней сети'; Do = { $demo.Proxy = $(if ($demo.Proxy) { '' } else { '192.168.0.20:3128' }); $run.NextProxy = Get-Date } }
        @{ Text = 'Claude закрыт'; Do = { $demo.ClaudeRunning = $false; Get-StandIns | Stop-Process -Force -ErrorAction SilentlyContinue; $run.StandIns = @() } }
        @{ Text = 'Россия'; Do = { $demo.Country = 'RU'; $demo.OtherCountry = 'RU' } }
        @{ Text = 'Claude доступен в поездке'; Do = { $demo.TravelLeak = -not $demo.TravelLeak } }
        @{ Text = 'VPN вернулся'; Do = { $demo.VpnUp = $true } }
        @{ Text = 'Чужая страна'; Do = { $demo.Country = 'DE' } }
        @{ Text = 'Выключили брандмауэр'; Do = { $demo.FirewallOn = $false } }
        @{ Text = 'Удалили правило'; Do = { $demo.Rules = @($demo.Rules | Select-Object -Skip 1) } }
        @{ Text = 'Модем вкл/выкл'; Do = { $demo.Modem = -not $demo.Modem } }
        @{ Text = 'Утечка вкл/выкл'; Do = { $demo.Leak = -not $demo.Leak; $run.LeakDue = Get-Date } }
        @{ Text = 'Сменился VPN-сервер'; Do = { $demo.Servers = @("198.51.100.$(Get-Random -Minimum 10 -Maximum 250)") } }
        @{ Text = 'Есть обновление'; Do = { $run.Update = Get-DemoUpdate } }
    )
    foreach ($choice in $choices) {
        $button = New-Object System.Windows.Controls.Button
        $button.Style = $window.FindResource('Btn')
        $button.Content = $choice.Text
        $button.Margin = '0,0,6,6'
        $button.Padding = '10,6'
        $button.FontSize = 12
        $button.Tag = $choice.Do
        $button.add_Click({ param($source) $action = $source.Tag; Invoke-Safe { & $action; $run.NextCountry = Get-Date; Set-Tab 'Main' } })
        [void]$ui.DemoButtons.Children.Add($button)
    }
}

# --- меню значка ------------------------------------------------------------
# Меню щита в цветах окна: свой набор цветов для WinForms и скругление углов как в Windows 11.
Add-Type -ReferencedAssemblies System.Windows.Forms, System.Drawing -TypeDefinition @"
using System; using System.Drawing; using System.Drawing.Drawing2D; using System.Windows.Forms; using System.Runtime.InteropServices;
public class ZaslonMenuColors : ProfessionalColorTable {
    Color bg, line, hover;
    public ZaslonMenuColors(Color bg, Color line, Color hover) { this.bg = bg; this.line = line; this.hover = hover; UseSystemColors = false; }
    public override Color ToolStripDropDownBackground { get { return bg; } }
    public override Color ImageMarginGradientBegin { get { return bg; } }
    public override Color ImageMarginGradientMiddle { get { return bg; } }
    public override Color ImageMarginGradientEnd { get { return bg; } }
    public override Color MenuBorder { get { return line; } }
    public override Color MenuItemBorder { get { return hover; } }
    public override Color MenuItemSelected { get { return hover; } }
    public override Color MenuItemSelectedGradientBegin { get { return hover; } }
    public override Color MenuItemSelectedGradientEnd { get { return hover; } }
    public override Color MenuItemPressedGradientBegin { get { return hover; } }
    public override Color MenuItemPressedGradientEnd { get { return hover; } }
    public override Color SeparatorDark { get { return line; } }
    public override Color SeparatorLight { get { return bg; } }
    public override Color CheckBackground { get { return bg; } }
    public override Color CheckSelectedBackground { get { return hover; } }
    public override Color CheckPressedBackground { get { return hover; } }
}
public class ZaslonMenuRenderer : ToolStripProfessionalRenderer {
    Color text;
    public ZaslonMenuRenderer(ProfessionalColorTable colors, Color text) : base(colors) { this.text = text; RoundedEdges = false; }
    protected override void OnRenderItemCheck(ToolStripItemImageRenderEventArgs e) {
        var r = e.ImageRectangle; e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
        using (var pen = new Pen(text, 1.8f)) {
            pen.StartCap = LineCap.Round; pen.EndCap = LineCap.Round; pen.LineJoin = LineJoin.Round;
            float x = r.X + r.Width / 2f, y = r.Y + r.Height / 2f;
            e.Graphics.DrawLines(pen, new[] { new PointF(x - 4.5f, y), new PointF(x - 1.5f, y + 3f), new PointF(x + 4.5f, y - 3.5f) });
        }
    }
    protected override void OnRenderArrow(ToolStripArrowRenderEventArgs e) { e.ArrowColor = text; base.OnRenderArrow(e); }
    protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e) {
        e.TextColor = e.Item.Enabled ? text : Color.FromArgb(120, text); base.OnRenderItemText(e);
    }
}
public static class ZaslonDwm {
    [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);
    public static void Round(IntPtr hwnd) { int v = 2; try { DwmSetWindowAttribute(hwnd, 33, ref v, 4); } catch { } }
}
"@

$menu = New-Object System.Windows.Forms.ContextMenuStrip
$trayOpen = $menu.Items.Add('Открыть Заслон')
$trayOpen.Font = New-Object System.Drawing.Font($trayOpen.Font, [System.Drawing.FontStyle]::Bold)
$trayOpen.add_Click({ Invoke-Safe { Show-Window } })
[void]$menu.Items.Add('-')
$trayReturn = $menu.Items.Add('Проверить страну и вернуть интернет')
$trayReturn.Visible = $false
$trayReturn.add_Click({ Invoke-Safe { Restore-Internet } })
$trayTravel = $menu.Items.Add('Режим поездки…')
$trayTravel.add_Click({ Invoke-Safe { Show-Window; Request-Travel } })
$trayClaude = $menu.Items.Add('Открыть Claude')
$trayClaude.Visible = $false
$trayClaude.add_Click({ Invoke-Safe { Open-Claude } })
$trayAmnezia = $menu.Items.Add('Открыть Amnezia')
$trayAmnezia.Visible = $false
$trayAmnezia.add_Click({ Invoke-Safe { Open-Amnezia } })
$trayProtect = $menu.Items.Add('Защита: только через VPN')
$trayProtect.add_Click({ Invoke-Safe { Show-Window; Request-Protect } })
$trayPause = New-Object System.Windows.Forms.ToolStripMenuItem 'Пауза'
foreach ($minutes in 5, 15, 60, 180) {
    $label = if ($minutes -lt 60) { "$minutes минут" } elseif ($minutes -eq 60) { '1 час' } else { "$($minutes / 60) часа" }
    $item = $trayPause.DropDownItems.Add($label)
    $item.Tag = $minutes
    $item.add_Click({ param($source) $minutes = [int]$source.Tag; Invoke-Safe { Set-Mode 'Paused' $minutes } })
}
[void]$menu.Items.Add($trayPause)
$trayOff = $menu.Items.Add('Без VPN, пока не включу…')
$trayOff.add_Click({ Invoke-Safe { if ($run.Mode -ne 'NoVpn') { Show-Window; Request-NoVpn } } })
[void]$menu.Items.Add('-')
$trayLeak = $menu.Items.Add('Проверить утечки сейчас')
$trayLeak.add_Click({ Invoke-Safe { Invoke-LeakCheck } })
$trayUpdate = $menu.Items.Add('Обновить Заслон…')
$trayUpdate.Visible = $false
$trayUpdate.add_Click({ Invoke-Safe { Show-Window; Request-Update } })
if ($Mock) {
    [void]$menu.Items.Add('-')
    $exitItem = $menu.Items.Add('Закрыть демо')
    $exitItem.add_Click({ Stop-App })
}

function ConvertTo-DrawingColor([string]$Hex) { [System.Drawing.ColorTranslator]::FromHtml($Hex) }
$menuText = ConvertTo-DrawingColor $colors.Text
$menu.Renderer = New-Object ZaslonMenuRenderer (New-Object ZaslonMenuColors (ConvertTo-DrawingColor $colors.Card), (ConvertTo-DrawingColor $colors.Line), (ConvertTo-DrawingColor $colors.Card2)), $menuText
$menu.Font = New-Object System.Drawing.Font('Segoe UI', 9.75)
$menu.Padding = New-Object System.Windows.Forms.Padding 4, 6, 4, 6
foreach ($item in @($menu.Items) + @($trayPause.DropDownItems)) {
    $item.ForeColor = $menuText
    if ($item -is [System.Windows.Forms.ToolStripMenuItem]) { $item.Padding = New-Object System.Windows.Forms.Padding 4, 5, 4, 5 }
}
$trayOpen.Font = New-Object System.Drawing.Font($menu.Font, [System.Drawing.FontStyle]::Bold)
$trayPause.DropDown.Renderer = $menu.Renderer
$trayPause.DropDown.Font = $menu.Font
$menu.add_Opened({ [ZaslonDwm]::Round($menu.Handle) })
$trayPause.DropDown.add_Opened({ [ZaslonDwm]::Round($trayPause.DropDown.Handle) })

$script:tray = New-Object System.Windows.Forms.NotifyIcon
$script:tray.ContextMenuStrip = $menu
$script:tray.Icon = $icons.NeedVpn
$script:tray.Text = 'Заслон: проверяю...'
$script:tray.Visible = $true
$script:tray.add_MouseClick({
    param($s, $e)
    if ($e.Button -eq 'Left') { Invoke-Safe { Switch-Flyout } }
})
$script:tray.add_MouseDoubleClick({ param($s, $e) if ($e.Button -eq 'Left') { Invoke-Safe { $flyout.Hide(); Show-Window } } })
if (!$Mock) {
    Initialize-AppReader
    try {
        $code=[Zaslon.UdpDrops]::Start([Diagnostics.Process]::GetCurrentProcess().MainModule.FileName)
        $run.UdpEvents=($code -eq 0)
    } catch { $run.UdpEvents=$false }
    if (!$run.UdpEvents) { Write-ZaslonLog 'Подписка на события UDP недоступна. Проверяю через netsh.' }
    $guard=$run.Apps
    $previous=@(Get-ZaslonFwRule | Where-Object Grouping -eq $AppGroup)
    foreach ($rule in $previous) {
        if ($rule.ApplicationName -and [IO.Path]::GetFileNameWithoutExtension($rule.ApplicationName) -in $Config.CloseApps) {
            $guard.Learned[$rule.ApplicationName]=$true
        }
    }
    Update-AppTargets $guard $Config.CloseApps ([Zaslon.AppReader]::Processes($Config.CloseApps)) (Get-Date)
    $guard.Async=$true   # запись правил и чтение политики – в фоне, такт окна их не ждет
    Close-AppNetwork 'Проверяю подключение'
}
Start-LaunchGuard

# --- запуск -----------------------------------------------------------------
if (-not $Mock) {
    $run.Servers = @(Read-ServerFile)
    # Запрет по стране мог остаться после перезагрузки.
    if (@(Get-OurRule | Where-Object { ($_.Grouping -eq $CountryGroup -and $_.Enabled) -or $_.Grouping -eq 'Geo Guard' }).Count -gt 0) {
        $facts.Foreign = $true
    }
}
$saved = Read-State
if ($saved -and $saved.PSObject.Properties['NotifiedVersion']) { $run.NotifiedVersion = "$($saved.NotifiedVersion)" }
if ($saved -and $saved.PSObject.Properties['Travel'] -and $saved.Travel) {
    $run.Travel = $true
    $run.TravelSince = try { [datetime]::Parse($saved.TravelSince, $null, [System.Globalization.DateTimeStyles]::RoundtripKind).ToLocalTime() } catch { Get-Date }
}
if ($saved.Mode -eq 'NoVpn') {
    Suspend-Protection
    $run.Mode = 'NoVpn'
}
elseif ($saved.Mode -eq 'Paused') {
    $until = try { [datetime]::Parse($saved.PauseUntil, $null, [System.Globalization.DateTimeStyles]::RoundtripKind).ToLocalTime() } catch { Get-Date }
    if ($until -gt (Get-Date)) {
        Suspend-Protection
        $run.Mode = 'Paused'
        $run.PauseUntil = $until
    }
}

function Invoke-Tick {
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $now = Get-Date
    if (-not $run.Day -or $run.Day.Date -ne $now.Date) { $run.Day = New-DayStats $now }
    if ($run.DnsJob) { Complete-DnsTask }
    if ($run.Mode -eq 'Paused' -and $now -ge $run.PauseUntil) {
        Set-Mode 'Protect'
        Show-Note 'Защита включена снова' 'Пауза закончилась.'
    }
    # Сеть сменилась: проверяем все сразу, не дожидаясь расписания.
    $run.Net = @(Get-Network)
    $fingerprint = Get-NetworkFingerprint $run.Net
    $gap = Test-TickGap $run.LastTick $now $run.Apps.RuleTicks
    $run.Apps.RuleTicks=0L
    $changed = $fingerprint -ne $run.LastFp -or $gap
    if ($changed) {
        Stop-Pulse
        Stop-LeakTest
        if (!$run.LastFp) { $run.LinkVerified=$false }
        else { Close-AppNetwork $(if ($gap) { 'Перерыв в работе или изменение времени' } else { 'Сеть изменилась' }) }
        $run.NextPolicy=$now
        $run.DnsHoles=@(); $run.NextDnsHole=$now.AddSeconds(5)
        $run.LastFp = $fingerprint
        Stop-CountryCheck
        $run.CountryOkAt = [datetime]::MinValue
        $run.CountrySince = $now   # 30 секунд на подтверждение страны – с этой минуты, а не с прошлого подтверждения
        $run.NextFull = $now
        $run.NextCountry = $now
        $run.LeakDue = $now.AddSeconds($(if ($Mock) { 0 } else { 2 }))
    }
    if ($now -ge $run.NextFull) {
        $run.NextFull = $now.AddSeconds($fullEvery)
        Update-Facts $changed
    }
    # Пока страна чужая, не даем выбранным программам запуститься снова.
    # Живая связь: в «Защите» – через туннель, без защиты – напрямую.
    $hasLink = @(Get-PhysicalNic $run.Net).Count -gt 0
    if ($changed) { $run.NextPulse = $now }
    if (-not $facts.VpnUp -and -not $facts.Paused) {
        Stop-Pulse
        $facts.Online = $false
    }
    elseif (-not $hasLink) {
        # Нет ни Wi-Fi, ни кабеля: связи точно нет, ждать проверки незачем.
        Stop-Pulse
        if ($facts.Online) { $run.OfflineSince = $now; Write-ZaslonLog 'Связь | нет ни одной сети' }
        $facts.Online = $false
        $run.Pulse.Online = $false
    }
    elseif (-not $run.PulseJob -and $now -ge $run.NextPulse) { Start-Pulse }
    Step-Pulse

    # Серая зона: VPN оборвался, не отвечает или пропал интернет. Выбранные программы
    # закрыты, пока связь не вернется (через несколько секунд, чтобы короткий сбой их не трогал).
    $waiting = ($run.Mode -eq 'Protect' -and $facts.ServerCount -gt 0 -and -not ($facts.VpnUp -and $facts.Online)) -or
        ($run.Mode -ne 'Protect' -and -not $facts.Online)
    if ($waiting -and $run.WaitingSince -eq [datetime]::MinValue) { $run.WaitingSince = $now; $run.Day.Drops++ }
    if (($waiting -or $facts.Foreign) -and $run.LastTick) { $run.Day.ClosedSeconds += ($now - $run.LastTick).TotalSeconds }
    $run.LastTick = $now
    $dropClose = $waiting -and $Config.CloseAppsOnVpnDrop -and
        ($now - $run.WaitingSince).TotalSeconds -ge $(if ($Mock) { 0 } else { $Config.CloseAppsDelaySeconds })
    Step-CountryCheck
    Update-CountryGuard $run $facts $Config (Get-Date)
    $countryClose = ($facts.Foreign -and $Config.CloseAppsOnForeign) -or $facts.CountryHold
    $launchGuard.Names = @(if ($run.Travel) { Get-TravelApps } else { @($Config.CloseApps) })
    $launchGuard.Block = [bool]($run.Travel -or $dropClose -or $countryClose)
    if ($countryClose -and $now -ge $run.NextSweep) {
        $run.NextSweep = $now.AddSeconds(3)
        Close-Apps $(if ($facts.Foreign) { 'Чужая страна' } else { 'Страна не подтверждена' })
    }
    $stopped = @(while ($launchGuard.Killed.Count) { $launchGuard.Killed[0]; $launchGuard.Killed.RemoveAt(0) })
    if ($stopped.Count) {
        $run.Day.Launches += $stopped.Count
        Show-Note 'Запуск остановлен' "$(($stopped | Sort-Object -Unique | ForEach-Object { Get-AppName $_ }) -join ', '): закрыто сразу при запуске, связь сейчас не в порядке." 'Warning'
    }
    if (-not $waiting) { $run.WaitingSince = [datetime]::MinValue; $run.NextDropSweep = $now }
    if ($waiting -and $Config.CloseAppsOnVpnDrop -and $now -ge $run.NextDropSweep -and
        ($now - $run.WaitingSince).TotalSeconds -ge $(if ($Mock) { 0 } else { $Config.CloseAppsDelaySeconds })) {
        $run.NextDropSweep = $now.AddSeconds($(if ($Mock) { 3600 } else { 3 }))
        $reason = if (-not $hasLink) { 'Нет интернета' } elseif ($run.Mode -eq 'Protect' -and -not $facts.VpnUp) { 'VPN отключен' }
            elseif ($run.Mode -eq 'Protect') { 'VPN не отвечает' } else { 'Нет интернета' }
        Close-Apps $reason
    }
    if ($run.Travel) {
        if ($now -ge $run.NextTravelSweep) {
            $run.NextTravelSweep = $now.AddSeconds($(if ($Mock) { 3600 } else { 3 }))
            Close-Apps 'Режим поездки' (Get-TravelApps)
        }
        if (-not $run.TravelJob -and $now -ge $run.NextTravelProbe) { Start-TravelProbe }
        Step-TravelProbe
    }
    if ($now -ge $run.NextClaudeCheck) { Update-ClaudeRunning }
    if ($run.ClaudeClosed -and (Test-ConnectionGood)) {
        $run.ClaudeClosed = $false
        Show-Note 'Связь в порядке' 'Claude можно открыть снова: кнопка в окне Заслона или в меню щита.'
    }
    if ($now -ge $run.NextUpdateCheck) { Update-UpdateInfo }
    Step-Ota
    if ($now -ge $run.NextHeartbeat) { Write-Heartbeat }
    if ($facts.LockOk -and -not $facts.Paused -and -not $run.LeakJob -and $now -ge $run.LeakDue) { Start-LeakTest }
    Step-LeakTest
    Step-DnsHole $now
    Update-Programs
    Update-AppProtection
    Update-Tray
    Update-Ui
    if ($run.Draft) {
        $country = @($run.CountrySeen | Where-Object { $_ } | Sort-Object -Unique | ForEach-Object { Get-CountryName $_ }) -join ', '
        $ui.SetupVpn.Text = if (!$facts.VpnUp) { 'Подключите AmneziaVPN' } elseif ($country) { "AmneziaVPN · $country" } else { 'AmneziaVPN подключен' }
    }
    Update-DnsWatch $now $changed
    $run.TickMs.Add($watch.Elapsed.TotalMilliseconds)
    # Перерыв до следующего такта считается без времени работы этого такта (netsh, проверки):
    # иначе медленный такт приняли бы за сон и закрыли сеть программам.
    $run.Apps.RuleTicks = [math]::Max([long]$run.Apps.RuleTicks, $watch.Elapsed.Ticks)
    if ($run.TickMs.Count -gt 20) { $run.TickMs.RemoveAt(0) }
}

$run.InstalledHash = Get-AppHash $PSScriptRoot
$run.SourceDir = if ($UpdateSource) { $UpdateSource }
    elseif (-not $Mock -and (Test-Path (Join-Path $PSScriptRoot 'source.txt'))) { (Get-Content (Join-Path $PSScriptRoot 'source.txt') -Encoding UTF8 | Select-Object -First 1).Trim() }
    else { '' }
# Без папки разработчика обновления приходят по воздуху; первая проверка – через минуту.
$run.OtaMode = -not $Mock -and -not $run.SourceDir -and [bool]$Config.UpdateRepo
$run.NextOta = (Get-Date).AddMinutes(1)
if ($configMigrated) { Save-Config }
Read-UpdateResult
if (-not $Config.KeepLog) { Remove-LogFiles }
Write-Heartbeat
Sync-Settings
Set-Tab 'Main'
$timer = New-Object System.Windows.Threading.DispatcherTimer
$timer.Interval = [TimeSpan]::FromSeconds(1)
$timer.add_Tick({
    try { $script:fwSnap = $null; $script:inTick = $true; Invoke-Tick }
    catch {
        $run.Apps.Error=$_.Exception.Message
        try { Close-AppNetwork "Сбой проверки. $($run.Apps.Error)" } catch { $run.Apps.Error=$_.Exception.Message }
        $script:fw = $null   # брандмауэр мог перезапуститься
        $message = $_.Exception.Message
        Write-ZaslonLog "Сбой проверки | $message"
        # Проверить не получилось – значит, нельзя и показывать «все в порядке».
        $facts.Problems = @("сбой проверки: $message")
        $facts.LockOk = $false
        $run.FactsReady = $true
        $run.NextFull = Get-Date
        if ($message -ne $run.LastError) {
            $run.LastError = $message
            Show-Note 'Ошибка Заслона' $message 'Error'
        }
        try { Update-Tray; Update-Ui } catch { }
    }
    finally { $script:inTick = $false; $script:fwSnap = $null }
})
$timer.Start()
if (!$Mock -and [IO.File]::Exists($setupMarker)) {
    Invoke-Safe { Show-Window; Start-Setup (New-ZaslonProfile $Config 'Auto') 'Первый запуск' }
}

if ($Mock -and -not $SelfTest) { Open-StandIn; Show-Window }

# --- автопроверка демо-режима: сценарии пользователя -----------------------------
if ($SelfTest) {
    $window.ShowActivated = $false
    $window.ShowInTaskbar = $false
    $window.Height = $TestHeight
    $window.Left = -6000
    $window.Top = 0
    $window.Show()
    $run.SmokeStep = 0
    $run.SmokeErrors = New-Object System.Collections.Generic.List[string]
    $run.Fit = @()
    $clickEvent = [System.Windows.Controls.Primitives.ButtonBase]::ClickEvent
    function Invoke-UiClick($Element) { $Element.RaiseEvent((New-Object System.Windows.RoutedEventArgs $clickEvent)) }
    function Get-DialogButton([string]$Text) { @($ui.OverlayButtons.Children | Where-Object { "$($_.Content)" -eq $Text })[0] }
    function Invoke-DialogButton([string]$Text) { Invoke-UiClick (Get-DialogButton $Text) }
    function Get-DialogOption([string]$Like) {
        @($ui.OverlayList.Children | Where-Object { $_ -is [System.Windows.Controls.Button] -and "$($_.Content.Children[0].Text)" -like $Like })[0]
    }
    function Test-DialogFits {
        $window.UpdateLayout()
        $top = $ui.OverlayButtons.TransformToAncestor($ui.Root).Transform((New-Object System.Windows.Point 0, 0)).Y
        $fits = $top -ge 0 -and ($top + $ui.OverlayButtons.ActualHeight) -le ($ui.Root.ActualHeight - 4)
        if (-not $fits) { Write-ZaslonLog "[автотест]   кнопки диалога за краем окна: $([int]$top)+$([int]$ui.OverlayButtons.ActualHeight) > $([int]$ui.Root.ActualHeight)" }
        $fits
    }
    function Test-Dialog([string]$Title) { $ui.Overlay.Visibility -eq 'Visible' -and $ui.OverlayTitle.Text -like $Title -and (Test-DialogFits) }
    function Get-DemoLockCount { @($demo.Rules | Where-Object { $_.Grouping -eq $LockGroup }).Count }
    # Обычная длительность такта: медиана последних пяти, разовая перестройка правил ее не сдвигает.
    # Порог 500 мс: прежний перебор исключений стоил секунды, а занятый компьютер дает до 300 мс.
    function Get-CountryCloseCount { @($run.Events | Where-Object { "$($_.Text)" -match 'Страна не подтверждена' }).Count }
    # Выдуманный репозиторий для проверки обновления по воздуху: та же раскладка, что на GitHub.
    function Start-DemoOta {
        $script:DemoRepo = Join-Path ([IO.Path]::GetTempPath()) "zaslon-ota-repo-$PID"
        $version = Join-Path $script:DemoRepo 'v99.0'
        $release = Join-Path $script:DemoRepo 'main\release'
        New-Item -ItemType Directory $version, $release -Force | Out-Null
        foreach ($name in $ReleaseFiles) { Copy-Item (Join-Path $PSScriptRoot $name) (Join-Path $version $name) }
        $text = [IO.File]::ReadAllText((Join-Path $version 'zaslon.ps1')) -replace "(?m)^\`$AppVersion = '[^']+'", "`$AppVersion = '99.0'"
        [IO.File]::WriteAllText((Join-Path $version 'zaslon.ps1'), $text, (New-Object System.Text.UTF8Encoding $true))
        $rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider 2048
        $bytes = [Text.Encoding]::UTF8.GetBytes((New-ReleaseManifest $version '99.0'))
        [IO.File]::WriteAllBytes((Join-Path $release 'manifest.json'), $bytes)
        Set-Content (Join-Path $release 'manifest.sig') (New-ReleaseSignature $bytes $rsa.ToXmlString($true)) -Encoding ascii
        $script:TestReleaseKey = $rsa.ToXmlString($false)
        $Config.UpdateRepo = 'file:///' + ($script:DemoRepo -replace '\\', '/')
        $run.OtaMode = $true
        Start-OtaCheck -Manual
    }
    function Get-TickMedian { $last = @($run.TickMs | Select-Object -Last 5 | Sort-Object); $last[[int][math]::Floor($last.Count / 2)] }
    function Test-DemoBlocked([string]$Ip, [string]$Group = $LockGroup) {
        $rules = @($demo.Rules | Where-Object { $_.Grouping -eq $Group -and $_.Protocol -eq 256 })
        if (-not $rules.Count) { return $false }
        $n = ConvertTo-IpNumber $Ip
        foreach ($range in (($rules | ForEach-Object { $_.RemoteAddresses }) -join ',' -split ',')) {
            if ($range -match ':') { continue }
            $a, $b = $range -split '-'
            if ($n -ge (ConvertTo-IpNumber $a) -and $n -le (ConvertTo-IpNumber $b)) { return $true }
        }
        $false
    }
    function Test-DemoCountryOn { @($demo.Rules | Where-Object { $_.Grouping -eq $CountryGroup -and $_.Enabled }).Count -gt 0 }
    function Save-Shot([string]$Name, $Root = $ui.Root) {
        if (-not $ShotDir) { return }
        $run.EventsChanged = $true
        Update-Ui
        $window.UpdateLayout()
        $root = $Root
        $bitmap = New-Object System.Windows.Media.Imaging.RenderTargetBitmap ([int]$root.ActualWidth + 28), ([int]$root.ActualHeight + 28), 96, 96, ([System.Windows.Media.PixelFormats]::Pbgra32)
        $bitmap.Render($root)
        $encoder = New-Object System.Windows.Media.Imaging.PngBitmapEncoder
        $encoder.Frames.Add([System.Windows.Media.Imaging.BitmapFrame]::Create($bitmap))
        $stream = [System.IO.File]::Create((Join-Path $ShotDir "$Name.png"))
        try { $encoder.Save($stream) } finally { $stream.Dispose() }
        # Помещается ли видимая вкладка в окно без прокрутки.
        $page = $ui["Page$($run.Tab)"]
        $run.Fit += "{0}: {1}" -f $Name, $(if ($page.ExtentHeight -le $page.ViewportHeight + 1) { 'без прокрутки' } else { "прокрутка (+$([int]($page.ExtentHeight - $page.ViewportHeight)) px)" })
    }
    $demo.VpnUp = $false   # первый запуск: сервер еще не известен
    $steps = @(
        # 1. первый запуск
        @{ Expect = 'NeedVpn'; Check = { "$($ui.HeroPrimary.Content)" -eq 'Открыть Amnezia' -and $ui.SetupCard.Visibility -eq 'Visible' -and $ui.ChecksPanel.Visibility -eq 'Collapsed' }
            Shot = '00-first-run'; Do = { $demo.VpnUp = $true } }
        # 2. обычная работа
        @{ Expect = 'Protected'; Check = { (Get-DemoLockCount) -eq 4 -and $ui.HeroActions.Visibility -eq 'Collapsed' -and
                @($demo.Rules | Where-Object { $_.Direction -eq 1 }).Count -eq 1 -and ((@($demo.Rules)[0].RemoteAddresses) -like '*64:ff9b::/96*') }; Shot = '01-protected'; Do = { [void]$launchGuard.Killed.Add('ChatGPT'); $demo.WifiUp = $false } }
        # 2а. пропал свет: Wi-Fi нет, а значок VPN еще горит – связи нет, программы закрыты
        @{ Expect = 'Closed'; Check = { $ui.HeroTitle.Text -eq 'Нет интернета' -and ($run.Notes -match 'Нет интернета\. Закрыл бы') -and $facts.VpnUp }
            Shot = '01b-no-internet'; Do = { $demo.WifiUp = $true } }
        @{ Expect = 'Protected'; Check = { $facts.Online }; Do = { $demo.TunnelDead = $true } }
        # 2б. туннель есть, но через него ничего не проходит
        @{ Expect = 'Closed'; Check = { $ui.HeroTitle.Text -eq 'VPN не отвечает' -and ($run.Notes -match 'VPN не отвечает\. Закрыл бы') }
            Shot = '01c-vpn-silent'; Do = { $demo.TunnelDead = $false } }
        @{ Expect = 'Protected'; Do = { $demo.VpnUp = $false } }
        # 3. VPN оборвался: серая зона, программы закрыты, подсказка открыть Amnezia
        @{ Expect = 'Closed'; Check = { ($run.Notes -match 'VPN отключен\. Закрыл бы') -and $run.LeakProof -eq 'Proven' -and "$($ui.HeroPrimary.Content)" -eq 'Открыть Amnezia' -and
                $launchGuard.Block -and @($launchGuard.Names) -contains 'ChatGPT' -and $run.Day.Drops -ge 1 }
            Shot = '02-wait-vpn'; Do = { Invoke-UiClick $ui.HeroPrimary } }
        @{ Expect = 'Closed'; Check = { $run.Notes -match 'открыл бы Amnezia' }; Do = { Invoke-UiClick $ui.HeroSecondary } }
        # 4. «Работать без VPN» спрашивает подтверждение; отмена ничего не меняет
        @{ Expect = 'Closed'; Check = { Test-Dialog 'Работать без VPN*' }; Shot = '03-dialog-novpn'; Do = { Invoke-DialogButton 'Отмена' } }
        @{ Expect = 'Closed'; Check = { $ui.Overlay.Visibility -eq 'Collapsed' -and $run.Mode -eq 'Protect' }; Do = { $demo.VpnUp = $true } }
        # 5. самовосстановление
        @{ Expect = 'Protected'; Check = { $run.LeakProof -eq 'Masked' }; Do = { $demo.Rules = @($demo.Rules | Select-Object -Skip 1) } }
        @{ Expect = 'Protected'; Check = { (Get-DemoLockCount) -eq 4 -and ($run.Notes -match 'восстановлены') }
            Do = { $demo.FirewallOn = $false } }
        @{ Expect = 'Protected'; Check = { $demo.FirewallOn }; Do = { $demo.OtherCountry = 'RU' } }
        # 5а. Claude видит Казахстан, но независимые сервисы – другую страну: тоже чужая
        @{ Expect = 'Foreign'; Check = { (($run.ForeignBy -join ',') -match 'ipinfo') -and (Test-DemoCountryOn) }; Shot = '03b-foreign-sources'
            Do = { $demo.OtherCountry = 'KZ'; Invoke-UiClick $ui.HeroPrimary } }
        @{ Expect = 'Protected'; Check = { -not (Test-DemoCountryOn) }; Do = { $demo.Country = 'DE' } }
        # 6. поездка: чужая страна, разрешить ее одной кнопкой с подтверждением
        @{ Expect = 'Foreign'; Check = { (Test-DemoCountryOn) -and "$($ui.HeroSecondary.Content)" -like 'Разрешить*' -and
                $(Update-Flyout; "$($fly.FlySecondary.Content)" -like 'Разрешить*' -and $fly.FlySecondary.Visibility -eq 'Visible') }; Shot = '04-foreign'; Do = { Invoke-UiClick $ui.HeroSecondary } }
        @{ Expect = 'Foreign'; Check = { Test-Dialog 'Разрешить*' }; Shot = '05-dialog-allow'; Do = { Invoke-UiClick $run.DialogPrimary } }
        @{ Expect = 'Protected'; Check = { (@($Config.AllowedCountries) -join ',') -eq 'KZ,DE' -and -not (Test-DemoCountryOn) }
            Do = { $demo.Country = 'KZ'; Set-Tab 'Settings'; Invoke-UiClick $run.ChipButtons['country:DE'] } }
        # 7. настройки: страны и программы выбираются из списка
        @{ Expect = 'Protected'; Check = { (@($Config.AllowedCountries) -join ',') -eq 'KZ' -and -not $run.ChipButtons['country:KZ'].IsEnabled }
            Shot = '06-settings'; Do = { Invoke-UiClick $ui.AddCountry; $ui.OverlayFilter.Text = 'арм' } }
        @{ Expect = 'Protected'; Check = { (Test-Dialog 'Добавить страну') -and (Get-DialogOption 'Армения') }; Shot = '07-pick-country'; Do = { Invoke-UiClick (Get-DialogOption 'Армения') } }
        @{ Expect = 'Protected'; Check = { (@($Config.AllowedCountries) -join ',') -eq 'KZ,AM' }
            Do = { Invoke-UiClick $run.ChipButtons['country:AM']; Invoke-UiClick $ui.AddApp; $ui.OverlayFilter.Text = 'notepad' } }
        @{ Expect = 'Protected'; Check = { (@($Config.AllowedCountries) -join ',') -eq 'KZ' -and (Test-Dialog 'Добавить программу') -and (Get-DialogOption '*notepad*') }
            Shot = '08-pick-app'; Do = { Invoke-UiClick (Get-DialogOption '*notepad*') } }
        @{ Expect = 'Protected'; Check = { @($Config.CloseApps) -contains 'notepad' }; Do = { Invoke-UiClick $ui.AddApp; $ui.OverlayFilter.Text = 'gpt' } }
        # часть имени уже добавленной программы не превращается в новую запись «gpt»
        @{ Expect = 'Protected'; Check = { -not (Get-DialogOption '*') -and "$($ui.OverlayList.Children[0].Text)" -eq 'Уже в списке: ChatGPT' }
            Shot = '08b-search-taken'; Do = { $ui.OverlayFilter.Text = 'телеграм' } }
        @{ Expect = 'Protected'; Check = { (Get-DialogOption 'Telegram') -and @($ui.OverlayList.Children).Count -eq 1 }; Do = { $ui.OverlayFilter.Text = 'кодекс' } }
        @{ Expect = 'Protected'; Check = { "$($ui.OverlayList.Children[0].Text)" -eq 'Уже в списке: Codex' }
            Do = { $ui.OverlayFilter.Text = 'nosuchapp' } }
        @{ Expect = 'Protected'; Check = { (Get-DialogOption 'Все равно добавить*nosuchapp*') -and (Test-DialogFits) }; Shot = '08c-search-none'; Do = { $ui.OverlayFilter.Text = 'explorer' } }
        # системные процессы добавить нельзя, иначе пострадает Windows или сам Заслон
        @{ Expect = 'Protected'; Check = { -not (Get-DialogOption '*explorer*') -and -not (Get-DialogOption '*powershell*') }
            Do = { Hide-Dialog; Add-CloseApp 'powershell'; Invoke-UiClick $run.ChipButtons['app:notepad'] } }
        @{ Expect = 'Protected'; Check = { @($Config.CloseApps) -notcontains 'notepad' -and @($Config.CloseApps) -notcontains 'powershell' -and @($Config.CloseApps) -contains 'ChatGPT' }; Do = { Set-Tab 'Main'; $demo.Modem = $true } }
        # 8. поломка
        @{ Expect = 'Broken'; Check = { "$($ui.HeroPrimary.Content)" -eq 'Проверить снова' -and $ui.HeroText.Text -like '*Отключите*' -and
                $ui.GuardTitle.Text -eq 'Правила на месте, но есть обход' }; Shot = '09-broken'; Do = { $demo.Modem = $false; $demo.Leak = $true; $run.LeakDue = Get-Date } }
        @{ Expect = 'Broken'; Check = { $run.LeakFound.Count -gt 0 }; Do = { $demo.Leak = $false; Invoke-UiClick $ui.LeakCheck } }
        # 9. пауза с выбором времени и продлением
        # 8а. исключения Amnezia: одно решение на все; пока решения нет – закрыты
        @{ Expect = 'Protected'; Do = { $demo.SplitRoutes = @('198.18.5.10', '198.18.5.11', '198.18.6.0/24') } }
        @{ Expect = 'Protected'; Check = { @($run.PendingBypass).Count -eq 3 -and $ui.WarnCard.Visibility -eq 'Visible' -and (Test-DemoBlocked '198.18.5.10') -and (Test-DemoBlocked '198.18.6.7') }
            Shot = '09b-bypass-pending'; Do = { Invoke-UiClick $ui.WarnPrimary } }
        @{ Expect = 'Protected'; Check = { Test-Dialog 'Пропускать исключения*' }; Shot = '09c-bypass-dialog'; Do = { Invoke-UiClick $run.DialogPrimary } }
        # пропускаются: мимо VPN – только они, а при чужой стране закрыты и они
        @{ Expect = 'Protected'; Check = { @($run.ActiveBypass).Count -eq 3 -and $Config.ExclusionsPolicy -eq 'allow' -and -not (Test-DemoBlocked '198.18.5.10') -and
                -not (Test-DemoBlocked '198.18.6.7') -and (Test-DemoBlocked '198.18.7.1') -and (Test-DemoBlocked '198.18.5.10' $CountryGroup) -and
                $ui.HeroText.Text -like '*исключения*' -and $ui.WarnCard.Visibility -eq 'Collapsed' }
            Shot = '09d-bypass-allowed'; Do = { $demo.SplitRoutes = @('198.18.5.10', '198.18.6.0/24') } }
        # Amnezia убрала сайт из исключений – Заслон снова его закрывает
        @{ Expect = 'Protected'; Check = { @($run.ActiveBypass).Count -eq 2 -and (Test-DemoBlocked '198.18.5.11') }
            Do = { $demo.SplitRoutes = @('198.18.5.10', '198.18.6.0/24', '160.79.104.10') } }
        # адрес Claude в исключениях – предупреждение
        @{ Expect = 'Protected'; Check = { @($run.ActiveBypass) -contains '160.79.104.10' -and ((@($run.Warnings) -join ';') -match 'Claude ид.т мимо VPN') }
            Do = { $demo.SplitRoutes = Get-DemoManyRoutes } }
        # 8а'. нагрузка: тысяча исключений – окно не тормозит
        @{ Expect = 'Protected'; Do = { } }
        @{ Expect = 'Protected'; Check = { @($run.ActiveBypass).Count -eq 1000 -and @($demo.Rules | Where-Object { $_.Name -like 'Zaslon Lock addresses*' }).Count -gt 1 -and
                -not (Test-DemoBlocked (Get-DemoManyRoutes)[500]) -and (Test-DemoBlocked '198.18.5.10') -and
                ((Get-TickMedian) -lt 500) }
            Shot = '09e-bypass-1000'; Do = { Write-ZaslonLog ("[автотест]   при 1000 исключениях: обычный такт {0:N0} мс (медиана), разовая перестройка правил до {1:N0} мс" -f
                    (Get-TickMedian), ($run.TickMs | Measure-Object -Maximum).Maximum)
                Set-Tab 'Settings'; $ui.SetTrustBypass.IsChecked = $false; Invoke-UiClick $ui.SetTrustBypass } }
        # «не пропускать»: все тысяча снова закрыты, вопроса больше нет
        @{ Expect = 'Protected'; Check = { $Config.ExclusionsPolicy -eq 'block' -and @($run.ActiveBypass).Count -eq 0 -and (Test-DemoBlocked (Get-DemoManyRoutes)[500]) -and
                @($run.PendingBypass).Count -eq 1000 -and $ui.BypassSummary.Text -like '*1000*' }
            Shot = '09f-settings-bypass'; Do = { Set-Tab 'Main' } }
        @{ Expect = 'Protected'; Check = { $ui.WarnCard.Visibility -eq 'Collapsed' -and ((Get-TickMedian) -lt 500) }
            Do = { $demo.Servers = @('198.51.100.77'); $demo.SplitRoutes = @('198.18.5.10', '198.18.5.11') } }
        # сервер сменился вместе с исключениями при «не пропускать»: ничего не открывается
        @{ Expect = 'Protected'; Check = { $run.AmbiguousRoutes -and @($run.ActiveBypass).Count -eq 0 -and (Test-DemoBlocked '198.18.5.10') -and
                ((@($run.Warnings) -join ';') -match 'ничего не открываю') }
            Do = { Set-ExclusionsPolicy 'ask' } }
        # то же при «спрашивать»: без ответа ничего не открывается, и окно не говорит обратного
        @{ Expect = 'Protected'; Check = { $run.AmbiguousRoutes -and @($run.ActiveBypass).Count -eq 0 -and (Test-DemoBlocked '198.18.5.10') -and
                ((@($run.Warnings) -join ';') -match 'ничего не открываю') -and $ui.WarnText.Text -like '*закрыты*' }
            Do = { $demo.Servers = @('203.0.113.7'); Set-ExclusionsPolicy 'allow'; $demo.SplitRoutes = @('1.0.0.0/16', '8.8.0.0/16', '9.9.0.0/16', '208.67.0.0/16') } }
        # все адреса для проверки связи в исключениях: связь не считается потерянной
        @{ Expect = 'Protected'; Do = { } }
        @{ Expect = 'Protected'; Check = { $facts.Online -and $run.NoProbeTargets -and ((@($run.Warnings) -join ';') -match 'адреса для проверки') }
            Do = { $demo.SplitRoutes = @(); $demo.Proxy = '192.168.0.20:3128'; $run.NextProxy = Get-Date } }
        # 8б. прокси в домашней сети – дыра
        @{ Expect = 'Broken'; Check = { (@($facts.Problems) -join ';') -match 'прокси' -and @($run.ActiveBypass).Count -eq 0 -and
                $ui.GuardTitle.Text -eq 'Правила на месте, но есть обход' -and $ui.HeroText.Text -like '*Выключите прокси*' }; Shot = '09g-proxy'
            Do = { $demo.Proxy = ''; $demo.AutoProxy = '10.0.0.5:3128'; $run.NextProxy = Get-Date } }
        # 8б2. прокси раздает сама сеть (автоопределение, гостиничный Wi-Fi) – та же дыра
        @{ Expect = 'Broken'; Check = { (@($facts.Problems) -join ';') -match 'раздает прокси \(10\.0\.0\.5\)' }
            Do = { $demo.AutoProxy = ''; $run.NextProxy = Get-Date } }
        # 8д. сон: после перерыва в тактах 30 секунд на подтверждение страны отсчитываются заново,
        # программы сразу не закрываются (раньше отсчет шел от подтверждения многочасовой давности)
        # В демо страна подтверждается мгновенно, а настоящий сервер отвечает через секунды: на время сценария
        # серверы молчат, иначе старый отсчет не успел бы сработать и ошибку было бы не видно.
        @{ Expect = 'Protected'; Do = { $script:CountryCloses = Get-CountryCloseCount; $demo.CountryQuiet = $true
                $run.LastTick = (Get-Date).AddMinutes(-30); $run.CountrySince = (Get-Date).AddHours(-3) } }
        @{ Expect = 'Protected'; Check = { -not $facts.CountryHold -and (Get-CountryCloseCount) -eq $script:CountryCloses }
            Do = { $demo.CountryQuiet = $false; $counter.Failures = 0; $run.NextCountry = Get-Date; $Config.CloseAppsOnVpnDrop = $false; $demo.WifiUp = $false } }
        # 8е. нет связи дольше 30 секунд, закрытие по обрыву выключено: по стране программы тоже не закрываются
        @{ Expect = 'Closed'; Do = { $run.CountrySince = (Get-Date).AddSeconds(-40) } }
        @{ Expect = 'Closed'; Check = { -not $facts.CountryHold -and (Get-CountryCloseCount) -eq $script:CountryCloses }
            Do = { $Config.CloseAppsOnVpnDrop = $true; $demo.WifiUp = $true } }
        @{ Expect = 'Protected'; Do = { $run.NextCountry = Get-Date } }
        @{ Expect = 'Protected'; Do = { } }
        # 8г. панель у часов повторяет главную и открывает Claude той же кнопкой
        @{ Expect = 'Protected'; Do = { Show-Flyout } }
        @{ Expect = 'Protected'; Check = { $flyout.IsVisible -and $fly.FlyTitle.Text -eq $ui.HeroTitle.Text -and $fly.FlyCountry.Text -eq $ui.CountryTitle.Text -and
                $fly.FlyProtect.FontWeight -eq 'SemiBold' }
            Do = { Save-Shot 'flyout' $fly.FlyRoot; $flyout.Hide() } }
        # 8в. Claude закрыт, а связь в порядке – кнопка «Открыть Claude»
        @{ Expect = 'Protected'; Do = { $demo.ClaudeRunning = $false } }
        @{ Expect = 'Protected'; Check = { "$($ui.HeroPrimary.Content)" -eq 'Открыть Claude' }; Shot = '09h-open-claude'; Do = { Invoke-UiClick $ui.HeroPrimary } }
        @{ Expect = 'Protected'; Check = { ($run.Notes -match 'открыл бы Claude') -and $ui.HeroActions.Visibility -eq 'Collapsed' }; Do = { Invoke-UiClick $ui.ModePause } }
        @{ Expect = 'Protected'; Check = { Test-Dialog 'Пауза*' }; Shot = '10-dialog-pause'; Do = { Invoke-DialogButton '1 час' } }
        @{ Expect = 'Paused'; Check = { ($run.PauseUntil - (Get-Date)).TotalMinutes -gt 55 -and $run.SavedState.Mode -eq 'Paused' -and $demo.Rules.Count -eq 0 }
            Shot = '11-paused'; Do = { Invoke-UiClick $ui.HeroSecondary } }
        @{ Expect = 'Paused'; Check = { ($run.PauseUntil - (Get-Date)).TotalMinutes -gt 70 }; Do = { $run.PauseUntil = (Get-Date).AddSeconds(-1) } }
        # 10. без VPN: с подтверждением, сам не выключается, страна проверяется
        @{ Expect = 'Protected'; Check = { $run.Mode -eq 'Protect' -and $demo.Rules.Count -eq 5 }; Do = { Invoke-UiClick $ui.ModeOff; Invoke-DialogButton 'Работать без VPN' } }
        @{ Expect = 'Paused'; Check = { $run.Mode -eq 'NoVpn' -and $run.SavedState.Mode -eq 'NoVpn' -and $demo.Rules.Count -eq 0 }
            Shot = '12-novpn'; Do = { $run.PauseUntil = (Get-Date).AddSeconds(-1); $demo.VpnUp = $false; $demo.WifiUp = $false } }
        # без VPN, но и без интернета: программы тоже закрываются
        @{ Expect = 'Paused'; Check = { $run.Mode -eq 'NoVpn' -and -not $facts.Online -and ($run.Notes -match 'Нет интернета\. Закрыл бы') }
            Do = { $demo.WifiUp = $true } }
        @{ Expect = 'Paused'; Check = { $run.Mode -eq 'NoVpn' -and $facts.Online }; Do = { $demo.Country = 'DE' } }
        @{ Expect = 'Foreign'; Check = { $run.Mode -eq 'NoVpn' -and (Test-DemoCountryOn) }; Do = { $demo.Country = 'KZ'; Invoke-UiClick $ui.HeroPrimary } }
        # 11. включить защиту без VPN: предупреждение, что интернет закроется
        @{ Expect = 'Paused'; Check = { -not (Test-DemoCountryOn) }; Do = { Invoke-UiClick $ui.ModeProtect } }
        @{ Expect = 'Paused'; Check = { Test-Dialog 'Включить защиту*' }; Shot = '13-dialog-protect'; Do = { Invoke-DialogButton 'Включить' } }
        @{ Expect = 'Closed'; Check = { $run.Mode -eq 'Protect' -and $demo.Rules.Count -eq 5 -and $run.SavedState.Mode -eq 'Protect' }
            Do = { $demo.VpnUp = $true; $run.Update = Get-DemoUpdate } }
        # 12. обновление: карточка и подтверждение
        @{ Expect = 'Protected'; Check = { $ui.UpdateCard.Visibility -eq 'Visible' }; Shot = '14-update'; Do = { Invoke-UiClick $ui.UpdateButton } }
        @{ Expect = 'Protected'; Check = { (Test-Dialog 'Обновить*') -and $ui.OverlayText.Text -like '*•*' }; Shot = '14b-update-notes'; Do = { Invoke-DialogButton 'Позже'; $run.Update = $null; Start-DemoOta } }
        # 12в. обновление по воздуху: подписанная версия из «репозитория» скачивается, проверяется и предлагается
        @{ Expect = 'Protected'; Do = { } }
        @{ Expect = 'Protected'; Check = { $run.Update.Version -eq '99.0' -and $run.Update.Source -like '*zaslon-ota-demo*' -and $ui.UpdateCard.Visibility -eq 'Visible' -and
                $run.OtaResult -match 'проверены' }
            Do = { Add-Content (Join-Path $script:DemoRepo 'v99.0\CHANGELOG.md') 'подмена'; Start-OtaCheck -Manual } }
        # подмененный файл: подпись описания цела, но контрольная сумма не сошлась – обновление отклонено
        @{ Expect = 'Protected'; Do = { } }
        @{ Expect = 'Protected'; Check = { ($run.Notes -match 'Обновление отклонено') -and $run.OtaResult -match 'CHANGELOG\.md' -and
                $run.Update.Version -eq '99.0' -and @(Get-ReleaseMismatch $run.Update.Source $run.OtaManifest).Count -eq 0 }
            Do = { $script:TestReleaseKey = (New-Object System.Security.Cryptography.RSACryptoServiceProvider 2048).ToXmlString($false); Start-OtaCheck -Manual } }
        # чужой ключ: подпись не сходится
        @{ Expect = 'Protected'; Do = { } }
        @{ Expect = 'Protected'; Check = { $run.OtaResult -match 'подпись' -and @(Get-ReleaseMismatch $run.Update.Source $run.OtaManifest).Count -eq 0 }
            Do = { Add-Content (Join-Path $run.Update.Source 'CHANGELOG.md') 'подмена после проверки'; Start-Update } }
        # файл изменили уже после проверки: перед установкой суммы сверяются снова
        @{ Expect = 'Protected'; Check = { -not $run.Update -and ($run.Notes -match 'изменились после проверки') }
            Do = { $run.OtaMode = $false; $Config.UpdateRepo = ''; $script:TestReleaseKey = $null; Remove-Item $script:DemoRepo -Recurse -Force; Invoke-UiClick $ui.TabLog } }
        # 13. журнал
        @{ Expect = 'Protected'; Check = { -not $Config.KeepLog -and $ui.OpenLogButton.Visibility -eq 'Collapsed' }
            Do = { Invoke-UiClick $ui.MoreToggle; $ui.SetKeepLog.IsChecked = $true; Invoke-UiClick $ui.SetKeepLog } }
        @{ Expect = 'Protected'; Check = { $Config.KeepLog -and $ui.MoreSettings.Visibility -eq 'Visible' -and $ui.SetupCard.Visibility -eq 'Collapsed' }
            Shot = '15a-settings-more'; Do = { $ui.SetKeepLog.IsChecked = $false; Invoke-UiClick $ui.SetKeepLog } }
        @{ Expect = 'Protected'; Check = { -not $Config.KeepLog -and ($run.Notes -match 'Журнал удален') }; Do = { Invoke-UiClick $ui.TabLog } }
        @{ Expect = 'Protected'; Check = { $ui.PageLog.Visibility -eq 'Visible' -and $ui.EventList.Children.Count -gt 5 -and -not $launchGuard.Block -and
                $run.Day.Launches -eq 1 -and $run.Day.LeakChecks -gt 0 -and $ui.DaySummary.Children.Count -eq 4 }; Shot = '15-log'
            Do = { Invoke-UiClick $ui.ClearEventsButton } }
        @{ Expect = 'Protected'; Check = { $run.Events.Count -eq 0 -and $ui.EventList.Children.Count -eq 1 }
            Do = { Invoke-UiClick $ui.TabMain; Invoke-UiClick $ui.TravelButton } }
        # 15. режим поездки: Claude закрыт и отрезан на всех подключениях
        @{ Expect = 'Protected'; Check = { Test-Dialog 'Включить режим поездки*' }; Shot = '17-dialog-travel'; Do = { Invoke-UiClick $run.DialogPrimary } }
        @{ Expect = 'Protected'; Check = { $run.Travel -and @(Get-TravelRules).Count -eq 1 -and (@(Get-TravelRules)[0].RemoteAddresses -like '*160.79.104.0/21*') -and
                @(Get-TravelRules)[0].InterfaceTypes -eq 'All' -and $run.SavedState.Travel -and ($run.Notes -match 'Режим поездки\. Закрыл бы') -and
                $ui.TravelBadge.Visibility -eq 'Visible' -and $ui.TravelTitle.Text -eq 'Claude заблокирован' -and $demo.HostsBlocked -and $launchGuard.Block }
            Shot = '18-travel'; Do = { $demo.ClaudeRunning = $false; $demo.Rules = @($demo.Rules | Where-Object { $_.Grouping -ne $TravelGroup }) } }
        # правило удалили – восстановлено; «Открыть Claude» в поездке нет; блокировка подтверждена
        @{ Expect = 'Protected'; Check = { @(Get-TravelRules).Count -eq 1 -and ($run.Notes -match 'Блокировка Claude восстановлена') -and
                "$($ui.HeroPrimary.Content)" -ne 'Открыть Claude' -and $run.TravelProof -eq 'Proven' -and (Get-DemoLockCount) -eq 4 }
            Do = { $demo.Country = 'RU'; $demo.OtherCountry = 'RU' } }
        # в поездке страна не закрывает интернет
        @{ Expect = 'Protected'; Check = { -not $facts.Foreign -and -not (Test-DemoCountryOn) -and $ui.CountryTitle.Text -like '*Россия*' }
            Shot = '19-travel-russia'; Do = { Invoke-UiClick $ui.ModePause } }
        @{ Expect = 'Protected'; Check = { (Test-Dialog 'Пауза*') -and (Get-DialogButton '5 минут – войти в Wi-Fi гостиницы') -and
                ($ui.OverlayText.Text -like '*вкладке DNS*') -eq [bool]$demo.DnsOn }; Do = { Invoke-DialogButton '5 минут – войти в Wi-Fi гостиницы' } }
        # пауза не снимает блокировку Claude
        @{ Expect = 'Paused'; Check = { @(Get-TravelRules).Count -eq 1 -and ($run.PauseUntil - (Get-Date)).TotalMinutes -le 5 -and -not $facts.Foreign -and $demo.Rules.Count -eq 1 }
            Do = { Set-Mode 'Protect'; $demo.TravelLeak = $true } }
        # соединение с Claude вдруг прошло – тревога
        @{ Expect = 'Broken'; Check = { (@($facts.Problems) -join ';') -match 'Claude доступен' }; Shot = '20-travel-leak'; Do = { $demo.TravelLeak = $false; Invoke-UiClick $ui.TravelButton } }
        @{ Expect = 'Protected'; Check = { Test-Dialog 'Выключить режим поездки*' }; Do = { Invoke-UiClick $run.DialogPrimary } }
        # поездка выключена, а страна – Россия: интернет закрыт, как и положено
        @{ Expect = 'Foreign'; Check = { -not $run.Travel -and -not $demo.HostsBlocked -and @(Get-TravelRules).Count -eq 0 -and -not $run.SavedState.Travel -and $ui.TravelBadge.Visibility -eq 'Collapsed' }
            Do = { $demo.Country = 'KZ'; $demo.OtherCountry = 'KZ'; Invoke-UiClick $ui.HeroPrimary } }
        @{ Expect = 'Protected'; Do = { $demo.TunnelDead = $true; $run.ForceRelock = $true } }
        @{ Expect = 'Closed'; Check = { $facts.LockOk -and (Get-DemoLockCount) -eq 4 }
            Do = { $demo.TunnelDead = $false } }
        @{ Expect = 'Protected'; Do = { $demo.Country = ''; $run.CountryOkAt = $run.CountrySince = (Get-Date).AddSeconds(-31) } }
        @{ Expect = 'CountryHold'; Check = { $launchGuard.Block -and $launchGuard.Names -contains 'codex' -and $facts.LockOk }
            Do = { $demo.Country = 'KZ' } }
        @{ Expect = 'Protected'; Check = { !$launchGuard.Block -and $demo.Rules.Count -eq 5 }; Do = { Invoke-UiClick $ui.TabDns } }
        @{ Expect = 'Protected'; Check = { $ui.PageDns.IsVisible -and $ui.DnsApply.IsEnabled -and !$ui.DnsUndo.IsEnabled }; Shot='21-dns'; Do={ Invoke-UiClick $ui.DnsApply } }
        @{ Expect = 'Protected'; Check = { Test-Dialog 'Настроить защищенный DNS?' }; Do={ Invoke-DialogButton 'Настроить DNS'; Invoke-UiClick $ui.DnsCheck } }
        @{ Expect = 'Protected'; Check = { $ui.DnsUndo.IsEnabled -and !$ui.DnsApply.IsEnabled -and $ui.DnsServer1.Text -eq 'Доступен' }; Shot='22-dns-ok'; Do={ Invoke-UiClick $ui.DnsAuto } }
        @{ Expect = 'Protected'; Check = { Test-Dialog 'Включить автовосстановление?' }; Do={ Invoke-DialogButton 'Включить' } }
        @{ Expect = 'Protected'; Check = { $run.DnsAuto -and $ui.DnsAuto.IsChecked }; Shot='24-auto'; Do={ Invoke-UiClick $ui.DnsUndo } }
        @{ Expect = 'Protected'; Check = { Test-Dialog 'Вернуть прежние настройки?' }; Shot='23-dns-undo'; Do={ Invoke-DialogButton 'Отмена'; Invoke-UiClick $ui.DnsUndo; Invoke-DialogButton 'Вернуть настройки' } }
        @{ Expect = 'Protected'; Check = { $ui.DnsApply.IsEnabled -and !$ui.DnsUndo.IsEnabled -and !$demo.DnsOn -and !$run.DnsAuto }; Do={ Invoke-UiClick $ui.TabSite; $ui.SiteInput.Text='example.com'; Invoke-UiClick $ui.SiteCheck } }
        @{ Expect = 'Protected'; Check = { $ui.PageSite.IsVisible -and $ui.SiteStep4.Text -eq 'HTTP 200' }; Shot='25-site'; Do={ Invoke-UiClick $ui.TabSettings; $ui.PageSettings.ScrollToTop() } }
        @{ Expect = 'Protected'; Check = { $ui.SetupStart.IsVisible }; Shot='26-profile'; Do={ Invoke-UiClick $ui.SetupStart } }
        @{ Expect = 'Protected'; Check = { $run.SetupStep -eq 1 -and $ui.SetupPane.IsVisible }; Shot='27-first'; Do={ $ui.SetupCountries.Text=''; Invoke-UiClick $ui.SetupNext } }
        @{ Expect = 'Protected'; Check = { $run.SetupStep -eq 1 -and $ui.SetupError.Text }; Do={ $ui.SetupCountries.Text='KZ, RU'; Invoke-UiClick $ui.SetupNext } }
        @{ Expect = 'Protected'; Check = { $run.SetupStep -eq 2 }; Shot='28-rules'; Do={ $ui.SetupDelay.Text='8'; Invoke-UiClick $ui.SetupNext } }
        @{ Expect = 'Protected'; Check = { $run.SetupStep -eq 3 -and $ui.SetupSummary.Text -match 'KZ, RU' }; Shot='29-review'; Do={ Invoke-UiClick $ui.SetupBack; Invoke-UiClick $ui.SetupCancel } }
        @{ Expect = 'Protected'; Check = { !$run.Draft -and $Config.CloseAppsDelaySeconds -ne 8 }; Do={ $profile = New-ZaslonProfile $Config; $profile.CloseAppsDelaySeconds=8; Start-Setup $profile 'Импорт' 3 } }
        @{ Expect = 'Protected'; Check = { $run.SetupStep -eq 3 -and $Config.CloseAppsDelaySeconds -ne 8 }; Do={ Invoke-UiClick $ui.SetupNext } }
        @{ Expect = 'Protected'; Check = { !$run.Draft -and $Config.CloseAppsDelaySeconds -eq 8 }; Do={ Stop-App } }
    )
    $smoke = New-Object System.Windows.Threading.DispatcherTimer
    $smoke.Interval = [TimeSpan]::FromMilliseconds(2200)
    $smoke.add_Tick({
        try {
            $i = $run.SmokeStep
            $run.SmokeStep++
            $step = $steps[$i]
            $state = Get-ShieldState $facts
            $ok = $state -eq $step.Expect -and (-not $step.Check -or [bool](& $step.Check))
            Write-ZaslonLog ("[автотест] шаг {0}: щит {1}, ожидалось {2} -> {3}" -f ($i + 1), $state, $step.Expect, $(if ($ok) { 'OK' } else { 'ОШИБКА' }))
            if (-not $ok) {
                $run.SmokeErrors.Add("шаг $($i + 1)")
                Write-ZaslonLog ("[автотест]   проверка: {0}" -f "$($step.Check)".Trim().Substring(0, [math]::Min(140, "$($step.Check)".Trim().Length)))
                Write-ZaslonLog ("[автотест]   такты, мс: {0}" -f (($run.TickMs | ForEach-Object { [int]$_ }) -join ' '))
                Write-ZaslonLog ("[автотест]   режим {0}, правил {1}, LockOk {2}, проблемы: {3}; кнопка: {4}; вкладка {5}; диалог {6}; страны {7}; программы {8}" -f
                    $run.Mode, $demo.Rules.Count, $facts.LockOk, (@($facts.Problems) -join '; '), $ui.HeroPrimary.Content, $run.Tab,
                    $ui.Overlay.Visibility, (@($Config.AllowedCountries) -join ','), (@($Config.CloseApps) -join ','))
            }
            if ($step.Shot) { Save-Shot $step.Shot }
            & $step.Do
        }
        catch {
            $run.SmokeErrors.Add("шаг $($run.SmokeStep): $($_.Exception.Message)")
            Stop-App
        }
    })
    $smoke.Start()
}

try {
    [System.Windows.Threading.Dispatcher]::Run()
}
finally {
    $timer.Stop()
    if ($run.DnsJob) { try { $null = $run.DnsJob.Shell.EndInvoke($run.DnsJob.Async) } finally { $run.DnsJob.Shell.Dispose() } }
    $launchGuard.Stop = $true
    Stop-CountryCheck
    Stop-LeakTest
    if ($run.UdpEvents) { [Zaslon.UdpDrops]::Stop() }
    if ($Mock) { Get-StandIns | Stop-Process -Force -ErrorAction SilentlyContinue }
    $script:tray.Visible = $false
    $script:tray.Dispose()
    $mutex.ReleaseMutex()
}
if ($SelfTest) {
    $run.Fit | ForEach-Object { "[экран] $_" }
    "[автотест] шагов: $($run.SmokeStep), ошибки: $(if ($run.SmokeErrors.Count) { $run.SmokeErrors -join ', ' } else { 'нет' }); сбои: $(if ($run.LastError) { $run.LastError } else { 'нет' })"
}
