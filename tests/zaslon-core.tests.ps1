# Проверка логики Заслона на выдуманных данных. Ничего в системе не меняет.
param([string]$Folder = (Split-Path $PSScriptRoot))
$ErrorActionPreference = 'Stop'
foreach ($file in Get-ChildItem $Folder -Filter *.ps1) {
    $tokens = $null; $errors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)
    if ($errors.Count) { "SYNTAX $($file.Name): $($errors[0].Message)" }
}
. (Join-Path $Folder 'zaslon-core.ps1')
$script:failed = 0; $script:total = 0
function Assert-Equal($Name, $Actual, $Expected) { $script:total++; if ("$Actual" -cne "$Expected") { $script:failed++; "FAIL $Name : '$Actual' != '$Expected'" } }
function Test-Blocked($Ip, $Ranges) {
    $n = ConvertTo-IpNumber $Ip
    foreach ($r in $Ranges | Where-Object { $_ -notmatch ':' }) { $a, $b = $r -split '-'; if ($n -ge (ConvertTo-IpNumber $a) -and $n -le (ConvertTo-IpNumber $b)) { return $true } }
    $false
}
function New-Case([hashtable]$Change) { $f = New-Facts; $f.ServerCount = 1; $f.LockOk = $true; $f.VpnUp = $true; foreach ($k in $Change.Keys) { $f[$k] = $Change[$k] }; $f }

# щит
Assert-Equal 'protected' (Get-ShieldState (New-Case @{})) 'Protected'
Assert-Equal 'vpn off' (Get-ShieldState (New-Case @{ VpnUp = $false })) 'Closed'
Assert-Equal 'vpn silent' (Get-ShieldState (New-Case @{ Online = $false })) 'Closed'
Assert-Equal 'foreign wins' (Get-ShieldState (New-Case @{ Paused = $true; Foreign = $true })) 'Foreign'
Assert-Equal 'problem' (Get-ShieldState (New-Case @{ Problems = @('x') })) 'Broken'
Assert-Equal 'need vpn' (Get-ShieldState (New-Case @{ ServerCount = 0; LockOk = $false })) 'NeedVpn'

# диапазоны: адреса и подсети
$r = @(Get-BlockRange @('203.0.113.7', '198.18.6.0/24'))
foreach ($ip in '1.0.0.1', '100.64.0.1', '203.0.113.6', '198.18.5.255', '198.18.7.0') { Assert-Equal "blocked $ip" (Test-Blocked $ip $r) $true }
foreach ($ip in '203.0.113.7', '198.18.6.0', '198.18.6.200', '198.18.6.255', '192.168.0.1') { Assert-Equal "open $ip" (Test-Blocked $ip $r) $false }
$specs = @(Get-RuleSpec @('203.0.113.7') 'g' $false @('198.18.5.10'))
$lock = ($specs | Where-Object { $_.Name -like 'Zaslon Lock addresses*' }).RemoteAddresses -split ','
$country = ($specs | Where-Object { $_.Group -eq $CountryGroup }).RemoteAddresses -split ','
Assert-Equal 'bypass open on lock' (Test-Blocked '198.18.5.10' $lock) $false
Assert-Equal 'bypass closed when foreign' (Test-Blocked '198.18.5.10' $country) $true
Assert-Equal 'server open when foreign' (Test-Blocked '203.0.113.7' $country) $false

# маршруты мимо туннеля: одно решение на все исключения
$c = Get-RouteClasses @('203.0.113.7') @('203.0.113.7') $false
Assert-Equal 'only server' "$($c.NewServer)|$($c.Bypass.Count)|$($c.Pending.Count)|$($c.Ambiguous)" '|0|0|False'
$c = Get-RouteClasses @('198.51.100.20') @('203.0.113.7') $false
Assert-Equal 'server changed' "$($c.NewServer)|$($c.Pending.Count)" '198.51.100.20|0'
$c = Get-RouteClasses @('203.0.113.7', '198.18.5.10') @('203.0.113.7') $false
Assert-Equal 'one site is not a new server' "$($c.NewServer)|$($c.Pending -join ',')" '|198.18.5.10'
$c = Get-RouteClasses @('203.0.113.7', '198.18.5.10', '198.18.6.0/24') @('203.0.113.7') $true
Assert-Equal 'allow all' "$($c.Bypass.Count)|$($c.Pending.Count)" '2|0'
$c = Get-RouteClasses @('203.0.113.7', '198.18.5.10', '198.18.6.0/24') @('203.0.113.7') $false
Assert-Equal 'block all' "$($c.Bypass.Count)|$($c.Pending.Count)" '0|2'
$c = Get-RouteClasses @('203.0.113.7', '44.0.0.0/8') @('203.0.113.7') $true
Assert-Equal 'huge range never allowed' "$($c.Huge -join ',')|$($c.Bypass.Count)" '44.0.0.0/8|0'
$c = Get-RouteClasses @('198.51.100.20', '198.18.5.10') @('203.0.113.7') $false
Assert-Equal 'ambiguous' "$($c.Ambiguous)|$($c.NewServer)|$($c.Pending.Count)" 'True||2'
$c = Get-RouteClasses @('198.18.6.0/24') @() $false
Assert-Equal 'subnet is never a server' "$($c.NewServer)|$($c.Pending.Count)" '|1'
Assert-Equal 'ip in subnet' (Test-SpanSet (New-SpanSet @('198.18.6.0/24')) '198.18.6.7') $true
Assert-Equal 'ip in list' (Test-SpanSet (New-SpanSet @('1.2.3.4')) '1.2.3.4') $true
Assert-Equal 'ip not in list' (Test-SpanSet (New-SpanSet @('1.2.3.4', '198.18.6.0/24')) '1.2.3.5') $false

# быстрый поиск и нагрузка
$many = @(1..1000 | ForEach-Object { "$(20 + ($_ * 37) % 70).$(($_ * 53) % 250).$(($_ * 97) % 250).$(($_ * 13) % 250 + 1)" })
$set = New-SpanSet ($many + @('198.18.6.0/24'))
Assert-Equal 'set finds every item' (@($many | Where-Object { -not (Test-SpanSet $set $_) }).Count) 0
Assert-Equal 'set finds subnet member' (Test-SpanSet $set '198.18.6.200') $true
Assert-Equal 'set rejects outsider' (Test-SpanSet $set '160.79.104.10') $false
Assert-Equal 'set ignores ipv6' (Test-SpanSet $set '2607:6bc0::10') $false
Assert-Equal 'empty set' (Test-SpanSet (New-SpanSet @()) '1.2.3.4') $false
Assert-Equal 'not-server: lan' (Test-NotServerIp '192.168.0.1') $true
Assert-Equal 'not-server: cgnat' (Test-NotServerIp '100.64.0.1') $true
Assert-Equal 'not-server: internet' (Test-NotServerIp '9.247.13.229') $false
$ms = (Measure-Command { 1..200 | ForEach-Object { $null = Test-SpanSet $set '160.79.104.10' } }).TotalMilliseconds / 200
Assert-Equal 'lookup under 2 ms' ($ms -lt 2) $true
$specs = @(Get-RuleSpec @('203.0.113.7') 'g' $false $many)
$parts = @($specs | Where-Object { $_.Name -like 'Zaslon Lock addresses*' })
Assert-Equal 'big list split into parts' ($parts.Count -gt 1) $true
Assert-Equal 'parts not over 400' (@($parts | Where-Object { ($_.RemoteAddresses -split ',').Count -gt 400 }).Count) 0
$allRanges = ($parts | ForEach-Object { $_.RemoteAddresses }) -join ',' -split ','
Assert-Equal 'bypass open in parts' (Test-Blocked $many[500] $allRanges) $false
Assert-Equal 'outsider blocked in parts' (Test-Blocked '160.79.104.10' $allRanges) $true
Assert-Equal 'ipv6 still blocked' ($allRanges -contains '2000::/3') $true

# прокси
$p = Get-ProxyRisk '192.168.0.20:3128'
Assert-Equal 'lan proxy' "$($p.Lan)|$($p.Other.Count)" '192.168.0.20|0'
$p = Get-ProxyRisk 'http=127.0.0.1:8080;https=127.0.0.1:8080'
Assert-Equal 'local proxy' "$($p.Local)|$($p.Lan.Count)|$($p.Other.Count)" '127.0.0.1|0|0'
$p = Get-ProxyRisk 'http://proxy.example.com:3128;http://10.1.2.3:8080'
Assert-Equal 'mixed proxy' "$($p.Lan)|$($p.Other)" '10.1.2.3|proxy.example.com'
Assert-Equal 'no proxy' (Get-ProxyRisk '').Hosts.Count 0

# правила: сверка
function New-FakeRule($Spec) { [pscustomobject]@{ Name = $Spec.Name; Grouping = $Spec.Group; Direction = 2; Action = 0; Protocol = $Spec.Protocol; RemotePorts = $Spec.RemotePorts
    RemoteAddresses = $Spec.RemoteAddresses; InterfaceTypes = $Spec.InterfaceTypes; Profiles = 2147483647; ApplicationName = $null; ServiceName = $null; LocalAddresses = '*'
    LocalPorts = '*'; Interfaces = $null; Enabled = $Spec.Enabled } }
$rules = @($specs | ForEach-Object { New-FakeRule $_ }); $expected = @{}; foreach ($x in $rules) { $expected[$x.Name] = Get-RuleFingerprint $x }
Assert-Equal 'rules match' (Compare-RuleSet $rules $expected $false) ''
$copy = @($rules | ForEach-Object { $_.PSObject.Copy() }); $copy[0].RemoteAddresses = '1.0.0.0-1.0.0.1'
Assert-Equal 'rule changed' (Compare-RuleSet $copy $expected $false) 'правило изменено'
Assert-Equal 'missing rule' (Compare-RuleSet $rules[1..($rules.Count-1)] $expected $false) 'правило удалено'
Assert-Equal 'duplicate rule' (Compare-RuleSet ($rules + $rules[0]) $expected $false) 'правило удалено'
$extra = $rules[0].PSObject.Copy(); $extra.Name = 'unexpected'
Assert-Equal 'unexpected rule' (Compare-RuleSet ($rules + $extra) $expected $false) 'лишние правила'
Assert-Equal 'country disabled while foreign' (Compare-RuleSet $rules $expected $true) 'правило выключено'

# Снимок маршрутов Windows. Проверяем разбор без обращения к сети.
& {
    $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $Folder 'zaslon.ps1'),[ref]$null,[ref]$null)
    $functions = 'Initialize-RouteReader','Find-OutsideRoutes','Get-PhysicalNic'
    foreach ($def in $ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $functions -contains $n.Name},$true)) {
        . ([scriptblock]::Create($def.Extent.Text))
    }
    Initialize-RouteReader
    function New-RouteRow($IP, $Mask, $Index, $Gateway = 1) {
        [BitConverter]::ToUInt32(([ipaddress]$IP).GetAddressBytes(),0)
        [BitConverter]::ToUInt32(([ipaddress]$Mask).GetAddressBytes(),0)
        0; $Gateway; $Index; 0; 0; 0; 0; 0; 0; 0; 0; 0
    }
    function Read-TestRoutes([uint32[]]$Table) {
        [Zaslon.IPv4Routes]::Select($Table, @(10,11), $NotServerSet.Starts, $NotServerSet.Ends)
    }
    $hostMask = '255.255.255.255'
    $table = @(
        9
        New-RouteRow '203.0.113.77' $hostMask 10
        New-RouteRow '203.0.113.77' $hostMask 11
        New-RouteRow '195.208.186.0' '255.255.255.0' 11
        New-RouteRow '10.255.255.255' $hostMask 10
        New-RouteRow '100.64.0.0' $hostMask 10
        New-RouteRow '11.0.0.0' '255.255.128.0' 10
        New-RouteRow '0.0.0.0' '0.0.0.0' 10
        New-RouteRow '203.0.113.88' $hostMask 20
        New-RouteRow '203.0.113.99' $hostMask 10 0
    )
    Assert-Equal 'filtered routes' ((Read-TestRoutes $table) -join ',') '11.0.0.0/17,195.208.186.0/24,203.0.113.77'
    Assert-Equal 'empty snapshot' @(Read-TestRoutes @(0)).Count 0
    $rejected = $false
    try { Read-TestRoutes @(1,0) } catch { $rejected = $true }
    Assert-Equal 'reject truncated snapshot' $rejected $true
    $rejected = $false
    try { Read-TestRoutes (@(1) + @(New-RouteRow '11.0.0.0' '255.0.255.0' 10)) } catch { $rejected = $true }
    Assert-Equal 'reject noncontiguous mask' $rejected $true
    function Initialize-RouteReader { throw 'reader unavailable' }
    function Get-NetRoute($InterfaceIndex, $AddressFamily) {
        Assert-Equal 'fallback adapters' ($InterfaceIndex -join ',') '10'
        [pscustomobject]@{ DestinationPrefix='203.0.113.77/32'; NextHop='192.168.1.1' }
    }
    $config = @{ VpnAdapter='AmneziaVPN' }
    $net = @(@{ Up=$true; Name='Wi-Fi'; Index=10 }, @{ Up=$true; Name='AmneziaVPN'; Index=20 })
    Assert-Equal 'fallback without native reader' (Find-OutsideRoutes $net) '203.0.113.77'
}

# страна, связь, утечки, описание версий
function New-Src($Name, $Primary, $Country) { @{ Name = $Name; Primary = $Primary; Country = $Country } }
Assert-Equal 'sources ok' (Get-SourceVerdict @((New-Src 'Claude' $true 'KZ'), (New-Src 'c' $false 'KZ'), (New-Src 'i' $false 'KZ')) @('KZ')).Verdict 'Ok'
Assert-Equal 'others foreign' (Get-SourceVerdict @((New-Src 'Claude' $true 'KZ'), (New-Src 'c' $false 'RU'), (New-Src 'i' $false 'RU')) @('KZ')).Verdict 'Foreign'
$st = @{ Fails = 0; Online = $true }; [void](Step-Online $st $false 2)
Assert-Equal 'online after one miss' $st.Online $true
function New-Probe($Type, $Outcome, [bool]$Control = $false) { @{ Type = $Type; Outcome = $Outcome; Control = $Control; Kind = 'x' } }
$okControl = New-Probe Tcp Answered $true
$tcpDenied = New-Probe Tcp Denied
$udpDenied = New-Probe Udp Denied
Assert-Equal 'both protocols denied' (Get-LeakVerdict @($tcpDenied,$udpDenied,$okControl)).Proof 'Proven'
Assert-Equal 'no UDP proof' (Get-LeakVerdict @($tcpDenied,$okControl)).Proof 'Unknown'
Assert-Equal 'UDP timeout' (Get-LeakVerdict @($tcpDenied,(New-Probe Udp Silent),$okControl)).Proof 'Unknown'
Assert-Equal 'UDP answered' (Get-LeakVerdict @($tcpDenied,(New-Probe Udp Answered),$okControl)).Proof 'Leak'
Assert-Equal 'all probes counted' (Get-LeakVerdict @($tcpDenied,$udpDenied,$okControl)).Total 2
Assert-Equal 'silent control is no proof' (Get-LeakVerdict @((New-Probe Tcp Denied), (New-Probe Tcp Silent $true))).Proof 'Unknown'
$router = New-Probe Tcp Denied; $router.Lan = $true
Assert-Equal 'router alone is no proof' (Get-LeakVerdict @($router, (New-Probe Tcp Answered $true))).Proof 'Unknown'
Assert-Equal 'router answer is a leak' (Get-LeakVerdict @((New-Probe Tcp Answered), (New-Probe Tcp Answered $true))).Proof 'Leak'

# серверы VPN: свежие в конце, не больше пяти
Assert-Equal 'servers: seen moves last' ((Update-ServerList @('a', 'b', 'c') @('a')) -join ',') 'b,c,a'
Assert-Equal 'servers: new appended' ((Update-ServerList @('a', 'b') @('b', 'n')) -join ',') 'a,b,n'
Assert-Equal 'servers: keep five' ((Update-ServerList @('1', '2', '3', '4', '5') @('6')) -join ',') '2,3,4,5,6'
Assert-Equal 'servers: nothing seen' ((Update-ServerList @('a', 'b') @()) -join ',') 'a,b'

# обновление по воздуху: подпись, версия, контрольные суммы (ключ одноразовый, только для проверки)
$rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider 2048
$private = $rsa.ToXmlString($true); $public = $rsa.ToXmlString($false)
$other = (New-Object System.Security.Cryptography.RSACryptoServiceProvider 2048).ToXmlString($false)
$stage = Join-Path ([IO.Path]::GetTempPath()) "zaslon-release-test-$PID"
New-Item -ItemType Directory $stage -Force | Out-Null
foreach ($name in $ReleaseFiles) { Copy-Item (Join-Path $Folder $name) (Join-Path $stage $name) }
$bytes = [Text.Encoding]::UTF8.GetBytes((New-ReleaseManifest $stage '99.1'))
$sig = New-ReleaseSignature $bytes $private
Assert-Equal 'release: signature ok' (Test-ReleaseSignature $bytes $sig $public) $true
$forged = [byte[]]$bytes.Clone(); $forged[20] = $forged[20] -bxor 1
Assert-Equal 'release: changed manifest rejected' (Test-ReleaseSignature $forged $sig $public) $false
Assert-Equal 'release: foreign key rejected' (Test-ReleaseSignature $bytes $sig $other) $false
Assert-Equal 'release: private key refused as public' (Test-ReleaseSignature $bytes $sig $private) $false
$keyFileText = "<?xml version=`"1.0`" encoding=`"utf-8`"?>`r`n<!-- комментарий -->`r`n$public`r`n"
Assert-Equal 'release: key file with prolog works' (Test-ReleaseSignature $bytes $sig $keyFileText) $true
Assert-Equal 'release: placeholder key rejects' (Test-ReleaseSignature $bytes $sig '<RSAKeyValue/>') $false
Assert-Equal 'release: garbage signature' (Test-ReleaseSignature $bytes 'not base64!' $public) $false
$manifest = Read-ReleaseManifest $bytes '3.9'
Assert-Equal 'release: manifest read' "$($manifest.version)|$($manifest.ref)" '99.1|v99.1'
Assert-Equal 'release: files match' (@(Get-ReleaseMismatch $stage $manifest).Count) 0
Add-Content (Join-Path $stage 'CHANGELOG.md') 'подмена'
Assert-Equal 'release: changed file caught' ((Get-ReleaseMismatch $stage $manifest) -join ',') 'CHANGELOG.md'
function Test-Throws([scriptblock]$Code) { try { $null = & $Code; $false } catch { $true } }
Assert-Equal 'release: same version refused' (Test-Throws { Read-ReleaseManifest $bytes '99.1' }) $true
Assert-Equal 'release: older version refused' (Test-Throws { Read-ReleaseManifest $bytes '100.0' }) $true
Assert-Equal 'release: 3.10 is newer than 3.9' (Test-Throws { Read-ReleaseManifest ([Text.Encoding]::UTF8.GetBytes(((New-ReleaseManifest $Folder '3.10')))) '3.9' }) $false
$evil = [Text.Encoding]::UTF8.GetBytes('{"version":"99.2","ref":"v99.2","files":{"..\\zaslon.ps1":"' + ('a' * 64) + '"}}')
Assert-Equal 'release: path in file name refused' (Test-Throws { Read-ReleaseManifest $evil '3.9' }) $true
$thin = [Text.Encoding]::UTF8.GetBytes('{"version":"99.2","ref":"v99.2","files":{"zaslon.ps1":"' + ('a' * 64) + '"}}')
Assert-Equal 'release: missing core files refused' (Test-Throws { Read-ReleaseManifest $thin '3.9' }) $true
Remove-Item $stage -Recurse -Force

# номер следующей версии и раздел списка изменений
$program = "`$AppVersion = '3.10'`r`n    `$x = `"`$AppVersion = '99.0'`"`r`n"
$bumped = Set-AppVersion $program '3.11'
Assert-Equal 'version: program line changed' ($bumped -match "(?m)^\`$AppVersion = '3\.11'") $true
Assert-Equal 'version: inner line untouched' ($bumped -match "'99\.0'") $true
Assert-Equal 'next version 3.9' (Get-NextVersion '3.9') '3.10'
Assert-Equal 'next version 3.10' (Get-NextVersion '3.10') '3.11'
Assert-Equal 'next version 4' (Get-NextVersion '4') '5'
$log = "# Что нового`r`n`r`n## 3.9 – 19.12.2026`r`n- старое`r`n"
$new = Add-ChangelogSection $log '3.10' '20.12.2026' @('первое', 'второе')
Assert-Equal 'changelog: new section on top' ($new.IndexOf('## 3.10') -lt $new.IndexOf('## 3.9') -and $new.StartsWith('# Что нового')) $true
Assert-Equal 'changelog: items listed' ($new -match "(?m)^- первое\r?$" -and $new -match "(?m)^- второе\r?$") $true
Assert-Equal 'changelog: parsed by update window' (@(Get-ReleaseNotes $new '3.9')[0].Version) '3.10'

# файл hosts в поездке: строки Заслона добавляются и снимаются, чужое не трогается
$hosts = "# comment`r`n127.0.0.1 localhost`r`n"
$on = Set-HostsBlock $hosts $true
Assert-Equal 'hosts: block added' (Test-HostsBlock $on) $true
Assert-Equal 'hosts: original kept' ($on.StartsWith($hosts)) $true
Assert-Equal 'hosts: add is idempotent' ((Set-HostsBlock $on $true) -eq $on) $true
Assert-Equal 'hosts: remove restores' ((Set-HostsBlock $on $false) -eq $hosts) $true
Assert-Equal 'hosts: untouched without block' ((Set-HostsBlock "a`nb" $false) -eq "a`nb") $true
Assert-Equal 'hosts: no block in plain file' (Test-HostsBlock $hosts) $false
Assert-Equal 'hosts: ipv6 too' ($on -match '(?m)^:: chatgpt\.com ') $true
Assert-Equal 'hosts: no trailing newline' (Test-HostsBlock (Set-HostsBlock '127.0.0.1 localhost' $true)) $true

# прокси WinHTTP
$bytes = [byte[]](@(0x18, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 12, 0, 0, 0) + [Text.Encoding]::ASCII.GetBytes('10.0.0.5:812') + @(0, 0, 0, 0))
Assert-Equal 'winhttp proxy' (Get-WinHttpProxy $bytes) '10.0.0.5:812'
$direct = [byte[]]@(0x18, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0)
Assert-Equal 'winhttp direct' (Get-WinHttpProxy $direct) ''
Assert-Equal 'winhttp empty' (Get-WinHttpProxy $null) ''
Assert-Equal 'winhttp broken length' (Get-WinHttpProxy ([byte[]]@(0x18, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 99, 0, 0, 0))) ''

# входящие и NAT64
$spec = @(Get-RuleSpec @('203.0.113.7') 'g' $false)
$in = @($spec | Where-Object { $_.Direction -eq 1 })
Assert-Equal 'inbound mirrors addresses' "$($in.Count)|$($in[0].RemoteAddresses -eq ($spec | Where-Object { $_.Name -eq 'Zaslon Lock addresses g' }).RemoteAddresses)" '1|True'
Assert-Equal 'nat64 blocked' ((($spec | Where-Object { $_.Name -eq 'Zaslon Lock addresses g' }).RemoteAddresses -split ',') -contains '64:ff9b::/96') $true
Assert-Equal 'leak masked' (Get-LeakVerdict @($tcpDenied,$udpDenied,(New-Probe Tcp Denied $true))).Proof 'Masked'
Assert-Equal 'masked requires UDP result' (Get-LeakVerdict @($tcpDenied,(New-Probe Udp Silent),(New-Probe Tcp Denied $true))).Proof 'Unknown'
Assert-Equal 'two controls must agree' (Get-LeakVerdict @($tcpDenied,$udpDenied,$okControl,(New-Probe Tcp Silent $true))).Proof 'Unknown'
$notes = @(Get-ReleaseNotes (Get-Content (Join-Path $Folder 'CHANGELOG.md') -Raw -Encoding UTF8) '3.3')
Assert-Equal 'changelog has 3.4' (@($notes | ForEach-Object Version) -contains '3.4') $true
# режим поездки
$tr = Get-TravelSpec @('160.79.104.10', '203.0.113.99') 'x'
Assert-Equal 'travel on all networks' "$($tr.InterfaceTypes)|$($tr.Group)|$($tr.Enabled)" 'All|Zaslon Travel|True'
Assert-Equal 'travel has anthropic range' (($tr.RemoteAddresses -split ',') -contains '160.79.104.0/21') $true
Assert-Equal 'travel has ipv6 range' (($tr.RemoteAddresses -split ',') -contains '2607:6bc0::/48') $true
Assert-Equal 'travel has resolved ip' (($tr.RemoteAddresses -split ',') -contains '203.0.113.99') $true
Assert-Equal 'claude ip in anthropic range' (Test-InNetwork '160.79.104.10' @('160.79.104.0/21')) $true
$n35 = @(Get-ReleaseNotes (Get-Content (Join-Path $Folder 'CHANGELOG.md') -Raw -Encoding UTF8) '3.4')
Assert-Equal 'changelog has 3.5' (@($n35 | ForEach-Object Version) -contains '3.5') $true
# Миграция и защита при отсутствии подтверждения страны. Часы в тесте не идут.
$cfg = [pscustomobject]@{ ConfigVersion = 6; CloseApps = @('ChatGPT','editor'); CheckCountry = $true; CloseAppsOnForeign = $true }
Assert-Equal 'upgrade to v7' (Update-GuardConfig $cfg) $true
Assert-Equal 'keep existing apps' ($cfg.CloseApps -join ',') 'ChatGPT,editor,codex'
$cfg.CloseApps = @('editor')
Assert-Equal 'migration once' (Update-GuardConfig $cfg) $false
Assert-Equal 'keep user removal' ($cfg.CloseApps -join ',') 'editor'
$cfg.ConfigVersion = 6
$cfg.CloseApps = @('Codex')
[void](Update-GuardConfig $cfg)
Assert-Equal 'no duplicate' $cfg.CloseApps.Count 1
$now = [datetime]'2026-12-24T10:00:00'
$guard = @{ Travel = $false; CountryOkAt = [datetime]::MinValue }
$facts = New-Case @{}
foreach ($second in 0,29,30,60) {
    Update-CountryGuard $guard $facts $cfg ($now.AddSeconds($second))
    Assert-Equal "country deadline $second" $facts.CountryHold ($second -ge 30)
}
Assert-Equal 'hold visible' (Get-ShieldState $facts) 'CountryHold'
$offline = New-Case @{ Online = $false }
$quiet = @{ Travel = $false; CountryOkAt = [datetime]::MinValue; CountrySince = $now.AddHours(-3) }
Update-CountryGuard $quiet $offline $cfg ($now.AddSeconds(40))
Assert-Equal 'no hold without connection' $offline.CountryHold $false
$offline.Online = $true
Update-CountryGuard $quiet $offline $cfg ($now.AddSeconds(50))
Assert-Equal 'deadline restarts when connection returns' $offline.CountryHold $false
$guard.CountryOkAt = $now.AddSeconds(61)
Update-CountryGuard $guard $facts $cfg $guard.CountryOkAt
Assert-Equal 'confirmed allowed' $facts.CountryHold $false
Update-CountryGuard $guard $facts $cfg ($now.AddSeconds(91))
Assert-Equal 'lost confirmation again' $facts.CountryHold $true
$guard.Travel = $true
Update-CountryGuard $guard $facts $cfg ($now.AddSeconds(92))
Assert-Equal 'travel handled separately' $facts.CountryHold $false
$guard.Travel = $false
$cfg.CloseAppsOnForeign = $false
Update-CountryGuard $guard $facts $cfg ($now.AddHours(1))
Assert-Equal 'respect disabled switch' $facts.CountryHold $false

# Проверяем действующие функции на макете брандмауэра, без запуска окна и служб.
& {
    $Mock = $true
    $config = @{ VpnAdapter = 'AmneziaVPN'; ExclusionsPolicy = 'allow' }
    $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $Folder 'zaslon.ps1'),[ref]$null,[ref]$null)
    $functions = 'Get-ZaslonFwRule','Get-OurRule','Add-Rule','Remove-RuleByName','Set-Lock','Update-Facts'
    foreach ($def in $ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $functions -contains $n.Name},$true)) {
        . ([scriptblock]::Create($def.Extent.Text))
    }
    function Get-Fw { throw 'Real firewall forbidden' }
    function Remove-AllRules { throw 'Unprotected interval' }
    function Get-FirewallProblem {}
    function Get-ProxyProblem {}
    function Update-Travel {}
    function Update-Warnings {}
    function Show-Note {}
    function Set-Content { throw 'Unexpected write' }
    function Start-Curl { throw 'Network forbidden' }
    $demo = @{ Rules = @() }
    $facts = New-Case @{}
    $run = @{ Servers = @('203.0.113.7'); ActiveBypass = @('198.51.100.88'); Net = @(); Expected = @{}; LeakFound = @() }
    Set-Lock
    $run.LastLockAttempt = (Get-Date).AddSeconds(10) # даже если обычная повторная попытка отложена
    Update-Facts $true
    $ranges = ((Get-OurRule | Where-Object Name -like '*addresses*').RemoteAddresses -split ',')
    Assert-Equal 'drop removes old permission immediately' (Test-Blocked '198.51.100.88' $ranges) $true
    Assert-Equal 'drop retains lock' $facts.LockOk $true
    Assert-Equal 'no stale exceptions' $run.ActiveBypass.Count 0
    $run.ActiveBypass = @('198.51.100.88')
    Set-Lock
    $realAdd = ${function:Add-Rule}
    function Add-Rule { throw 'simulated failure' }
    Update-Facts $true
    Assert-Equal 'update failure pending' $run.ForceRelock $true
    Assert-Equal 'no false success' $facts.LockOk $false
    Assert-Equal 'previous lock retained' $demo.Rules.Count 5
    ${function:Add-Rule} = $realAdd
    $run.LastLockAttempt = (Get-Date).AddSeconds(-6)
    Update-Facts $false
    Assert-Equal 'retry applied' $facts.LockOk $true
    $ranges = ((Get-OurRule | Where-Object Name -like '*addresses*').RemoteAddresses -split ',')
    Assert-Equal 'retry closes old permission' (Test-Blocked '198.51.100.88' $ranges) $true
    function Reset-Online {}
    function Write-ZaslonLog {}
    function Find-OutsideRoutes { @() }
    $run.Net = @(@{ Name='AmneziaVPN'; Up=$true })
    $run.ActiveBypass = @('198.51.100.88')
    Set-Lock
    Update-Facts $true
    $ranges = ((Get-OurRule | Where-Object Name -like '*addresses*').RemoteAddresses -split ',')
    Assert-Equal 'empty scan revokes permission while VPN stays up' (Test-Blocked '198.51.100.88' $ranges) $true
    Assert-Equal 'empty scan keeps firewall healthy' $facts.LockOk $true
}
. (Join-Path $PSScriptRoot 'zaslon-dns.tests.ps1')
. (Join-Path $PSScriptRoot 'zaslon-profile.tests.ps1')
. (Join-Path $PSScriptRoot 'zaslon-apps.tests.ps1')
. (Join-Path $PSScriptRoot 'zaslon-probes.tests.ps1')
"checks: $script:total, failed: $script:failed"
if ($script:failed) { exit 1 }
