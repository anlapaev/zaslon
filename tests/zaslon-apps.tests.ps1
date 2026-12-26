# Строгий режим. Ни одного изменения в брандмауэре и ни одного сетевого запроса.
& {
    . (Join-Path $Folder 'zaslon-apps.ps1')
    $now=Get-Date
    $settings=@{PulseSeconds=3; LeakTestSeconds=10; CheckCountry=$true; ExclusionsPolicy='allow'}
    $run=@{Mode='Protect';Tunnel=@('100.77.1.255','fd12::100');CountryOkAt=$now;LinkVerified=$true
        PulseAt=$now;LeakAt=$now;LeakFound=@();LeakProof='Proven'}
    $facts=New-Facts
    $facts.VpnUp=$facts.Online=$facts.LockOk=$true
    Assert-Equal 'confirmed' (Get-AppHold $run $facts $settings $now) ''
    foreach ($change in @(@{Paused=$true},@{Foreign=$true},@{CountryHold=$true},@{Problems=@('policy')},
        @{VpnUp=$false},@{Online=$false},@{LockOk=$false})) {
        $f=$facts.Clone()
        foreach ($key in $change.Keys){$f[$key]=$change[$key]}
        Assert-Equal "hold $key" ([bool](Get-AppHold $run $f $settings $now)) $true
    }
    foreach ($change in @(@{Mode='NoVpn'},@{Mode='Paused'},@{Travel=$true},@{Tunnel=@()},@{LinkVerified=$false},
        @{PulseAt=$now.AddSeconds(-13)},@{CountryOkAt=$now.AddSeconds(-30)},@{LeakAt=$now.AddSeconds(-32)},
        @{LeakFound=@('UDP')},@{LeakProof='Unknown'},@{LeakProof='Leak'})) {
        $r=$run.Clone()
        foreach ($key in $change.Keys){$r[$key]=$change[$key]}
        Assert-Equal "hold $key" ([bool](Get-AppHold $r $facts $settings $now)) $true
    }
    Assert-Equal 'no tunnel' (Get-BlockedSources @()) '*'
    Assert-Equal 'dual stack' (Get-BlockedSources $run.Tunnel) '0.0.0.0-100.77.1.254,100.77.2.0-255.255.255.255,::-fd12::ff,fd12::101-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'
    Assert-Equal 'IPv4 only' (Get-BlockedSources @('10.0.1.0')) '0.0.0.0-10.0.0.255,10.0.1.1-255.255.255.255,::-7fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff,8000::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'
    Assert-Equal 'IPv6 only' (Get-BlockedSources @('2001:db8::ffff')) '0.0.0.0-127.255.255.255,128.0.0.0-255.255.255.255,::-2001:db8::fffe,2001:db8::1:0-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'
    foreach ($ip in '0.0.0.0','::','::1','127.0.0.1','ff02::2','fe80::1','bad') {
        Assert-Equal "invalid $ip" (Test-Throws { Get-BlockedSources @($ip) }) $true
    }
    $id='C:\Apps\Demo.exe'
    foreach ($tunnel in @{Name='IPv4';Ip=@('10.0.1.0')},@{Name='IPv6';Ip=@('2001:db8::ffff')},@{Name='IPv4+IPv6';Ip=$run.Tunnel}) {
        $wantedSources=Get-BlockedSources $tunnel.Ip
        $sample=New-AppRule $id $wantedSources 2
        Assert-Equal "stable check for $($tunnel.Name) tunnel" (@(1..6 | Where-Object { Test-AppRule $sample $id 2 $wantedSources }).Count) 6
    }
    $source=Get-BlockedSources $run.Tunnel
    $rule=New-AppRule $id $source 2
    Assert-Equal 'outbound all protocols' (Test-AppRule $rule $id 2 $source) $true
    Assert-Equal 'inbound' (Test-AppRule (New-AppRule $id $source 1) $id 1 $source) $true
    Assert-Equal 'wrong app' (Test-AppRule $rule 'C:\Other.exe' 2 $source) $false
    Assert-Equal 'bypass never included' ($source -match '195\.208\.186') $false
    foreach ($change in @(@{Action=1},@{Enabled=$false},@{Direction=1},@{LocalAddresses='*'},@{InterfaceTypes='Lan'},
        @{Protocol=6},@{Profiles=1},@{RemoteAddresses='192.0.2.1'})) {
        $test=New-AppRule $id $source 2
        foreach($key in $change.Keys){$test.$key=$change[$key]}
        Assert-Equal "changed $key" (Test-AppRule $test $id 2 $source) $false
    }
    foreach($bad in '', '*', 'x.exe', 'C:\apps\*.exe','\\host\demo.exe') {
        Assert-Equal "reject $bad" (Test-Throws { New-AppRule $bad '*' 2 }) $true
    }
    # Поиск пакетов: реестр подменен, папки пакетов временные, чужие пакеты этого компьютера не читаются.
    & {
        $programFiles=$env:ProgramFiles
        $env:ProgramFiles=Join-Path ([IO.Path]::GetTempPath()) "zaslon-packages-$([guid]::NewGuid().ToString('N'))"
        try {
            $store="$env:ProgramFiles\WindowsApps"
            function New-TestKey($Name,$Values) {
                [pscustomobject]@{PSChildName=$Name;Values=$Values} | Add-Member ScriptMethod GetValue { param($n) $this.Values[$n] } -PassThru
            }
            function Add-TestPackage([string]$Name,[string[]]$Files,[string]$Root=$store) {
                foreach ($file in $Files) {
                    $path="$Root\$Name\$file"
                    $null=[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path))
                    [IO.File]::WriteAllText($path,'')
                }
                New-TestKey $Name @{PackageRootFolder="$Root\$Name"}
            }
            $old='OpenAI.CodexPrimaryRuntime.v26-1-1-0_26.1.1.0_x64__aaa'
            $new='OpenAI.CodexPrimaryRuntime.v27-5-2-0_27.5.2.0_x64__aaa'
            $gone='OpenAI.CodexPrimaryRuntime.v25-9-9-0_25.9.9.0_x64__aaa'
            $runtime='node\node.exe','git\bin\git-remote-https.exe','git\usr\bin\ls.exe','git\usr\bin\ssh.exe','pip\t64.exe','new-tool.exe','readme.txt'
            $testPackages=@(
                Add-TestPackage 'OpenAI.Codex_1.0.0.0_x64__bbb' 'app\Codex.exe','app\rg.exe'
                Add-TestPackage $old $runtime
                Add-TestPackage $new $runtime
                New-TestKey $gone @{PackageRootFolder="$store\$gone"}
                New-TestKey 'OpenAI.CodexEmpty_1.0.0.0_x64__aaa' @{}
                Add-TestPackage 'OpenAI.CodexOutside_1.0.0.0_x64__aaa' 'outside.exe' "$env:ProgramFiles\Other"
                Add-TestPackage 'NotOpenAI.Codex_1.0.0.0_x64__ccc' 'alien.exe'
                Add-TestPackage 'OpenAI.Codec_1.0.0.0_x64__ccc' 'alien.exe'
                Add-TestPackage 'ClaudeTools_1.0.0.0_x64__ccc' 'alien.exe'
                Add-TestPackage 'Claude_1.0.0.0_x64__ddd' 'app\claude.exe'
            )
            $testMappings=@(
                New-TestKey 'S-1-15-2-1-2-3-4-5-6-7' @{Moniker='openai.codexprimaryruntime.v27-5-2-0_aaa'}
                New-TestKey 'S-1-15-2-7-6-5-4-3-2-1' @{Moniker='notopenai.codex_ccc'}
                New-TestKey 'S-1-15-3-1' @{Moniker='openai.codex_bbb'}
            )
            function Test-Path { $true }
            function Get-ChildItem { param($Path,$ErrorAction) if ($Path -like '*Mappings') { $testMappings } else { $testPackages } }
            function Get-Item {}
            function Find-TestTargets([string[]]$Names) {
                @(Get-InstalledAppTargets $Names | Where-Object { $_ -like "$env:ProgramFiles\*" -or $_ -like 'S-1-*' } |
                    ForEach-Object { $_.Replace("$store\",'') } | Sort-Object)
            }
            $found=Find-TestTargets @('codex')
            foreach ($package in $old,$new) {
                Assert-Equal "runtime package $($package.Substring(26,10))" (@($found -like "$package\*" | ForEach-Object { Split-Path $_ -Leaf } | Sort-Object) -join ',') 'git-remote-https.exe,new-tool.exe,node.exe,ssh.exe'
            }
            Assert-Equal 'main package kept whole' (@($found -like 'OpenAI.Codex_*').Count) 2
            Assert-Equal 'removed version, empty key and outside folder skipped' (@($found -match 'v25-9-9|Empty|outside').Count) 0
            Assert-Equal 'similar names ignored' (@($found -match 'alien|Claude').Count) 0
            Assert-Equal 'package sid by family' (@($found -like 'S-1-*') -join ',') 'S-1-15-2-1-2-3-4-5-6-7'
            Assert-Equal 'ChatGPT covers the same family' ((Find-TestTargets @('ChatGPT')) -join '|') ($found -join '|')
            Assert-Equal 'Claude stays exact' ((Find-TestTargets @('claude')) -join '|') 'Claude_1.0.0.0_x64__ddd\app\claude.exe'
            Assert-Equal 'no packages for other apps' (Find-TestTargets @('editor')).Count 0
        }
        finally {
            if ($env:ProgramFiles -like '*\zaslon-packages-*' -and [IO.Directory]::Exists($env:ProgramFiles)) { [IO.Directory]::Delete($env:ProgramFiles,$true) }
            $env:ProgramFiles=$programFiles
        }
    }
    # Поиск программ для списка
    & {
        $dir=Join-Path ([IO.Path]::GetTempPath()) "zaslon-search-$([guid]::NewGuid().ToString('N'))"
        try {
            foreach ($file in 'app-1.0\Discord.exe','app-2.0\Discord.exe') {
                $null=[IO.Directory]::CreateDirectory((Split-Path "$dir\$file"))
                [IO.File]::WriteAllText("$dir\$file",'')
            }
            (Get-Item "$dir\app-1.0").LastWriteTime=(Get-Date).AddDays(-1)
            Assert-Equal 'shortcut: plain' (New-ProgramLine 'Google Chrome' 'C:\Apps\chrome.exe' '') "chrome`tC:\Apps\chrome.exe`tGoogle Chrome`t1"
            Assert-Equal 'shortcut: site shortcut is not plain' (New-ProgramLine 'Почта' 'C:\Apps\chrome.exe' '--app-id=1') "chrome`tC:\Apps\chrome.exe`tПочта`t0"
            Assert-Equal 'shortcut: name with spaces' ((New-ProgramLine 'Docker' 'C:\Apps\Docker Desktop.exe' '') -split "`t")[0] 'Docker Desktop'
            Assert-Equal 'shortcut: package path slashes' ((New-ProgramLine 'ChatGPT' 'C:\Apps\app/ChatGPT.exe' '') -split "`t")[1] 'C:\Apps\app\ChatGPT.exe'
            Assert-Equal 'shortcut: Update.exe leads to the newest program' (New-ProgramLine 'Discord' "$dir\Update.exe" '--processStart Discord.exe') "Discord`t$dir\app-2.0\Discord.exe`tDiscord`t1"
            Assert-Equal 'shortcut: Update.exe without program' (New-ProgramLine 'X' "$dir\Update.exe" '--processStart Nope.exe') $null
        }
        finally { if ([IO.Directory]::Exists($dir)) { [IO.Directory]::Delete($dir,$true) } }
        foreach ($bad in @('Сайт','https://example.com'),@('Папка','C:\Apps'),@('Удалить X','C:\Apps\x.exe'),@('X','C:\Apps\unins000.exe'),
            @('Uninstall X','C:\Apps\x.exe'),@('Проводник','C:\Apps\explorer.exe'),@('VPN','C:\Apps\AmneziaVPN.exe'),
            @('Реестр',"$env:SystemRoot\regedit.exe"),@('Кавычка',"C:\Apps\it's.exe"),@('Пусто','')) {
            Assert-Equal "shortcut: skip $($bad[0])" (New-ProgramLine $bad[0] $bad[1] '') $null
        }
        $programs=@(ConvertFrom-ProgramLines @("chrome`tC:\A\chrome.exe`tПочта`t0","chrome`tC:\A\chrome.exe`tGoogle Chrome`t1","Chrome`tD:\B\chrome.exe`tChrome (профиль)`t0",
            "ChatGPT`tC:\A\ChatGPT.exe`tChatGPT`t1","Telegram`tD:\T\Telegram.exe`tTelegram`t1","Ableton Live 12`tC:\A\Ableton Live 12.exe`tAbleton Live 12 Suite`t1",'broken'))
        Assert-Equal 'programs: one per process' (($programs | ForEach-Object Name) -join ',') 'chrome,ChatGPT,Telegram,Ableton Live 12'
        Assert-Equal 'programs: main title and every path' "$($programs[0].Title)|$($programs[0].Paths.Count)" 'Google Chrome|2'
        $running=@(@{Name='chrome';Window='ChatGPT - Google Chrome'},@{Name='helper';Window=''},@{Name='Portable';Window='Мой проект'})
        function Find-TestApp($Filter,$Taken=@()) { (Select-Programs $programs $running $Taken $Filter | ForEach-Object Name) -join ',' }
        Assert-Equal 'search: part of a name' (Find-TestApp 'gpt') 'ChatGPT,chrome'
        Assert-Equal 'search: spaces, case and Cyrillic' "$(Find-TestApp 'chat GPT')|$(Find-TestApp 'чат гпт')|$(Find-TestApp 'телеграм')|$(Find-TestApp 'хром')" 'ChatGPT,chrome|ChatGPT|Telegram|chrome'
        Assert-Equal 'search: shortcut title of the same program' (Find-TestApp 'почта') 'chrome'
        Assert-Equal 'search: several words' (Find-TestApp 'live 12') 'Ableton Live 12'
        Assert-Equal 'search: hidden process found only by request' "$(Find-TestApp 'help')|$((Find-TestApp '') -match 'helper')" 'helper|False'
        Assert-Equal 'search: open first without a request' ((Find-TestApp '') -split ',')[0..1] @('chrome','Portable')
        Assert-Equal 'search: window title' (Find-TestApp 'проект') 'Portable'
        Assert-Equal 'search: wildcards are plain text' "$(Find-TestApp '[')$(Find-TestApp '*')$(Find-TestApp 'нет такой')" ''
        Assert-Equal 'search: already added is marked' (@(Select-Programs $programs $running @('chatgpt') 'gpt')[0].Taken) $true
        foreach ($name in 'Docker Desktop','Notepad++','ChatGPT','1C') { Assert-Equal "name $name allowed" ($name -match $AppNamePattern) $true }
        foreach ($name in '',' x','x ',"it's",'a*b','a[b]','a"b','a`b','a$b','a\b',"a`nb",'a;b') { Assert-Equal "name rejected $name" ($name -match $AppNamePattern) $false }
        $s=New-AppState
        $s.Known=@{ Telegram=@('D:\T\Telegram.exe'); Other=@('D:\T\Other.exe') }
        function Get-InstalledAppTargets {}
        Update-AppTargets $s @('telegram','GPT') @() $now
        Assert-Equal 'rule before the first launch' "$($s.Targets -join ',')|$($s.NotInstalled -join ',')" 'D:\T\Telegram.exe|GPT'
    }
    function Get-InstalledAppTargets { 'C:\Apps\Demo.exe';'C:\Apps\Helper.exe' }
    $s=New-AppState
    $children=@(@{Name='Demo';Path=$id},@{Child=$true;Path='C:\Apps\Helper.exe'},@{Child=$true;Path='C:\Windows\pwsh.exe'})
    Update-AppTargets $s @('Demo','absent') $children $now
    Assert-Equal 'children seen' $s.Children 2
    Assert-Equal 'shared tools separately' $s.Shared 1
    Assert-Equal 'not installed is not missing' "$($s.NotInstalled -join ',')|$($s.Missing.Count)" 'absent|0'
    Assert-Equal 'helper targeted' ($s.Targets -contains 'C:\Apps\Helper.exe') $true
    Assert-Equal 'shared tool unaffected' ($s.Targets -contains 'C:\Windows\pwsh.exe') $false
    Initialize-AppReader
    $me=[Diagnostics.Process]::GetCurrentProcess()
    $tree=[Zaslon.AppReader]::Processes(@($me.ProcessName))
    Assert-Equal 'read own process' ($tree.Id -contains $PID) $true
    Assert-Equal 'empty owner table' ([Zaslon.AppReader]::Audit(@(),@(),@(),$null,$null,@()).Length) 0
    $null=[Zaslon.AppReader]::Audit($tree,@(),@(),$null,$null,@())
    # Соединения помощников с сайтами из исключений AmneziaVPN. Строки таблиц Windows выдуманы.
    & {
        function New-TestRow([string]$Local,[string]$Peer,[switch]$V6,[switch]$Udp) {
            $from=[ipaddress]::Parse($Local); $to=[ipaddress]::Parse($Peer)
            if ($V6 -and $from.AddressFamily -eq 'InterNetwork') { $from=$from.MapToIPv6() }
            if ($V6 -and $to.AddressFamily -eq 'InterNetwork') { $to=$to.MapToIPv6() }
            $row=New-Object byte[] 60
            $from.GetAddressBytes().CopyTo($row,$(if ($V6 -or $Udp) { 4 } else { 8 }))
            if (!$Udp) { $to.GetAddressBytes().CopyTo($row,$(if ($V6) { 28 } else { 16 })) }
            ,$row
        }
        $sites=New-SpanSet @('198.18.5.10','198.18.6.0/24','160.79.104.10')
        $helper=[Zaslon.AppProcess]@{Name='python';Child=$true;Path='C:\Python\python.exe'}
        $guarded=[string[]]@('C:\Apps\Helper.exe')
        function Get-Verdict($Row,$Who=$helper,$Set=$sites,[switch]$V6,[switch]$Udp) {
            [Zaslon.AppReader]::Judge($Row,4,!$Udp,[bool]$V6,$Who,[string[]]@('100.77.1.255'),$guarded,$Set.Starts,$Set.Ends,[string[]]@('160.79.104.10'))
        }
        $lan='192.168.0.50'
        Assert-Equal 'bypass: through the tunnel' (Get-Verdict (New-TestRow '100.77.1.255' '203.0.113.9')) 0
        Assert-Equal 'bypass: this computer' (Get-Verdict (New-TestRow '127.0.0.1' '127.0.0.1')) 0
        Assert-Equal 'bypass: single site' (Get-Verdict (New-TestRow $lan '198.18.5.10')) 2
        Assert-Equal 'bypass: range edges' "$(Get-Verdict (New-TestRow $lan '198.18.6.0'))$(Get-Verdict (New-TestRow $lan '198.18.6.255'))" '22'
        Assert-Equal 'bypass: neighbours are leaks' "$(Get-Verdict (New-TestRow $lan '198.18.5.9'))$(Get-Verdict (New-TestRow $lan '198.18.5.11'))$(Get-Verdict (New-TestRow $lan '198.18.5.255'))$(Get-Verdict (New-TestRow $lan '198.18.7.0'))" '1111'
        Assert-Equal 'bypass: below and above all ranges' "$(Get-Verdict (New-TestRow $lan '1.1.1.1'))$(Get-Verdict (New-TestRow $lan '223.255.255.255'))" '11'
        Assert-Equal 'bypass: IPv4 inside an IPv6 socket' "$(Get-Verdict (New-TestRow $lan '198.18.5.10' -V6) -V6)$(Get-Verdict (New-TestRow $lan '203.0.113.9' -V6) -V6)" '21'
        Assert-Equal 'bypass: real IPv6 is a leak' (Get-Verdict (New-TestRow '2001:db8::5' '2001:db8::9' -V6) -V6) 1
        $udp=New-TestRow $lan '0.0.0.0' -Udp
        Assert-Equal 'udp: helper is only watched' (Get-Verdict $udp -Udp) 3
        Assert-Equal 'udp: helper with unknown file is only watched' (Get-Verdict $udp ([Zaslon.AppProcess]@{Name='x';Child=$true}) -Udp) 3
        Assert-Equal 'udp: guarded program is only watched' (Get-Verdict $udp ([Zaslon.AppProcess]@{Name='Helper';Path='C:\Apps\Helper.exe'}) -Udp) 3
        Assert-Equal 'udp: program without its own rule is an alarm' "$(Get-Verdict $udp ([Zaslon.AppProcess]@{Name='claude';Path='C:\Other\claude.exe'}) -Udp)$(Get-Verdict $udp ([Zaslon.AppProcess]@{Name='claude'}) -Udp)" '11'
        Assert-Equal 'udp: tunnel and this computer' "$(Get-Verdict (New-TestRow '100.77.1.255' '0.0.0.0' -Udp) -Udp)$(Get-Verdict (New-TestRow '127.0.0.1' '0.0.0.0' -Udp) -Udp)$(Get-Verdict (New-TestRow '0.0.0.0' '0.0.0.0' -Udp) -Udp)" '000'
        # настоящая таблица Windows. Только адрес туннеля: сокет на адресе Wi-Fi заметил бы установленный Заслон
        $own=@([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object { $_.Name -eq 'AmneziaVPN' -and $_.OperationalStatus -eq 'Up' } |
            ForEach-Object { $_.GetIPProperties().UnicastAddresses } | ForEach-Object Address |
            Where-Object { $_.AddressFamily -eq 'InterNetwork' -and ![ipaddress]::IsLoopback($_) })[0]
        if ($own) {
            $socket=New-Object Net.Sockets.UdpClient (New-Object Net.IPEndPoint $own,0)
            try {
                $self=[Zaslon.AppProcess]@{Id=$PID;Name='tool';Child=$true;Path='C:\Tools\tool.exe'}
                Assert-Equal 'udp: real socket raises no alarm' "$([Zaslon.AppReader]::Audit(@($self),@(),@(),$null,$null,@()).Length)|$([Zaslon.AppReader]::Watched -join ',')" '0|tool · IPv4'
                $self.Child=$false
                Assert-Equal 'udp: real socket without a rule' ([Zaslon.AppReader]::Audit(@($self),@(),@(),$null,$null,@()) -join ',') 'tool · UDP · IPv4'
            } finally { $socket.Close() }
        }
        Assert-Equal 'bypass: Claude address is a leak' (Get-Verdict (New-TestRow $lan '160.79.104.10')) 1
        Assert-Equal 'bypass: selected app is a leak' (Get-Verdict (New-TestRow $lan '198.18.5.10') ([Zaslon.AppProcess]@{Name='claude';Path='C:\Apps\claude.exe'})) 1
        Assert-Equal 'bypass: guarded file is a leak' (Get-Verdict (New-TestRow $lan '198.18.5.10') ([Zaslon.AppProcess]@{Name='Helper';Child=$true;Path='C:\Apps\Helper.exe'})) 1
        Assert-Equal 'bypass: unknown file is a leak' (Get-Verdict (New-TestRow $lan '198.18.5.10') ([Zaslon.AppProcess]@{Name='x';Child=$true})) 1
        Assert-Equal 'bypass: not allowed by user' "$(Get-Verdict (New-TestRow $lan '198.18.5.10') $helper $null)$(Get-Verdict (New-TestRow $lan '198.18.5.10') $helper (New-SpanSet @()))" '11'
    }
    # Локальная коллекция повторяет Add/Item/Remove. Системные правила не открываются.
    $store=[pscustomobject]@{Data=@{}; History=@(); Policy=$true}
    $store | Add-Member ScriptMethod Add { param($r) if (!$this.History.Count) { Start-Sleep -Milliseconds 65 };$this.History+='add';$this.Data[$r.Name]=$r }
    $store | Add-Member ScriptMethod Remove { param($n) $this.History+='remove';$this.Data.Remove($n) }
    $store | Add-Member ScriptMethod Item { param($n) $this.Data[$n] }
    $firewall=@{Rules=$store}
    function Get-NetFirewallRule {
        param($PolicyStore,$Group,$ErrorAction)
        if (!$store.Policy) { return }
        foreach ($r in $store.Data.Values) {
            if ($r.Grouping -eq $Group) { [pscustomobject]@{Enabled='True';Action='Block';PrimaryStatus='OK';DisplayName=$r.Name} }
        }
    }
    $state=New-AppState
    $pair=@($id,'S-1-15-2-123456-234567-345678-456789-567890-678901-789012')
    function Test-RuleTransition($filter) { Sync-AppRules $pair $filter $firewall @($store.Data.Values) $state }
    Test-RuleTransition '*'
    Assert-Equal 'initial hold' $state.Count 4
    $store.History=@()
    Test-RuleTransition $source
    Assert-Equal 'verify replacements before removing old' ($store.History -join '/') 'add/add/add/add/remove/remove/remove/remove'
    Assert-Equal 'timed active writes' ($state.RuleTicks -gt 0) $true
    $state.RuleTicks=0L
    Test-RuleTransition $source
    Assert-Equal 'no rewrites' $state.Changed 0
    Assert-Equal 'no credit for unchanged rules' $state.RuleTicks 0
    $bad=@($store.Data.Values)[0]
    $bad.Enabled=$false
    Test-RuleTransition $source
    Assert-Equal 'repair disabled' $state.Changed 1
    $store.Remove(@($store.Data.Keys)[0])
    Test-RuleTransition $source
    Assert-Equal 'repair removed' $state.Changed 1
    $store.Policy=$false
    $state.RuleTicks=0L
    Assert-Equal 'ineffective policy fails' (Test-Throws {Test-RuleTransition '*'}) $true
    Assert-Equal 'previous rules still present' $store.Data.Count 8
    Assert-Equal 'unverified change gets no credit' $state.RuleTicks 0
    $store.Policy=$true
    Test-RuleTransition '*'
    Assert-Equal 'recover' $store.Data.Count 4
    Sync-AppRules @() '*' $firewall @($store.Data.Values) $state
    Assert-Equal 'empty list' $store.Data.Count 0

    # Фоновая сверка политики: такт не ждет, старые правила живут до подтверждения новых.
    function Wait-AppJob($s,$key) { $limit=(Get-Date).AddSeconds(10); while ($s.Jobs[$key] -and !$s.Jobs[$key].Async.IsCompleted -and (Get-Date) -lt $limit) { Start-Sleep -Milliseconds 50 } }
    function Set-PolicyAnswer($s,[string[]]$names) { $s.PolicyReader=[scriptblock]::Create('param($g) ' + (($names | ForEach-Object { "'$_'" }) -join ',')) }
    $bg=New-AppState
    $bg.Async=$true
    function Sync-Background($filter) { Sync-AppRules $pair $filter $firewall @($store.Data.Values) $bg }
    Set-PolicyAnswer $bg @()
    Sync-Background '*'
    Assert-Equal 'background: rules added at once' $store.Data.Count 4
    Assert-Equal 'background: check started, not awaited' ([bool]$bg.Jobs['policy']) $true
    Wait-AppJob $bg 'policy'
    Assert-Equal 'background: missing policy fails' (Test-Throws { Sync-Background '*' }) $true
    Set-PolicyAnswer $bg @($store.Data.Keys)
    Sync-Background '*'
    Wait-AppJob $bg 'policy'
    Sync-Background '*'
    Assert-Equal 'background: confirmed' $bg.Verified $true
    Set-PolicyAnswer $bg @()
    Sync-Background $source
    Assert-Equal 'background: old rules kept until confirmed' $store.Data.Count 8
    Wait-AppJob $bg 'policy'
    Set-PolicyAnswer $bg @($store.Data.Keys)
    Assert-Equal 'background: unconfirmed new rules fail, old stay' "$(Test-Throws { Sync-Background $source })|$($store.Data.Count)" 'True|8'
    Sync-Background $source
    Wait-AppJob $bg 'policy'
    Sync-Background $source
    Assert-Equal 'background: old removed after confirmation' $store.Data.Count 4
    # Среда Codex: сотни файлов. Смена состояния не должна переписывать их правила и останавливать такт.
    & {
        $store.Data.Clear()
        [AppDomain]::CurrentDomain.SetData('zaslon-test-rules',$store.Data)
        $AppPolicyReader={ param($g) @([AppDomain]::CurrentDomain.GetData('zaslon-test-rules').Clone().Keys) }
        function Get-ZaslonFwRule { @($store.Data.Values) }
        function Get-Fw { $firewall }
        $codex='C:\Program Files\WindowsApps\OpenAI.CodexPrimaryRuntime.v26-1-1-0_26.1.1.0_x64__aaa'
        $big=New-AppState
        $big.Async=$true
        $big.Targets=@('C:\Program Files\WindowsApps\OpenAI.Codex_1.0.0.0_x64__bbb\app\Codex.exe')+@(1..20 | ForEach-Object { "$codex\tool$_.exe" })
        function Get-RuntimeRule { @($store.Data.Values | Where-Object ApplicationName -like "$codex*") }
        function Step-Barrier($s,$filter) {
            $store.History=@()
            Set-AppBarrier $s $filter
            foreach ($job in $s.Jobs['policy'],$s.Runtime.Jobs['policy']) { if ($job) { [void]$job.Async.AsyncWaitHandle.WaitOne(10000) } }
            $store.History.Count
        }
        # Повторяет такты, пока есть работа; возвращает наибольшее число записей за такт.
        function Complete-Barrier($s,$filter) {
            $most=0
            foreach ($i in 1..60) {
                $most=[math]::Max($most,(Step-Barrier $s $filter))
                if (!$store.History.Count -and !$s.Runtime.Pending -and !$s.Runtime.Jobs['policy']) { break }
            }
            $most
        }
        $first=Step-Barrier $big '*'
        Assert-Equal 'runtime: main app first, runtime in portions' "$first|$((Get-RuntimeRule).Count)" '10|8'
        $most=Complete-Barrier $big '*'
        Assert-Equal 'runtime: portion limit kept, all files covered' "$($most -le 8)|$((Get-RuntimeRule).Count)" 'True|40'
        $most=Complete-Barrier $big $source
        Assert-Equal 'runtime: tunnel address applied in portions' "$($most -le 12)|$(@(Get-RuntimeRule | Where-Object LocalAddresses -eq $source).Count)|$($store.Data.Count)" 'True|40|42'
        $names=(Get-RuntimeRule | ForEach-Object Name | Sort-Object) -join ','
        foreach ($filter in '*',$source,'*') { $null=Complete-Barrier $big $filter }
        Assert-Equal 'runtime: hold and release leave runtime rules alone' ((Get-RuntimeRule | ForEach-Object Name | Sort-Object) -join ',') $names
        Assert-Equal 'runtime: hold still closes the main app' (@($store.Data.Values | Where-Object { $_.ApplicationName -like '*Codex.exe' -and $_.LocalAddresses -eq '*' }).Count) 2
        $again=New-AppState
        $again.Async=$true
        $again.Targets=$big.Targets
        $null=Complete-Barrier $again '*'
        Assert-Equal 'runtime: restart keeps confirmed rules' ((Get-RuntimeRule | ForEach-Object Name | Sort-Object) -join ',') $names
        $store.Data.Remove((Get-RuntimeRule)[0].Name)
        $null=Complete-Barrier $again '*'
        Assert-Equal 'runtime: removed rule restored at once' (Get-RuntimeRule).Count 40
        $other=Get-BlockedSources @('100.77.9.9')
        $covered=$true
        foreach ($i in 1..60) {
            $null=Step-Barrier $again $other
            if (@(Get-RuntimeRule | Group-Object { "$($_.Direction)|$($_.ApplicationName)" }).Count -ne 40) { $covered=$false }
            if (!$store.History.Count -and !$again.Runtime.Pending -and !$again.Runtime.Jobs['policy']) { break }
        }
        Assert-Equal 'runtime: new tunnel address never leaves a file uncovered' "$covered|$(@(Get-RuntimeRule | Where-Object LocalAddresses -eq $other).Count)|$((Get-RuntimeRule).Count)" 'True|40|40'
        $again.Targets=@()
        $most=Complete-Barrier $again $other
        Assert-Equal 'runtime: empty list clears rules in portions' "$($most -le 10)|$($store.Data.Count)" 'True|0'
        [AppDomain]::CurrentDomain.SetData('zaslon-test-rules',$null)
    }
    $scan=New-AppState
    $scan.Async=$true
    $ProtectedApps='^(explorer)$'; $NeverClose='amnezia'
    Update-AppTargets $scan @('Demo') @() $now
    Assert-Equal 'background scan: not awaited' "$([bool]$scan.Jobs['scan'])|$(@($scan.Installed | Where-Object { $_ }).Count)" 'True|0'
    Wait-AppJob $scan 'scan'
    Update-AppTargets $scan @('Demo') @() $now
    Assert-Equal 'background scan: result applied' (@($scan.Installed) -contains 'C:\Apps\Demo.exe') $true
    Assert-Equal 'no UDP proof without socket' (Test-UdpDrop @{Type='Udp';Outcome='Silent'}) $false
    Assert-Equal 'answered is never denied' (Test-UdpDrop @{Type='Udp';Outcome='Answered';Client=$true}) $false
}
