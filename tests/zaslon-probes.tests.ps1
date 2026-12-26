# Воспроизводим два разных тайм-аута без обращения к сети и брандмауэру.
& {
    . (Join-Path $Folder 'zaslon-apps.ps1')
    $ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $Folder 'zaslon.ps1'),[ref]$null,[ref]$null)
    foreach($fn in $ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and
            $n.Name -in 'Complete-LeakTest','Show-Note','Get-StatusView','Get-NetworkFingerprint',
            'Step-LeakTest','Stop-LeakTest','Get-ProbeOutcome','Get-VpnDns','Get-ProbeTargets','Step-DnsHole'},$true)){
        . ([scriptblock]::Create($fn.Extent.Text))
    }
    function Write-ZaslonLog {}
    function Test-ClaudeReady { $false }
    function Get-CountryName($c) { $c }
    function Get-AppName($a) { $a }
    $SelfTest=$true
    $Mock=$false
    $now=Get-Date
    # Медленная смена 66 правил не равна сну. Пауза или зависание по-прежнему закрывают сеть.
    $work=[TimeSpan]::FromSeconds(5).Ticks
    Assert-Equal 'startup' (Test-TickGap $null $now 0) $false
    Assert-Equal 'slow firewall writes' (Test-TickGap $now $now.AddSeconds(8) $work) $false
    Assert-Equal 'sleep during writes' (Test-TickGap $now $now.AddSeconds(12) $work) $true
    Assert-Equal 'stall without progress' (Test-TickGap $now $now.AddSeconds(7) 0) $true
    Assert-Equal 'clock rollback' (Test-TickGap $now $now.AddSeconds(-1) $work) $true
    Assert-Equal 'inconsistent timer' (Test-TickGap $now $now.AddSeconds(4) $work) $true
    Assert-Equal 'boundary' (Test-TickGap $now $now.AddSeconds(6) 0) $false
    # Счетчик бодрствования отличает сон от задержки самой программы
    $sec=[TimeSpan]::TicksPerSecond
    Assert-Equal 'awake: usual tick' (Test-TickGap $now $now.AddSeconds(1) 0 $sec) $false
    Assert-Equal 'awake: stalled program is not sleep' (Test-TickGap $now $now.AddSeconds(21) 0 (21*$sec)) $false
    Assert-Equal 'awake: too long stall' (Test-TickGap $now $now.AddSeconds(62) 0 (62*$sec)) $true
    Assert-Equal 'awake: long own work' (Test-TickGap $now $now.AddSeconds(70) (65*$sec) (70*$sec)) $false
    Assert-Equal 'awake: short sleep' (Test-TickGap $now $now.AddSeconds(8) 0 (2*$sec)) $true
    Assert-Equal 'awake: clock moved forward' (Test-TickGap $now $now.AddMinutes(10) 0 $sec) $true
    Assert-Equal 'awake: clock moved back' (Test-TickGap $now $now.AddSeconds(-5) 0 $sec) $true
    # Задержка не старит проверки, но запас ограничен минутой между настоящими ответами
    $lagRun=@{LastTick=$now;PulseAt=$now.AddSeconds(-1);LeakAt=$now.AddSeconds(-5);CountryOkAt=$now.AddSeconds(-20);CountrySince=[datetime]::MinValue;Lag=0.0}
    Assert-Equal 'lag: usual tick shifts nothing' "$(Add-TickLag $lagRun $now.AddSeconds(2))|$(($now-$lagRun.PulseAt).TotalSeconds)" 'True|1'
    Assert-Equal 'lag: checks keep their age' "$(Add-TickLag $lagRun $now.AddSeconds(21))|$(($now.AddSeconds(21)-$lagRun.PulseAt).TotalSeconds)|$(($now.AddSeconds(21)-$lagRun.CountryOkAt).TotalSeconds)" 'True|2|21'
    Assert-Equal 'lag: unset time stays unset' ($lagRun.CountrySince -eq [datetime]::MinValue) $true
    $lagRun.LastTick=$now.AddSeconds(21)
    $null=Add-TickLag $lagRun $now.AddSeconds(51)
    $lagRun.LastTick=$now.AddSeconds(51)
    Assert-Equal 'lag: limit without real answers' (Add-TickLag $lagRun $now.AddSeconds(81)) $false
    # Профили брандмауэра читаются в фоне
    & {
        function Wait-Profiles { if ($p.Apps.Jobs['profiles']) { [void]$p.Apps.Jobs['profiles'].Async.AsyncWaitHandle.WaitOne(10000) } }
        $p=@{Apps=New-AppState;Policy=@()}
        $slow={ param($g,$k) Start-Sleep -Milliseconds 700 }
        $watch=[Diagnostics.Stopwatch]::StartNew()
        Step-FirewallProfiles $p $now $slow
        Assert-Equal 'profiles: tick does not wait' "$($watch.ElapsedMilliseconds -lt 600)|$($p.PolicyPending)" 'True|True'
        Wait-Profiles
        Step-FirewallProfiles $p $now.AddSeconds(1) $slow
        Assert-Equal 'profiles: confirmed' "$($p.PolicyPending)|$($p.Policy.Count)|$(($p.NextPolicy-$now).TotalSeconds)" 'False|0|11'
        # сеть сменилась, пока шел запрос: старый ответ ее не подтверждает
        $ok={ param($g,$k) }
        Step-FirewallProfiles $p $now.AddSeconds(11) $ok
        $p.PolicyPending=$true; $p.PolicySince=$now.AddSeconds(12)
        Wait-Profiles
        Step-FirewallProfiles $p $now.AddSeconds(13) $ok
        Assert-Equal 'profiles: answer for the old network' "$($p.PolicyPending)|$([bool]$p.Apps.Jobs['profiles'])" 'True|True'
        Wait-Profiles
        Step-FirewallProfiles $p $now.AddSeconds(14) $ok
        Assert-Equal 'profiles: answer for the new network' $p.PolicyPending $false
        # одна неудача терпима, минута без ответа – нет
        $bad={ param($g,$k) throw 'прервано' }
        Step-FirewallProfiles $p $now.AddSeconds(24) $bad
        Wait-Profiles
        Assert-Equal 'profiles: one failure tolerated' (Test-Throws { Step-FirewallProfiles $p $now.AddSeconds(25) $bad }) $false
        Assert-Equal 'profiles: retried in a second' ($p.NextPolicy -eq $now.AddSeconds(26)) $true
        foreach ($i in 26,50,74) { Step-FirewallProfiles $p $now.AddSeconds($i) $bad; Wait-Profiles }
        Assert-Equal 'profiles: no answer for a minute' (Test-Throws { Step-FirewallProfiles $p $now.AddSeconds(76) $bad }) $true
        Wait-Profiles
        $ban={ param($g,$k) 'групповая политика отключает правила Заслона' }
        Assert-Equal 'profiles: failure stands until an answer' (Test-Throws { Step-FirewallProfiles $p $now.AddSeconds(78) $ban }) $true
        Wait-Profiles
        Step-FirewallProfiles $p $now.AddSeconds(79) $ok
        Assert-Equal 'profiles: answer ends the failure' ($p.Policy -join ',') 'групповая политика отключает правила Заслона'
        Step-FirewallProfiles $p $now.AddSeconds(89) $ok
        Wait-Profiles
        Step-FirewallProfiles $p $now.AddSeconds(90) $ok
        Assert-Equal 'profiles: ban lifted by a full answer' @($p.Policy | Where-Object { $_ }).Count 0
        Step-FirewallProfiles $p $now.AddMinutes(30) $ok
        Assert-Equal 'profiles: asked again after a pause' $p.PolicyPending $true
        Wait-Profiles
        $hold=@{Mode='Protect';Tunnel=@('100.97.0.2');LeakFound=@();PolicyPending=$true;LinkVerified=$true}
        $f=New-Facts; $f.VpnUp=$f.LockOk=$f.Online=$true
        Assert-Equal 'profiles: programs wait for the answer' (Get-AppHold $hold $f @{} $now) 'Жду проверки брандмауэра Windows'
    }
    Initialize-AppReader
    Assert-Equal 'clock available' ([Zaslon.AppReader]::AwakeTicks() -gt 0) $true
    Assert-Equal 'hung write' ([Zaslon.AppReader]::RuleWriteTicks(1)) 0
    Assert-Equal 'missing clock' ([Zaslon.AppReader]::RuleWriteTicks(0)) 0
    $Config=@{PulseSeconds=3;LeakTestSeconds=10;CheckCountry=$true;AllowedCountries=@('KZ');CloseApps=@('Demo')}
    $run=@{Mode='Protect';Tunnel=@('100.97.0.2');CountryOkAt=$now;PulseAt=$now;LinkVerified=$true
        Apps=New-AppState;LeakFound=@();LeakProof='Proven';LeakAt=$now
        Events=(New-Object System.Collections.Generic.List[object]);Notes=(New-Object System.Collections.Generic.List[string])}
    $facts=New-Facts
    $facts.ServerCount=1
    $facts.VpnUp=$facts.LockOk=$facts.Online=$true
    $palette=@{Green='green';Orange='orange'}
    $marks=@{Check='check';Bang='warn'}
    $tests=@(@{Type='Tcp';Kind='TCP';Outcome='Denied'},@{Type='Udp';Kind='UDP';Outcome='Denied'},
        @{Type='Tcp';Kind='роутер';Control=$true;Outcome='Silent'})
    $run.Apps.Hold=''
    $run.Apps.Shared=2
    Assert-Equal 'shared alone not an alarm' (Get-StatusView).Color green
    $run.Apps.Missing=@('demo')
    Assert-Equal 'missing still warns' (Get-StatusView).Color orange
    $run.Apps.Missing=@()
    Complete-LeakTest (Get-LeakVerdict $tests)
    Assert-Equal 'silent router alone keeps tunnel' (Get-AppHold $run $facts $Config (Get-Date)) ''
    Assert-Equal 'router not credited as answered' ($run.LeakProof -eq 'Proven') $false
    Assert-Equal 'fast retry for router' (($run.LeakDue-$run.LeakAt).TotalSeconds -le 2) $true
    $tests[1].Outcome='Silent'
    $before=$run.LeakAt
    Complete-LeakTest (Get-LeakVerdict $tests)
    Assert-Equal 'one unfinished check is repeated, not punished' (Get-AppHold $run $facts $Config (Get-Date)) ''
    Assert-Equal 'unfinished check is not fresh proof' "$($run.LeakAt -eq $before)|$(($run.LeakDue-(Get-Date)).TotalSeconds -le 1)" 'True|True'
    Complete-LeakTest (Get-LeakVerdict $tests)
    $hold=Get-AppHold $run $facts $Config (Get-Date)
    Assert-Equal 'UDP silence blocks' ([bool]$hold) $true
    Assert-Equal 'specific diagnostic' ($hold -match 'UDP') $true
    Assert-Equal 'fast retry for missing proof' (($run.LeakDue-$run.LeakAt).TotalSeconds -le 2) $true
    $run.Apps.Hold=$hold
    Assert-Equal 'real hold warns' (Get-StatusView).Color orange
    $tests[1].Outcome='Answered'
    Complete-LeakTest (Get-LeakVerdict $tests)
    Assert-Equal 'leak blocks' ([bool](Get-AppHold $run $facts $Config (Get-Date))) $true
    Assert-Equal 'leak requests repair' $run.ForceRelock $true
    $tests[1].Outcome='Denied'
    $tests[2].Outcome='Answered'
    Complete-LeakTest (Get-LeakVerdict $tests)
    Assert-Equal 'normal interval after recovery' ([math]::Round(($run.LeakDue-$run.LeakAt).TotalSeconds)) 10
    Assert-Equal 'recovered' (Get-AppHold $run $facts $Config (Get-Date)) ''
    $tests[2].Outcome='Silent'
    Complete-LeakTest (Get-LeakVerdict $tests)
    $run.LeakAt=(Get-Date).AddMinutes(-1)
    Assert-Equal 'router timeout cannot mask stale test' ([bool](Get-AppHold $run $facts $Config (Get-Date))) $true
    $run.LeakAt=Get-Date
    $run.LeakProof=''
    Assert-Equal 'no stale proof on change' ([bool](Get-AppHold $run $facts $Config (Get-Date))) $true
    # Без прежнего подтверждения поблажки нет
    $run.LeakProof=''; $run.LeakStats=$null; $run.LeakDoubt=$false
    $tests[1].Outcome='Silent'
    Complete-LeakTest (Get-LeakVerdict $tests)
    Assert-Equal 'first check in a network must prove the block' ([bool](Get-AppHold $run $facts $Config (Get-Date))) $true
    # Найденная утечка закрывает сеть сразу
    $run.LeakProof='Proven'; $run.LeakStats=@{Proof='Proven'}; $run.LeakDoubt=$false
    $tests[1].Outcome='Answered'
    Complete-LeakTest (Get-LeakVerdict $tests)
    Assert-Equal 'real leak has no second chance' ([bool](Get-AppHold $run $facts $Config (Get-Date))) $true
    $tests[1].Outcome='Denied'
    $run.LeakFound=@()
    # Каждой пробе нужна своя исходящая блокировка после отправки.
    & {
        $stamp=[datetime]::UtcNow.AddSeconds(-1)
        $time=$stamp.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
        $item="<item><header><timeStamp>$time</timeStamp><ipVersion>FWP_IP_VERSION_V4</ipVersion><ipProtocol>17</ipProtocol><localAddrV4>192.0.2.8</localAddrV4><localPort>50123</localPort><remoteAddrV4>192.0.2.1</remoteAddrV4><remotePort>53</remotePort><appId><asString>app</asString></appId></header><type>FWPM_NET_EVENT_TYPE_PUBLIC_CLASSIFY_DROP</type><classifyDrop><msFwpDirection>MS_FWP_DIRECTION_OUT</msFwpDirection></classifyDrop></item>"
        $other=$item.Replace('192.0.2.1','203.0.113.7').Replace('50123','50124').Replace('PUBLIC_','')
        $lan=@{Type='Udp';Kind='router';Lan=$true;Outcome='Silent';Local='192.0.2.8';LocalPort=50123;Remote='192.0.2.1';Port=53;SentUtc=$stamp.AddMilliseconds(-2)}
        $wan=$lan.Clone()
        $wan.Kind='internet'; $wan.Lan=$false; $wan.Remote='203.0.113.7'; $wan.LocalPort=50124
        function Read-Sample($items) { ([xml]"<netEvents>$items</netEvents>").netEvents.item }
        Assert-Equal 'matching public drop' (Test-UdpDrop $lan (Read-Sample $item)) $true
        Assert-Equal 'matching private drop' (Test-UdpDrop $wan (Read-Sample $other)) $true
        foreach($pair in @(@('192.0.2.8','192.0.2.9'),@('192.0.2.1','192.0.2.2'),@('50123','50125'),@('53<','54<'),
            @('17<','6<'),@('DIRECTION_OUT','DIRECTION_IN'),@('CLASSIFY_DROP','CLASSIFY_ALLOW'),@('VERSION_V4','VERSION_V6'),
            @('>app<','><'),@($time,'invalid'),@($time,$stamp.AddMinutes(1).ToString('yyyy-MM-ddTHH:mm:ss.fffZ')))){
            Assert-Equal "reject $($pair[0])" (Test-UdpDrop $lan (Read-Sample $item.Replace($pair[0],$pair[1]))) $false
        }
        $late=$lan.Clone(); $late.SentUtc=$stamp.AddMilliseconds(1)
        Assert-Equal 'same port before send' (Test-UdpDrop $late (Read-Sample $item)) $false
        Assert-Equal 'cannot join unrelated fields' (Test-UdpDrop $lan (Read-Sample ($item.Replace('50123','50124')+$other.Replace('50124','50123')))) $false
        $probes=@($lan,$wan,@{Type='Tcp';Kind='TCP';Outcome='Denied'},@{Type='Tcp';Control=$true;Outcome='Answered'})
        function Set-Sample($xml,$code=0) {
            $run.LeakJob.Reader=[pscustomobject]@{HasExited=$true;ExitCode=$code}
            $run.LeakJob.Output=[Threading.Tasks.Task]::FromResult([string]$xml)
        }
        function Start-UdpRead($Job) {}
        $run.LeakJob=@{Started=Get-Date;Probes=$probes}
        # netsh может разорвать имя поля. Такой XML отбрасываем целиком.
        $broken="<netEvents>$item$other<serviceS" + [char]10 + 'ids/></netEvents>'
        Set-Sample $broken
        Step-LeakTest
        Assert-Equal 'split XML never proves a block' "$([bool]$lan.DropConfirmed)|$([bool]$wan.DropConfirmed)" 'False|False'
        # Передаем обработчику синтетическое событие FWPM_NET_EVENT2 без открытия сеанса Windows.
        if ([IntPtr]::Size -eq 8) {
            $api=[Zaslon.UdpDrops]
            $eventType=$api.GetNestedType('NetEvent','NonPublic')
            $callback=$api.GetMethod('OnEvent',[Reflection.BindingFlags]'NonPublic,Static')
            $id=$api.GetField('appId','NonPublic,Static')
            $details=[Runtime.InteropServices.Marshal]::AllocHGlobal(48)
            $app=[Runtime.InteropServices.Marshal]::StringToHGlobalUni('demo')
            try {
                $id.SetValue($null,'demo')
                [Zaslon.UdpDrops]::Reset($true)
                [Runtime.InteropServices.Marshal]::WriteInt16($details,8,48)
                [Runtime.InteropServices.Marshal]::WriteInt32($details,24,0x3901)
                [Runtime.InteropServices.Marshal]::WriteInt32($details,28,0)
                $e=[Activator]::CreateInstance($eventType)
                $e.type=3; $e.flags=0x13f; $e.protocol=17; $e.port=50123; $e.destination=53
                $e.local=3221225992; $e.remote=3221225985
                $e.app=$app; $e.details=$details; $e.size=8; $e.time=$stamp.ToFileTimeUtc()
                function Send-Event { $callback.Invoke($null,@([IntPtr]::Zero,$e)) }
                function Test-Seen { [Zaslon.UdpDrops]::Seen($lan.Local,$lan.LocalPort,$lan.Remote,$lan.Port,$lan.SentUtc) }
                foreach ($key in 'type','flags','protocol','port','destination','local','remote','time','size') {
                    $saved=$e.$key
                    $e.$key=1
                    Send-Event
                    Assert-Equal "native rejects wrong $key" (Test-Seen) $false
                    $e.$key=$saved
                }
                $id.SetValue($null,'peer')
                Send-Event
                Assert-Equal 'native rejects wrong app' (Test-Seen) $false
                $id.SetValue($null,'demo')
                [Runtime.InteropServices.Marshal]::WriteInt32($details,24,0x3900)
                Send-Event
                Assert-Equal 'native rejects incoming' (Test-Seen) $false
                [Runtime.InteropServices.Marshal]::WriteInt32($details,24,0x3901)
                Send-Event
                $run.LeakJob.Native=$true
                Set-Sample $broken
                Step-LeakTest
                Assert-Equal 'direct proof survives broken XML only for matching socket' "$($lan.DropConfirmed)|$([bool]$wan.DropConfirmed)" 'True|False'
                Set-Sample "<netEvents>$other</netEvents>"
                Step-LeakTest
                Assert-Equal 'reserve completes missing proof' $wan.DropConfirmed $true
                $e.port=50124
                $e.remote=3405803783
                Send-Event
                $lan.DropConfirmed=$wan.DropConfirmed=$false
                Set-Sample $broken
                $run.LeakJob.Started=(Get-Date).AddSeconds(-5)
                Step-LeakTest
                Assert-Equal 'both direct proofs survive malformed reserve at deadline' $run.LeakProof 'Proven'
                $lan.Outcome=$wan.Outcome='Silent'
                Assert-Equal 'native stops at cancellation' (Test-Seen) $false
                [Zaslon.UdpDrops]::Reset($true)
                Assert-Equal 'native cleared at cancellation' (Test-Seen) $false
            } finally {
                [Zaslon.UdpDrops]::Reset($false)
                $id.SetValue($null,$null)
                [Runtime.InteropServices.Marshal]::FreeHGlobal($app)
                [Runtime.InteropServices.Marshal]::FreeHGlobal($details)
            }
            $lan.DropConfirmed=$wan.DropConfirmed=$false
            $run.LeakJob=@{Started=Get-Date;Probes=$probes}
        }
        Set-Sample "<netEvents>$item</netEvents>" 1
        Step-LeakTest
        Set-Sample "<netEvents>$item"
        Step-LeakTest
        Assert-Equal 'failed reads prove nothing' ([bool]$lan.DropConfirmed) $false
        Set-Sample "<netEvents>$item</netEvents>"
        Step-LeakTest
        Assert-Equal 'only router confirmed early' "$($lan.DropConfirmed)|$([bool]$wan.DropConfirmed)" 'True|False'
        $run.LeakJob.Started=(Get-Date).AddSeconds(-5)
        Set-Sample "<netEvents>$other</netEvents>"
        Step-LeakTest
        Assert-Equal 'two independent snapshots suffice' $run.LeakProof 'Proven'
        $lan.Outcome='Silent'; $wan.Outcome='Silent'
        $wan.Task=[Threading.Tasks.Task]::FromResult(1)
        $run.LeakJob=@{Started=Get-Date;Probes=$probes}
        Step-LeakTest
        Assert-Equal 'answer wins now despite saved drops' "$($run.LeakProof)|$([bool]$run.LeakJob)|$([bool](Get-AppHold $run $facts $Config (Get-Date)))" 'Leak|False|True'
        $lan.Outcome=$wan.Outcome='Silent'
        $wan.Task=$null; $lan.DropConfirmed=$wan.DropConfirmed=$false
        $reader=[pscustomobject]@{HasExited=$false;Killed=$false;Disposed=$false}
        $reader | Add-Member ScriptMethod Kill { $this.Killed=$true }
        $reader | Add-Member ScriptMethod Dispose { $this.Disposed=$true }
        $run.LeakJob=@{Started=(Get-Date).AddSeconds(-5);Probes=$probes;Reader=$reader}
        Step-LeakTest
        Assert-Equal 'hung reader cannot extend deadline' "$($run.LeakProof)|$([bool]$run.LeakJob)|$($reader.Killed)|$($reader.Disposed)" 'Unknown|False|True|True'
        Assert-Equal 'no inherited proof in new job' ([bool](Get-AppHold $run $facts $Config (Get-Date))) $true
        $run.LeakJob=@{Started=Get-Date;Probes=$probes}
        Set-Sample "<netEvents>$item$other</netEvents>"
        Stop-LeakTest
        Assert-Equal 'cancel discards unprocessed snapshot' "$($lan.DropConfirmed)|$($wan.DropConfirmed)|$([bool]$run.LeakJob)" 'False|False|False'
    }
    $run.LeakFound=@()
    # Опоздавшая проверка не дает вывода
    $run.LeakProof='Proven'
    $run.LeakJob=@{Started=(Get-Date).AddSeconds(-26);Probes=@(@{Type='Udp';Kind='UDP';Outcome='Silent'})}
    Step-LeakTest
    Assert-Equal 'late check restarted without a verdict' "$($run.LeakProof)|$([bool]$run.LeakJob)|$($run.LeakDue -le (Get-Date))" 'Proven|False|True'
    # Свежесть считается на начало такта, но настоящая остановка проверок по-прежнему закрывает сеть
    $run.PulseAt=(Get-Date).AddSeconds(-13); $run.LeakAt=Get-Date
    Assert-Equal 'own work does not age the checks' (Get-AppHold $run $facts $Config $run.PulseAt.AddSeconds(3)) ''
    Assert-Equal 'stopped checks still close' ([bool](Get-AppHold $run $facts $Config (Get-Date))) $true
    $run.PulseAt=Get-Date
    # DNS самого VPN: порт 53 открыт на всех картах
    & {
        $Config.VpnAdapter='vpn'
        $run.Net=@(@{Name='vpn';Up=$true;Dns=@('100.64.0.1','8.8.4.4','10.8.0.1')},@{Name='wifi';Up=$true;Dns=@('192.168.1.1');IPv4=@('192.168.1.2');Gateway=@('192.168.1.1')})
        Assert-Equal 'only public DNS of the VPN' ((Get-VpnDns) -join ',') '8.8.4.4'
        Assert-Equal 'VPN DNS is never a leak target' ((Get-ProbeTargets 4) -join ',') '1.0.0.1,9.9.9.9,208.67.222.222'
        function Get-PhysicalNic($n) { $n | Where-Object { $_.Name -eq 'wifi' } }
        $asked=New-Object System.Collections.Generic.List[string]
        $answer=[Threading.Tasks.Task]::FromResult(0)
        function New-LeakProbe($Type,$Kind,$Local,$Remote,$Port) { $asked.Add("$Type $Local $Remote $Port"); @{Task=$answer;Outcome='Silent';Remote=$Remote} }
        $t=Get-Date
        $run.NextDnsHole=$t; $run.DnsHoles=@(); $run.DnsHoleJob=$null
        $events=$run.Events.Count
        Step-DnsHole $t
        Assert-Equal 'DNS probe is a bare TCP connect' ($asked -join ';') 'Tcp 192.168.1.2 8.8.4.4 53'
        Step-DnsHole $t.AddSeconds(1)
        Assert-Equal 'DNS hole found and reported once' "$($run.DnsHoles -join ',')|$($run.Events.Count-$events)" '8.8.4.4|1'
        Assert-Equal 'DNS hole does not close programs' ([bool](Get-AppHold $run $facts $Config (Get-Date)) -and $run.LeakFound.Count) $false
        Step-DnsHole $t.AddMinutes(1)
        Assert-Equal 'DNS probe is rare' $asked.Count 1
        $denied=New-Object Threading.Tasks.TaskCompletionSource[int]
        $denied.SetException((New-Object Net.Sockets.SocketException 10013))
        $answer=$denied.Task
        Step-DnsHole $t.AddMinutes(6)
        Step-DnsHole $t.AddMinutes(6)
        Assert-Equal 'closed DNS clears the warning' "$($asked.Count)|$(@($run.DnsHoles).Count)" '2|0'
        $facts.VpnUp=$false
        Step-DnsHole $t.AddMinutes(20)
        Assert-Equal 'no DNS probe without VPN' $asked.Count 2
        $facts.VpnUp=$true
    }
    $a=@{Name='vpn';Up=$true;Index=1;IPv4=@('100.97.0.2')}
    $b=@{Name='wifi';Up=$true;Index=2;IPv4=@('192.168.1.2')}
    Assert-Equal 'adapter enumeration order' (Get-NetworkFingerprint @($a,$b)) (Get-NetworkFingerprint @($b,$a))
    $old=Get-NetworkFingerprint @($a,$b)
    $b.Gateway=@('192.168.1.1')
    Assert-Equal 'changed gateway' ((Get-NetworkFingerprint @($a,$b)) -ne $old) $true
    $run.Apps.Hold=''
    $run.Apps.Error=''
    $count=$run.Events.Count
    Set-AppHoldReason $run.Apps 'UDP'
    Set-AppHoldReason $run.Apps 'UDP'
    Assert-Equal 'hold recorded once in memory' ($run.Events.Count-$count) 1
    Assert-Equal 'record hold reason' $run.Events[-1].Text 'UDP'
    Set-AppHoldReason $run.Apps ''
    Assert-Equal 'release recorded' ($run.Events[-1].Text -match 'длилась') $true
    Assert-Equal 'diagnostic includes router' ([bool]($run.Events.Text -match 'Роутер')) $true
    $tests[0].Outcome='Silent'
    1..4|ForEach-Object { Complete-LeakTest (Get-LeakVerdict $tests) }
    Assert-Equal 'TCP timeout blocks' ((Get-AppHold $run $facts $Config (Get-Date)) -match 'TCP') $true
    Assert-Equal 'bounded backoff' ($run.LeakDue-$run.LeakAt).TotalSeconds 3
    $tests[0].Outcome='Denied'
    $tests+=@{Type='Udp';Lan=$true;Kind='DNS роутера';Outcome='Silent'}
    Complete-LeakTest (Get-LeakVerdict $tests)
    Assert-Equal 'router DNS is mandatory even when control times out' ((Get-AppHold $run $facts $Config (Get-Date)) -match 'DNS') $true
    $tests[-1].Outcome='Denied'
    Complete-LeakTest (Get-LeakVerdict $tests)
    $facts.LockOk=$false
    Assert-Equal 'no bypass when firewall broken' ([bool](Get-AppHold $run $facts $Config (Get-Date))) $true
    $facts.LockOk=$true
    $facts.VpnUp=$false
    Assert-Equal 'no bypass on disconnect' ([bool](Get-AppHold $run $facts $Config (Get-Date))) $true
    $facts.VpnUp=$true
    $run.CountryOkAt=(Get-Date).AddSeconds(-31)
    Assert-Equal 'no bypass on country expiry' ([bool](Get-AppHold $run $facts $Config (Get-Date))) $true
}
