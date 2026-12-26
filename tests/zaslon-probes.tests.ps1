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
