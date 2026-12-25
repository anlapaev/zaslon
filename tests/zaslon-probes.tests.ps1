# Воспроизводим два разных тайм-аута без обращения к сети и брандмауэру.
& {
    . (Join-Path $Folder 'zaslon-apps.ps1')
    $ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $Folder 'zaslon.ps1'),[ref]$null,[ref]$null)
    foreach($fn in $ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and
            $n.Name -in 'Complete-LeakTest','Show-Note','Get-StatusView','Get-NetworkFingerprint'},$true)){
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
    1..3|ForEach-Object { Complete-LeakTest (Get-LeakVerdict $tests) }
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
