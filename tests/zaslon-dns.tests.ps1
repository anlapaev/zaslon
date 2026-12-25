# Проверки DNS без сети и без изменения Windows. Запускаются из zaslon-core.tests.ps1.
& {
    . (Join-Path $Folder 'zaslon-dns.ps1')
    $tmp = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('zaslon-dns-' + [guid]::NewGuid())))
    $dnsFile = Join-Path $tmp.FullName 'dns-restore.json'
    $watchFile = Join-Path $tmp.FullName 'dns-watch.json'
    $m = @{}
    function Reset-Fixture {
        $m.Clear()
        $m.Entries = @{}
        $m.Writes = 0
        $m.Rule = $null
        foreach ($ip in '8.8.4.4','8.8.8.8') {
            $m.Entries[$ip] = [pscustomobject]@{ServerAddress=$ip; DohTemplate=$providers[$ip]; AutoUpgrade=($ip -eq '8.8.8.8'); AllowFallbackToUdp=($ip -eq '8.8.4.4')}
        }
    }
    function Get-DnsClientDohServerAddress { $m.Entries.Values }
    function Get-DnsClientNrptRule { if ($m.Rule) { $m.Rule } }
    function Get-DnsClientNrptPolicy([switch]$Effective) { if ($m.Rule -and !$m.Ignore) { $m.Rule } }
    function Get-NetAdapter { @{ Name=$Adapter; Status='Up'; ifIndex=7 } }
    function Find-NetRoute($RemoteIPAddress) {
        $bypass = $m.Outside -eq $RemoteIPAddress
        @{ DestinationPrefix='0.0.0.0/0'; InterfaceIndex=$(if ($bypass) {3} else {7}); InterfaceAlias=$(if ($bypass) {'Wi-Fi'} else {$Adapter}) }
    }
    function Get-NetIPAddress { @{ IPAddress='192.0.2.9' } }
    function Test-DnsEndpoint($Ip,$Source) { !$m.DeadAll -and $Ip -ne $m.Dead -and $Source -eq '192.0.2.9' }
    function Get-DnsNetworkStamp { 'unchanged'; if ($m.Drift -and $m.Rule) { 'another route' } }
    function Resolve-DnsName { if (!$m.NoAnswer) { [pscustomobject]@{IPAddress=$(if ($m.IP) {$m.IP} else {'192.0.2.12'})} } }
    function Clear-DnsClientCache {}
    function Start-Sleep {}
    function Set-DnsClientDohServerAddress($ServerAddress,$DohTemplate,$AutoUpgrade,$AllowFallbackToUdp) {
        if ($m.Fail -eq $ServerAddress) { throw 'Simulated write failure' }
        $m.Writes++
        $m.Entries[$ServerAddress] = [pscustomobject]@{ServerAddress=$ServerAddress; DohTemplate=$DohTemplate; AutoUpgrade=$AutoUpgrade; AllowFallbackToUdp=$AllowFallbackToUdp}
    }
    function Add-DnsClientDohServerAddress($ServerAddress,$DohTemplate,$AutoUpgrade,$AllowFallbackToUdp) {
        if ($m.Entries.ContainsKey($ServerAddress)) { throw 'already exists' }
        Set-DnsClientDohServerAddress $ServerAddress $DohTemplate $AutoUpgrade $AllowFallbackToUdp
    }
    function Remove-DnsClientDohServerAddress($ServerAddress,$Confirm) { $m.Writes++; $m.Entries.Remove($ServerAddress) }
    function Add-DnsClientNrptRule($Namespace,$NameServers,$DisplayName) {
        if ($m.Rule) { throw 'existing policy' }
        $m.Writes++
        $m.Rule=[pscustomobject]@{Name='test-id'; NameEncoding='Disable'; DisplayName=$DisplayName; Namespace=$Namespace; NameServers=$NameServers; Comment='' }
        if ($m.NextId) { $m.Rule.Name=$m.NextId }
        $m.Rule
    }
    function Remove-DnsClientNrptRule($Name,[switch]$Force) {
        if ($Name -ne $m.Rule.Name -or !$Force) { throw 'invalid policy' }
        $m.Writes++
        $m.Rule=$null
    }
    function Run-Case($Action,$Restore='') { Invoke-DnsAction }
    try {
        Reset-Fixture
        $initial = @(Get-DnsEntries) | ConvertTo-Json -Compress
        Assert-Equal 'dns first use' (Run-Case Inspect).CanApply $true
        Assert-Equal 'dns check no setup' (Run-Case Check).CanApply $true
        Assert-Equal 'dns read only' $m.Writes 0
        $m.Outside='1.0.0.1'
        Assert-Equal 'dns vpn bypass' ((Run-Case Apply).Info -like '*вне*') $true
        $m.Outside=''
        $m.Dead='8.8.8.8'
        Assert-Equal 'dns individual server down' (Run-Case Apply).Servers[2] 'Нет ответа'
        Assert-Equal 'dns bad preflight no writes' $m.Writes 0
        $m.Dead=''
        $result=Run-Case Apply
        Assert-Equal 'dns applied' $result.Restore 'Saved'
        Assert-Equal 'dns order' ($m.Rule.NameServers -join ',') '8.8.4.4,1.0.0.1,8.8.8.8'
        Assert-Equal 'dns HTTPS strict' (Get-DnsState).Active $true
        $writes=$m.Writes
        Assert-Equal 'dns already active' (Run-Case Apply).CanApply $false
        Assert-Equal 'dns check success' (Run-Case Check).Title 'DNS через HTTPS включен'
        Assert-Equal 'dns repeat no writes' $m.Writes $writes
        $m.Rule.Name='replaced-id'
        Assert-Equal 'dns replaced policy protected' ((Run-Case Undo Saved).Info -like '*Политика*') $true
        $m.Rule.Name='test-id'
        $m.Rule.Comment='admin'
        Assert-Equal 'dns admin edit protected' ((Run-Case Undo Saved).Info -like '*Политика*') $true
        $m.Rule.Comment=''
        $m.Entries['8.8.8.8'].AllowFallbackToUdp=$true
        Assert-Equal 'dns server edit protected' ((Run-Case Undo Saved).Info -like '*изменились*') $true
        Assert-Equal 'dns conflicts no writes' $m.Writes $writes
        $m.Entries['8.8.8.8'].AllowFallbackToUdp=$false
        Assert-Equal 'dns restore' (Run-Case Undo Saved).CanApply $true
        Assert-Equal 'dns exact settings' (@(Get-DnsEntries) | ConvertTo-Json -Compress) $initial
        Assert-Equal 'dns cleaned up' (Test-Path $dnsFile) $false
        foreach ($fault in 'Drift','Ignore','NoAnswer','Fail') {
            Reset-Fixture
            $m[$fault]=if ($fault -eq 'Fail') { '1.0.0.1' } else { $true }
            $res=Run-Case Apply
            Assert-Equal "dns rollback $fault" ($res.Info -like '*восстановлены*') $true
            Assert-Equal "dns rolled back exact $fault" (@(Get-DnsEntries) | ConvertTo-Json -Compress) $initial
            Assert-Equal "dns rollback no rule $fault" ([bool]$m.Rule -or (Test-Path $dnsFile)) $false
        }
        Reset-Fixture
        $null=Run-Case Apply
        $m.Fail='8.8.4.4'
        Assert-Equal 'dns interrupted restore keeps copy' (Run-Case Undo Saved).Restore 'Saved'
        $m.Fail=''
        Assert-Equal 'dns retry restore' (Run-Case Undo Saved).CanApply $true
        Assert-Equal 'dns retry exact settings' (@(Get-DnsEntries) | ConvertTo-Json -Compress) $initial
        Reset-Fixture
        $null=Add-DnsClientNrptRule '.internal' @('10.0.0.1') 'company'
        Assert-Equal 'dns existing policy' (Run-Case Apply).CanApply $false
        Assert-Equal 'dns company policy preserved' $m.Writes 1
        Reset-Fixture
        foreach ($ip in $providers.Keys) { Set-DnsClientDohServerAddress $ip $providers[$ip] $true $false }
        $null=Add-DnsClientNrptRule '.' @($providers.Keys) $legacyName
        Assert-Equal 'dns legacy detected' (Run-Case Inspect).Restore 'Legacy'
        $null=Run-Case Enable
        $m.Rule=$null
        Assert-Equal 'watch restores legacy' (Run-Case Watch).Title 'DNS восстановлен'
        Assert-Equal 'legacy restore available' (Get-DnsState).Restore 'Legacy'
        Assert-Equal 'dns legacy restore requires matching confirmation' (Run-Case Undo Saved).Restore 'Legacy'
        Assert-Equal 'dns legacy undo' (Run-Case Undo Legacy).CanApply $true
        Assert-Equal 'dns legacy defaults' @(Get-DnsEntries | Where-Object { $_.Auto -or $_.Fallback -or !$_.Exists }).Count 0
        Assert-Equal 'dns legacy no rule' ([bool]$m.Rule) $false
        Reset-Fixture
        Assert-Equal 'no watch before consent' (Run-Case Watch).Failed $true
        Assert-Equal 'no watch without profile' (Run-Case Enable).Failed $true
        $null=Run-Case Apply
        $null=Run-Case Enable
        Assert-Equal 'watch bound to id' (Read-DnsWatch).Id $m.Rule.Name
        $writes=$m.Writes
        Assert-Equal 'healthy watch' (Run-Case Watch).Quiet $true
        Assert-Equal 'healthy no writes' $m.Writes $writes
        $m.Entries['8.8.4.4'].AutoUpgrade=$false
        $m.Entries['8.8.4.4'].AllowFallbackToUdp=$true
        $m.Outside='8.8.4.4'
        Assert-Equal 'watch blocked route' (Run-Case Watch).Failed $true
        Assert-Equal 'no writes outside vpn' $m.Writes $writes
        $m.Outside=''
        $m.DeadAll=$true
        Assert-Equal 'unavailable providers' (Run-Case Watch).Failed $true
        Assert-Equal 'unavailable no writes' $m.Writes $writes
        $m.DeadAll=$false
        $m.Dead='8.8.4.4'
        Assert-Equal 'recover via backup' (Run-Case Watch).Title 'DNS восстановлен'
        Assert-Equal 'strict after reset' (Get-DnsState).Active $true
        $m.Rule=$null
        $m.NextId='second-id'
        $m.Entries.Remove('1.0.0.1')
        Assert-Equal 'replace missing rule' (Run-Case Watch).Title 'DNS восстановлен'
        Assert-Equal 'watch new id' (Read-DnsWatch).Id 'second-id'
        Assert-Equal 'restore new id' (Read-DnsBackup).Id 'second-id'
        $writes=$m.Writes
        $m.Rule.Name='other-id'
        Assert-Equal 'watch blocked on replacement' (Run-Case Watch).Failed $true
        Assert-Equal 'replacement no writes' $m.Writes $writes
        $m.Rule.Name='second-id'
        $null=Run-Case Disable
        Assert-Equal 'disable preserves profile' (Get-DnsState).Active $true
        Assert-Equal 'disable forgets consent' (Test-Path $watchFile) $false
        $null=Run-Case Enable
        Assert-Equal 'undo after repair' (Run-Case Undo Saved).CanApply $true
        Assert-Equal 'undo original settings' (@(Get-DnsEntries) | ConvertTo-Json -Compress) $initial
        Assert-Equal 'undo stops watch' (Test-Path $watchFile) $false
        Assert-Equal 'no silent re-enable' (Run-Case Watch).Failed $true
        Assert-Equal 'no silent policy' (Get-DnsState).Free $true

        Reset-Fixture
        $null=Run-Case Apply
        function Request-SiteHeaders($Domain,$IP,$Source) {
            $m.Target="$Domain|$IP|$Source"
            $m.Reply
        }
        foreach ($bad in '', 'invalid', '127.0.0.1','[::1]','http://a:b@site.org','https://site.org:444','https://a.local','file:///test','--help','site.org extra') {
            Assert-Equal 'invalid input rejected' (Get-SiteDomain $bad) ''
        }
        Assert-Equal 'international domain' (Get-SiteDomain 'пример.рф') 'xn--e1afmkfd.xn--p1ai'
        Assert-Equal 'link strips private data' (Get-SiteDomain 'https://EXAMPLE.com/path?private#123') 'example.com'
        foreach ($addr in '192.168.1.1','192.0.2.12','10.0.1.1','127.0.0.1','100.64.25.1','169.254.169.254','224.1.2.3','::1') {
            Assert-Equal 'no local request' (Test-SiteAddress $addr) $false
        }
        $m.NoAnswer=$true
        Assert-Equal 'site no A' (Invoke-SiteCheck 'example.com').Steps[1] 'Нет адреса IPv4'
        $m.NoAnswer=$false
        Assert-Equal 'site reserved' (Invoke-SiteCheck 'example.com').Steps[1] 'Служебный адрес'
        $m.IP='93.184.216.34'
        $m.Outside=$m.IP
        Assert-Equal 'site physical blocked' (Invoke-SiteCheck 'example.com').Steps[2] 'Вне VPN'
        Assert-Equal 'no site access outside vpn' $m.Target ''
        $m.Outside=''
        foreach ($code in 200,301,403,405,500) {
            $m.Reply=@{Code=0; Http=$code; Tcp=$true; Tls=$true}
            Assert-Equal 'site status' (Invoke-SiteCheck 'https://example.com/path?q').Steps[4] "HTTP $code"
        }
        Assert-Equal 'pinned target' $m.Target 'example.com|93.184.216.34|192.0.2.9'
        $m.Reply=@{Code=60; Tcp=$true}
        Assert-Equal 'certificate failure' (Invoke-SiteCheck 'example.com').Steps[3] 'Ошибка сертификата'
        $m.Reply=@{Code=28; Tcp=$true}
        Assert-Equal 'timeout at handshake' ((Invoke-SiteCheck 'example.com').Info -like '*согласование*') $true
        $m.Reply=@{Code=7}
        Assert-Equal 'connection failure' (Invoke-SiteCheck 'example.com').Steps[3] 'Нет соединения'
        $null=Run-Case Undo Saved
    } finally {
        if ([IO.File]::Exists($dnsFile)) { [IO.File]::Delete($dnsFile) }
        if ([IO.File]::Exists($watchFile)) { [IO.File]::Delete($watchFile) }
        [IO.Directory]::Delete($tmp.FullName)
    }

# Проверяем расписание в памяти, без запуска фонового процесса.
& {
    $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $Folder 'zaslon.ps1'),[ref]$null,[ref]$null)
    foreach ($def in $ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in 'Update-DnsWatch','Test-DnsProtection'},$true)) {
        . ([scriptblock]::Create($def.Extent.Text))
    }
    $Mock=$false
    $t=Get-Date
    $run=@{ Mode='Protect'; NextDnsWatch=$t; DnsAuto=$true; Calls=0 }
    $facts=@{ VpnUp=$true; LockOk=$true }
    function Start-DnsTask($Action) { if ($Action -eq 'Watch') { $run.Calls++ } }
    Update-DnsWatch $t $false
    Update-DnsWatch ($t.AddSeconds(1)) $false
    Assert-Equal 'first check only once' $run.Calls 1
    Assert-Equal 'five minute interval' $run.NextDnsWatch ($t.AddMinutes(5))
    Update-DnsWatch ($t.AddSeconds(2)) $true
    Update-DnsWatch ($t.AddSeconds(6)) $false
    Assert-Equal 'debounce network change' $run.Calls 1
    Update-DnsWatch ($t.AddSeconds(7)) $false
    Assert-Equal 'check on change' $run.Calls 2
    Update-DnsWatch ($t.AddMinutes(1)) $false
    Assert-Equal 'resume delay' $run.NextDnsWatch ($t.AddSeconds(65))
    $run.Mode='Paused'
    Update-DnsWatch ($t.AddSeconds(66)) $false
    $run.Mode='Protect'
    $facts.VpnUp=$false
    Update-DnsWatch ($t.AddSeconds(67)) $false
    $facts.VpnUp=$true; $facts.Foreign=$true
    Update-DnsWatch ($t.AddSeconds(68)) $false
    $facts.Foreign=$false; $facts.LockOk=$false
    Update-DnsWatch ($t.AddSeconds(69)) $false
    $facts.LockOk=$true; $run.DnsJob=$true
    Update-DnsWatch ($t.AddSeconds(70)) $false
    Assert-Equal 'no watch during pause, disconnected, foreign, failed lock or busy' $run.Calls 2
    $run.DnsJob=$null; $facts.CountryHold=$true
    Update-DnsWatch ($t.AddSeconds(71)) $false
    Assert-Equal 'recover DNS under country hold' $run.Calls 3
    Assert-Equal 'site still blocked under country hold' (Test-DnsProtection) $false
    Assert-Equal 'hold not removed' $facts.CountryHold $true
    $Mock=$true; $run.NextDnsWatch=$t
    Update-DnsWatch ($t.AddSeconds(72)) $false
    Assert-Equal 'no real watch in demo' $run.Calls 3
}
}
