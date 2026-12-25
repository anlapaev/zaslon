# Проверки DNS без сети и без изменения Windows. Запускаются из zaslon-core.tests.ps1.
& {
    . (Join-Path $Folder 'zaslon-dns.ps1')
    $tmp = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('zaslon-dns-' + [guid]::NewGuid())))
    $dnsFile = Join-Path $tmp.FullName 'dns-restore.json'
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
    function Find-NetRoute($RemoteIPAddress) { @{ DestinationPrefix='0.0.0.0/0'; InterfaceIndex=$(if ($m.Outside -eq $RemoteIPAddress) {3} else {7}) } }
    function Get-NetIPAddress { @{ IPAddress='192.0.2.9' } }
    function Test-DnsEndpoint($Ip,$Source) { $Ip -ne $m.Dead -and $Source -eq '192.0.2.9' }
    function Get-DnsNetworkStamp { 'unchanged'; if ($m.Drift -and $m.Rule) { 'another route' } }
    function Resolve-DnsName { if (!$m.NoAnswer) { @{IPAddress='192.0.2.12'} } }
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
        Assert-Equal 'dns legacy restore requires matching confirmation' (Run-Case Undo Saved).Restore 'Legacy'
        Assert-Equal 'dns legacy undo' (Run-Case Undo Legacy).CanApply $true
        Assert-Equal 'dns legacy defaults' @(Get-DnsEntries | Where-Object { $_.Auto -or $_.Fallback -or !$_.Exists }).Count 0
        Assert-Equal 'dns legacy no rule' ([bool]$m.Rule) $false
    } finally {
        if ([IO.File]::Exists($dnsFile)) { [IO.File]::Delete($dnsFile) }
        [IO.Directory]::Delete($tmp.FullName)
    }
}
