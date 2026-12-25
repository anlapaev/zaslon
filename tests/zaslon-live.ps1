# Только ручной запуск с правами администратора. Два одноразовых процесса, без изменения VPN.
# Проверка касается лишь собственных временных правил. За пределы сети выходит только TCP через VPN.
param([Parameter(Mandatory)][string]$Report)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
. (Join-Path (Split-Path $PSScriptRoot) 'zaslon-apps.ps1')
$group = 'Zaslon Test ' + [guid]::NewGuid().ToString('N')
$dir=Join-Path $env:ProgramFiles $group
$fw=New-Object -ComObject HNetCfg.FwPolicy2
$log=New-Object 'System.Collections.Generic.List[string]'
$passed=$false
function Probe($File,$Local,$Remote,$Kind,$Port) {
    $answer=& $File $Local $Remote $Kind $Port
    if ($LASTEXITCODE -ne 0) { throw 'probe process' }
    [string]$answer
}
function Verify($Name,$Actual,$Expected) {
    $log.Add("$Name $Actual")
    if ($Actual -notin $Expected) { throw "unexpected $Name" }
}
try {
    $net=[Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()
    $vpn=$net|Where-Object {$_.Name -eq 'AmneziaVPN' -and $_.OperationalStatus -eq 'Up'}
    $wifi=$net|Where-Object {$_.Name -eq 'Wi-Fi' -and $_.OperationalStatus -eq 'Up'}
    $ips=@($vpn.GetIPProperties().UnicastAddresses | ForEach-Object { $_.Address.ToString() })
    $tunnel=$ips|Where-Object {$_ -notmatch ':'}|Select-Object -First 1
    $lan=($wifi.GetIPProperties().UnicastAddresses | Where-Object {$_.Address.AddressFamily -eq 'InterNetwork'} | Select-Object -First 1).Address.ToString()
    $local=($wifi.GetIPProperties().GatewayAddresses|Where-Object {$_.Address.AddressFamily -eq 'InterNetwork'}|Select-Object -First 1).Address.ToString()
    if ($local -notmatch '^(192\.168\.|10\.|172\.(1[6-9]|2\d|3[01])\.)' -or !$tunnel -or (Find-NetRoute -RemoteIPAddress 8.8.4.4|Select-Object -Last 1).InterfaceAlias -ne 'AmneziaVPN') {throw 'network'}
    $null=New-Item -ItemType Directory -Path $dir
    $app=Join-Path $dir 'protected.exe'
    $other=Join-Path $dir 'control.exe'
    Add-Type -OutputAssembly $app -OutputType ConsoleApplication -TypeDefinition @'
using System;
using System.Net;
using System.Net.Sockets;
public class Probe {
    public static void Main(string[] args) {
        var ip=IPAddress.Parse(args[0]);
        bool udp=args[2]=="UDP";
        using(var s=new Socket(ip.AddressFamily,udp?SocketType.Dgram:SocketType.Stream,udp?ProtocolType.Udp:ProtocolType.Tcp)){
            try{
                s.Bind(new IPEndPoint(ip,0));
                var result=s.BeginConnect(IPAddress.Parse(args[1]),int.Parse(args[3]),null,null);
                if(!result.AsyncWaitHandle.WaitOne(3000)){ Console.WriteLine("Timeout"); return; }
                s.EndConnect(result);
                if(udp) s.Send(new byte[1]);
                Console.WriteLine("OK");
            }catch(SocketException e){ Console.WriteLine(e.NativeErrorCode); }
        }
    }
}
'@
    Copy-Item -LiteralPath $app -Destination $other
    $sources=Get-BlockedSources $ips
    $state=New-AppState
    $sid='S-1-15-2-123498321-2323456789-341924132-44242132-512341234-612341234-712341234'
    function Sync-Probe([string]$Filter) {
        $existing=@($fw.Rules | Where-Object Grouping -eq $group)
        Sync-AppRules @($app,$sid) $Filter $fw $existing $state $group
    }
    Sync-Probe '*'
    Verify 'block count' $state.Count 4
    Verify 'hold-vpn' (Probe $app $tunnel '8.8.4.4' TCP 443) '10013'
    Verify 'control-vpn' (Probe $other $tunnel '8.8.4.4' TCP 443) 'OK'
    Sync-Probe $sources
    Verify 'transition' $state.Changed 4
    Sync-Probe $sources
    Verify 'stable' $state.Changed 0
    $out=@($fw.Rules | Where-Object { $_.Grouping -eq $group -and $_.Direction -eq 2 -and $_.ApplicationName -eq $app })
    $out[0].Enabled=$false
    Sync-Probe $sources
    Verify 'repair disabled' $state.Changed 1
    $inbound=@($fw.Rules | Where-Object { $_.Grouping -eq $group -and $_.Direction -eq 1 -and $_.ApplicationName -eq $app })
    $fw.Rules.Remove($inbound[0].Name)
    Sync-Probe $sources
    Verify 'repair deleted' $state.Changed 1
    Verify 'vpn' (Probe $app $tunnel '8.8.4.4' TCP 443) 'OK'
    Verify 'wifi-tcp' (Probe $app $lan $local TCP 80) '10013'
    $udp=Probe $app $lan $local UDP 9
    if ($udp -eq 'OK') {
        Start-Sleep -Milliseconds 350
        $events=(& "$env:windir\System32\netsh.exe" wfp show netevents file=- protocol=17 remoteport=9 "remoteaddr=$local" "appid=$app" timewindow=10) -join [Environment]::NewLine
        if (!$LASTEXITCODE -and $events -match 'FWPM_NET_EVENT_TYPE_(PUBLIC_)?CLASSIFY_DROP') { $udp='WFP-DROP' }
        else { $log.Add("event query $LASTEXITCODE $($events.Length)") }
    }
    Verify 'wifi-udp' $udp @('10013','WFP-DROP')
    Verify 'control-lan' (Probe $other $lan $local UDP 9) 'OK'
    Verify 'active' @(Get-NetFirewallRule -PolicyStore ActiveStore -Group $group -Enabled True -Action Block).Count 4
    Sync-Probe '*'
    Verify 'relock' (Probe $app $tunnel '8.8.4.4' TCP 443) '10013'
    $passed=$true
} catch { $log.Add("line $($_.InvocationInfo.ScriptLineNumber) $($_.Exception.Message)") }
finally {
    foreach($rule in @($fw.Rules|Where-Object Grouping -eq $group)) { $fw.Rules.Remove($rule.Name) }
    if (@($fw.Rules|Where-Object Grouping -eq $group).Count) {throw 'cleanup'}
    foreach ($file in $app,$other) { if ($file -and [IO.File]::Exists($file)) { [IO.File]::Delete($file) } }
    if ([IO.Directory]::Exists($dir)) { [IO.Directory]::Delete($dir) }
    $log.Add("clean=True passed=$passed")
    $stream=[IO.File]::Open($Report,'CreateNew','Write')
    try { $bytes=[Text.Encoding]::UTF8.GetBytes(($log -join [Environment]::NewLine));$stream.Write($bytes,0,$bytes.Length) } finally { $stream.Dispose() }
}
if (!$passed) { exit 1 }
