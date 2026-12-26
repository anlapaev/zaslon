# Строгий режим. Эти запреты не зависят от списка исключений AmneziaVPN.
$AppGroup = 'Zaslon Apps'
# Файлы среды выполнения Codex: их сотни, и правила для них меняются отдельно и порциями.
$RuntimeFiles = '\\WindowsApps\\OpenAI\.Codex[^_\\]'
function Get-BlockedSources([string[]]$Tunnel) {
    if (!$Tunnel.Count) { return '*' }
    $parts = foreach ($length in 4,16) {
        $all = if ($length -eq 4) { '0.0.0.0' } else { '::' }
        $last = if ($length -eq 4) { '255.255.255.255' } else { 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff' }
        # Разрешаем один адрес каждого семейства. Лишние адреса остаются закрыты.
        $ip = $Tunnel | ForEach-Object { [ipaddress]::Parse($_) } |
            Where-Object { $_.GetAddressBytes().Length -eq $length } | Select-Object -First 1
        if (!$ip) {
            # Не «::/1,8000::/1»: Windows при каждом чтении меняет такие подсети местами, а маску IPv4
            # переписывает. Сверка не сходилась, и правила пересоздавались без конца.
            if ($length -eq 4) { '0.0.0.0-127.255.255.255'; '128.0.0.0-255.255.255.255' }
            else { '::-7fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'; "8000::-$last" }
            continue
        }
        if ([ipaddress]::IsLoopback($ip) -or $ip.IsIPv6LinkLocal -or $ip.IsIPv6Multicast -or
            $ip.ToString() -in $all,$last) { throw 'Недопустимый адрес VPN.' }
        $before = $ip.GetAddressBytes()
        $after = $ip.GetAddressBytes()
        $i = $length-1
        while ($before[$i] -eq 0) { $before[$i--] = 255 }
        $before[$i]--
        $i = $length-1
        while ($after[$i] -eq 255) { $after[$i--] = 0 }
        $after[$i]++
        "$all-$([ipaddress]::new($before))"
        "$([ipaddress]::new($after))-$last"
    }
    $parts -join ','
}

function Get-AppHold($Run,$Facts,$Settings,[datetime]$Now) {
    if ($Run.Mode -ne 'Protect' -or $Facts.Paused) { return 'Общая защита приостановлена' }
    if ($Run.Travel) { return 'Включен режим поездки' }
    if ($Facts.Foreign) { return 'Страна не входит в список разрешенных' }
    if ($Facts.CountryHold) { return 'Страна не подтверждена за 30 секунд' }
    if (!$Facts.VpnUp) { return 'Адаптер VPN отключен' }
    if (!$Run.Tunnel.Count) { return 'Нет адреса туннеля VPN' }
    if (!$Facts.Online) { return 'Нет связи через VPN' }
    if ($Run.LeakFound.Count) { return "Ответ вне VPN · $($Run.LeakFound -join ', ')" }
    if ($Facts.Problems.Count) { return $Facts.Problems -join '. ' }
    if (!$Facts.LockOk) { return 'Правила брандмауэра не подтверждены' }
    if ($Run.PolicyPending) { return 'Жду проверки брандмауэра Windows' }
    if (!$Run.LinkVerified) { return 'Жду ответа через VPN' }
    if (!$Run.PulseAt -or ($Now-$Run.PulseAt).TotalSeconds -gt (2*$Settings.PulseSeconds+6)) { return 'Устарела проверка связи через VPN' }
    if ($Settings.CheckCountry -and (!$Run.CountryOkAt -or ($Now-$Run.CountryOkAt).TotalSeconds -ge 30)) { return 'Жду подтверждения страны' }
    if (!$Run.LeakProof) { return 'Жду первой проверки утечек в этой сети' }
    if (!$Run.LeakAt -or ($Now-$Run.LeakAt).TotalSeconds -gt (2*$Settings.LeakTestSeconds+10)) { return 'Устарела проверка утечек' }
    if ($Run.LeakProof -eq 'Unknown') {
        if ($Run.LeakStats.ControlOnly -and $Run.LeakStats.Proof -eq 'Unknown' -and
            $Run.LeakStats.Total -ge 2 -and $Run.LeakStats.Denied -eq $Run.LeakStats.Total) { return '' }
        if ($Run.LeakStats.Reason) { return $Run.LeakStats.Reason }
        return 'Нет подтверждения блокировки'
    }
    if ($Run.LeakProof -notin 'Proven','Masked') { return 'Проверка утечек не пройдена' }
    ''
}

function New-AppRule([string]$Id,[string]$Sources,[int]$Direction,[string]$Group = $AppGroup) {
    $rule = New-Object -ComObject HNetCfg.FWRule
    $rule.Name = "$Group $([guid]::NewGuid().ToString('N'))"
    $rule.Grouping = $Group
    $rule.Description = 'Строгий режим Заслона. Ограничение по исходному адресу и программе.'
    $rule.Action = 0
    $rule.Direction = $Direction
    $rule.Protocol = 256
    $rule.InterfaceTypes = 'All'
    $rule.Profiles = 2147483647
    if ($Id -match '^S-1-15-2-(\d+-){6}\d+$') { $rule.LocalAppPackageId = $Id }
    elseif ($Id -match '^[a-z]:\\[^*?%"<>|:]+\.exe$') { $rule.ApplicationName = $Id }
    else { throw 'Невозможно определить программу для правила.' }
    if ($Sources -ne '*') { $rule.LocalAddresses = $Sources }
    $rule.Enabled = $true
    $rule
}

function Test-AppRule($Rule,[string]$Id,[int]$Direction,[string]$Sources) {
    $Rule.Enabled -and $Rule.Action -eq 0 -and $Rule.Direction -eq $Direction -and
    $Rule.Protocol -eq 256 -and $Rule.Profiles -eq 2147483647 -and !$Rule.ServiceName -and
    $Rule.InterfaceTypes -eq 'All' -and !$Rule.Interfaces -and $Rule.RemoteAddresses -eq '*' -and
    !$Rule.LocalUserOwner -and !$Rule.LocalUserAuthorizedList -and !$Rule.RemoteUserAuthorizedList -and
    !$Rule.RemoteMachineAuthorizedList -and !$Rule.SecureFlags -and
    !($Rule.ApplicationName -and $Rule.LocalAppPackageId) -and "$($Rule.ApplicationName)$($Rule.LocalAppPackageId)" -eq $Id -and
    $Rule.LocalAddresses -eq $Sources
}

# Awake – сколько за это время компьютер не спал (счетчик Windows стоит во сне). Если он расходится с часами,
# был сон или перевели время: прежним проверкам верить нельзя. Если сходится, задержался сам Заслон или Windows:
# правила все это время действовали, и сеть закрывает только перерыв больше минуты.
# Без счетчика (Awake < 0) прежнее правило: RuleTicks – сколько работал прошлый такт, остальная пауза до 6 с.
function Test-TickGap($Last,[datetime]$Now,[long]$RuleTicks,[long]$Awake=-1) {
    if (!$Last) { return $false }
    $elapsed=($Now-$Last).Ticks
    if ($Awake -ge 0) {
        return $elapsed -lt 0 -or [math]::Abs($elapsed-$Awake) -gt 2*[TimeSpan]::TicksPerSecond -or
            ($elapsed-$RuleTicks) -gt 60*[TimeSpan]::TicksPerSecond
    }
    $elapsed -lt 0 -or $RuleTicks -gt ($elapsed+[TimeSpan]::TicksPerMillisecond*50) -or
        ($elapsed-$RuleTicks) -gt 6*[TimeSpan]::TicksPerSecond
}

# Задержка программы не старит проверки: сдвигаем их время, чтобы они успели повториться. Всего не больше минуты
# между двумя настоящими ответами через VPN; $false – запас исчерпан, проверки нужно начинать заново.
function Add-TickLag($Run,[datetime]$Now) {
    if (!$Run.LastTick) { return $true }
    $lag=($Now-$Run.LastTick).TotalSeconds-1
    if ($lag -le 2) { return $true }
    $Run.Lag+=$lag
    if ($Run.Lag -gt 60) { return $false }
    foreach ($key in 'PulseAt','LeakAt','CountryOkAt','CountrySince') {
        if ($Run[$key] -and $Run[$key] -ne [datetime]::MinValue) { $Run[$key]=$Run[$key].AddSeconds($lag) }
    }
    $true
}

# Снимки процессов и таблиц владельцев сокетов. Командные строки и содержимое пакетов не читаем.
function Initialize-AppReader {
    if ('Zaslon.AppReader' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.Net;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
namespace Zaslon {
 public class AppProcess {
    public int Id, Parent;
    public string Name, Path;
    public long Started;
    public bool Child;
 }
 public static class UdpDrops {
    const string Wfp="fwpuclnt.dll";
    [StructLayout(LayoutKind.Sequential)] struct Subscription { public IntPtr template; public uint flags; public Guid key; }
    // FWPM_NET_EVENT2, Windows x64. Поля объединений IPv4 занимают по 16 байт.
    [StructLayout(LayoutKind.Explicit, Size=120)] struct NetEvent {
        [FieldOffset(0)] public long time;
        [FieldOffset(8)] public uint flags;
        [FieldOffset(12)] public int version;
        [FieldOffset(16)] public byte protocol;
        [FieldOffset(20)] public uint local;
        [FieldOffset(36)] public uint remote;
        [FieldOffset(52)] public ushort port;
        [FieldOffset(54)] public ushort destination;
        [FieldOffset(64)] public int size;
        [FieldOffset(72)] public IntPtr app;
        [FieldOffset(104)] public int type;
        [FieldOffset(112)] public IntPtr details;
    }
    delegate void Callback(IntPtr context, ref NetEvent e);
    static readonly Callback handler=OnEvent;
    static IntPtr engine, subscription;
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32),DllImport(Wfp)]
    static extern uint FwpmEngineOpen0(IntPtr server,uint auth,IntPtr identity,IntPtr session,out IntPtr engine);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32),DllImport(Wfp)]
    static extern uint FwpmNetEventSubscribe1(IntPtr engine,ref Subscription options,Callback callback,IntPtr context,out IntPtr handle);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32),DllImport(Wfp)]
    static extern uint FwpmEngineClose0(IntPtr engine);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32),DllImport(Wfp,CharSet=CharSet.Unicode,ExactSpelling=true)]
    static extern uint FwpmGetAppIdFromFileName0(string path,out IntPtr blob);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32),DllImport(Wfp)]
    static extern void FwpmFreeMemory0(ref IntPtr ptr);
    static string appId;
    public static uint Start(string path) {
        if (IntPtr.Size!=8 || engine!=IntPtr.Zero || String.IsNullOrEmpty(path)) return 1;
        IntPtr blob;
        uint rc=FwpmGetAppIdFromFileName0(path,out blob);
        if (rc!=0) return rc;
        try { appId=Marshal.PtrToStringUni(Marshal.ReadIntPtr(blob,8),Marshal.ReadInt32(blob)/2); }
        finally { FwpmFreeMemory0(ref blob); }
        if (String.IsNullOrEmpty(appId)) return 1;
        rc=FwpmEngineOpen0(IntPtr.Zero,10,IntPtr.Zero,IntPtr.Zero,out engine);
        if (rc!=0) return rc;
        Subscription options=new Subscription();
        rc=FwpmNetEventSubscribe1(engine,ref options,handler,IntPtr.Zero,out subscription);
        if (rc!=0) Stop();
        return rc;
    }
    public static void Stop() {
        Reset(false);
        if (engine!=IntPtr.Zero) FwpmEngineClose0(engine);
        engine=IntPtr.Zero;
    }
    struct Drop { public long time; public uint local,remote; public ushort port; }
    static readonly List<Drop> drops=new List<Drop>();
    static volatile bool active;
    public static void Reset(bool start) {
        lock (drops) { drops.Clear(); active=start; }
    }
    // В callback данные Windows действительны только до возврата. Указатели не сохраняем.
    static void OnEvent(IntPtr context,ref NetEvent e) {
        const int ClassifyDrop=3, Outbound=0x3901, ConnectV4=48;
        const uint Required=0x13f; // версия IP, протокол, оба адреса и порта, приложение
        if (!active || e.type!=ClassifyDrop || (e.flags & Required)!=Required ||
            e.version!=0 || e.protocol!=17 || e.destination!=53 || e.port==0 ||
            e.details==IntPtr.Zero || e.app==IntPtr.Zero || appId==null || e.size!=appId.Length*2) return;
        try {
            if (Marshal.ReadInt16(e.details,8)!=ConnectV4 || Marshal.ReadInt32(e.details,24)!=Outbound ||
                Marshal.ReadInt32(e.details,28)!=0 || Marshal.PtrToStringUni(e.app,e.size/2)!=appId) return;
            lock (drops) {
                if (active && drops.Count<128)
                    drops.Add(new Drop { time=e.time, local=e.local, remote=e.remote, port=e.port });
            }
        } catch { } // Неполное событие ничего не подтверждает.
    }
    static uint IPv4(string address) {
        byte[] bytes=IPAddress.Parse(address).GetAddressBytes();
        if (bytes.Length!=4) throw new FormatException();
        return (uint)IPAddress.NetworkToHostOrder(BitConverter.ToInt32(bytes,0));
    }
    public static bool Seen(string local,int port,string remote,int destination,DateTime sent) {
        if (!active || destination!=53 || sent.Kind!=DateTimeKind.Utc) return false;
        uint from=IPv4(local), to=IPv4(remote);
        long first=sent.ToFileTimeUtc(), last=DateTime.UtcNow.ToFileTimeUtc();
        lock (drops) {
            foreach (Drop d in drops)
                if (d.time>=first && d.time<=last && d.port==port && d.local==from && d.remote==to) return true;
        }
        return false;
    }
 }
 public static class AppReader {
    // Счетчик останавливается во сне. Долгий вызов или сбой часов не вычитаем из паузы.
    [DllImport("kernel32.dll")]
    static extern bool QueryUnbiasedInterruptTime(out long ticks);
    public static long AwakeTicks() {
        long ticks;
        return QueryUnbiasedInterruptTime(out ticks) ? ticks : 0;
    }
    public static long RuleWriteTicks(long start) {
        long dt=AwakeTicks()-start;
        return start>0 && dt>0 && dt<TimeSpan.TicksPerSecond ? dt : 0;
    }
    const string IP="iphlpapi.dll";
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32),DllImport(IP)]
    static extern int GetExtendedTcpTable(byte[] b,ref int size,bool sort,int af,int kind,int reserved);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32),DllImport(IP)]
    static extern int GetExtendedUdpTable(byte[] b,ref int size,bool sort,int af,int kind,int reserved);
    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
    struct Entry {
        public int Size,Use,Id;
        public IntPtr Heap;
        public int Module,Threads,Parent,Priority,Flags;
        [MarshalAs(UnmanagedType.ByValTStr,SizeConst=260)] public string File;
    }
    [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr CreateToolhelp32Snapshot(int flags,int id);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool Process32FirstW(IntPtr snap,ref Entry e);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool Process32NextW(IntPtr snap,ref Entry e);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr snap);
    static Dictionary<int,long> retained=new Dictionary<int,long>();
    static string previous="";
    public static AppProcess[] Processes(string[] names) {
        var match=new HashSet<string>(names,StringComparer.OrdinalIgnoreCase);
        var all=new List<Entry>();
        var snap=CreateToolhelp32Snapshot(2,0);
        if(snap==new IntPtr(-1)) throw new Win32Exception();
        try {
            var e=new Entry(); e.Size=Marshal.SizeOf(e);
            if(!Process32FirstW(snap,ref e)) throw new Win32Exception();
            do { all.Add(e); } while(Process32NextW(snap,ref e));
            if(Marshal.GetLastWin32Error()!=18) throw new Win32Exception();
        } finally { CloseHandle(snap); }
        string key=String.Join("|",names);
        if(previous!=key){ retained.Clear(); previous=key; }
        var result=new Dictionary<int,AppProcess>();
        bool added;
        do {
            added=false;
            foreach(var entry in all) {
                if(result.ContainsKey(entry.Id)) continue;
                string name=System.IO.Path.GetFileNameWithoutExtension(entry.File);
                bool root=match.Contains(name);
                AppProcess parent;
                result.TryGetValue(entry.Parent,out parent);
                long saved;
                bool known=retained.TryGetValue(entry.Id,out saved);
                if(!root && parent==null && !known) continue;
                var p=new AppProcess{Id=entry.Id,Parent=entry.Parent,Name=name,Child=!root};
                try {
                    using(var proc=System.Diagnostics.Process.GetProcessById(entry.Id)){
                        p.Started=proc.StartTime.ToFileTimeUtc();
                        if(!root && saved!=p.Started && (parent==null || parent.Started>p.Started)) continue;
                        p.Path=proc.MainModule.FileName;
                    }
                } catch(ArgumentException){continue;} catch(InvalidOperationException){continue;}
                  catch(Win32Exception){p.Path=null;}
                result[p.Id]=p; added=true;
            }
        } while(added);
        retained.Clear();
        foreach(var p in result.Values) if(p.Started>0) retained[p.Id]=p.Started;
        return new List<AppProcess>(result.Values).ToArray();
    }
    static IPAddress Address(byte[] data,int pos,bool v6) {
        var bytes=new byte[v6?16:4];
        Array.Copy(data,pos,bytes,0,bytes.Length);
        var ip=new IPAddress(bytes);
        return ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;
    }
    // Помощники, которые в последний раз ходили на сайты из исключений AmneziaVPN.
    public static string[] Bypassed=new string[0];
    // Открытые UDP-сокеты вне туннеля: их видно в журнале, но сеть они не закрывают.
    public static string[] Watched=new string[0];
    // Одна строка таблицы соединений: 0 – все в порядке, 1 – адрес вне VPN, 2 – разрешенное исключение,
    // 3 – только наблюдение. Исключение действует только для общих инструментов (python, curl):
    // у выбранных программ и их файлов запрет полный.
    // Соединение TCP установлено, только если пакеты прошли. UDP-сокет существует и тогда, когда брандмауэр
    // отбросил все пакеты, поэтому сам по себе утечку не доказывает. Его держат правила: файлам программ
    // закрыто все вне туннеля, помощникам – все, кроме домашней сети, сервера VPN и разрешенных исключений.
    // Если правила не подтверждены, сеть закрывает Get-AppHold. Тревога – у программы без своего правила.
    public static int Judge(byte[] data,int pos,bool tcp,bool v6,AppProcess owner,string[] allowed,
        ICollection<string> files,ulong[] starts,ulong[] ends,string[] never) {
        var ip=Address(data,pos+(tcp&&!v6?4:0),v6);
        if(IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)) return 0;
        if(Array.IndexOf(allowed,ip.ToString())>=0) return 0;
        if(!tcp) return owner.Child || (owner.Path!=null && files.Contains(owner.Path)) ? 3 : 1;
        if(!owner.Child || owner.Path==null || files.Contains(owner.Path) || starts==null || ends==null) return 1;
        var peer=Address(data,pos+(v6?24:12),v6);
        var b=peer.GetAddressBytes();
        if(b.Length!=4 || (never!=null && Array.IndexOf(never,peer.ToString())>=0)) return 1;
        ulong n=((ulong)b[0]<<24)|((ulong)b[1]<<16)|((ulong)b[2]<<8)|b[3];
        int i=Array.BinarySearch(starts,n);
        if(i<0) i=~i-1;
        return i>=0 && i<ends.Length && n<=ends[i] ? 2 : 1;
    }
    public static string[] Audit(AppProcess[] apps,string[] allowed,string[] targets,ulong[] starts,ulong[] ends,string[] never) {
        var owners=new Dictionary<int,AppProcess>();
        foreach(var p in apps) owners[p.Id]=p;
        var files=new HashSet<string>(targets,StringComparer.OrdinalIgnoreCase);
        var found=new HashSet<string>();
        var sites=new HashSet<string>();
        var watched=new HashSet<string>();
        Bypassed=new string[0]; Watched=new string[0];
        if(owners.Count==0) return new string[0];
        foreach(bool tcp in new[]{true,false}) foreach(bool v6 in new[]{false,true}) {
            int af=v6?23:2, size=0;
            // MIB_TCP[6]ROW_OWNER_PID и MIB_UDP[6]ROW_OWNER_PID.
            int width=tcp?(v6?56:24):(v6?28:12);
            byte[] data=null;
            for(int retry=0;retry<5;retry++){
                int err=tcp?GetExtendedTcpTable(data,ref size,false,af,5,0):
                            GetExtendedUdpTable(data,ref size,false,af,1,0);
                if(err==0) break;
                if(err!=122 || retry==4) throw new Win32Exception(err);
                data=new byte[size+width*16];
            }
            int count=BitConverter.ToInt32(data,0);
            if(count<0 || count>(size-4)/width) throw new InvalidOperationException();
            for(int j=0;j<count;j++) {
                int pos=4+j*width;
                AppProcess owner;
                if(!owners.TryGetValue(BitConverter.ToInt32(data,pos+width-4),out owner)) continue;
                if(tcp && BitConverter.ToInt32(data,pos+(v6?48:0))!=5) continue;
                int verdict=Judge(data,pos,tcp,v6,owner,allowed,files,starts,ends,never);
                if(verdict==1) found.Add(owner.Name+" · "+(tcp?"TCP":"UDP")+" · "+(v6?"IPv6":"IPv4"));
                if(verdict==2) sites.Add(owner.Name);
                if(verdict==3) watched.Add(owner.Name+" · "+(v6?"IPv6":"IPv4"));
            }
        }
        Bypassed=new List<string>(sites).ToArray();
        Watched=new List<string>(watched).ToArray();
        return new List<string>(found).ToArray();
    }
 }
}
'@
}

function Get-InstalledAppTargets([string[]]$Names) {
    $root='HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion'
    $packages=@()
    if ('claude' -in $Names) { $packages+='Claude' }
    # У Codex есть отдельные пакеты среды выполнения с версией в имени: OpenAI.CodexPrimaryRuntime.v26-…
    if ('codex' -in $Names -or 'ChatGPT' -in $Names) { $packages+='OpenAI.Codex*' }
    if ('ChatGPT' -in $Names) { $packages+='OpenAI.ChatGPT' }
    # Утилиты среды выполнения, которые сами в сеть не выходят. Правило на каждую из них заметно
    # замедлило бы такт окна. Любой файл не из списка получает запрет, поэтому новое закрыто сразу.
    $offline='^(b2sum|basename|basenc|cat|chattr|cmp|comm|cp|cut|cygwin-console-helper|date|diff3?|dirname|echo|env|expr|false|find|' +
        'gencat|getfacl|getopt|gmondump|grep|head|ls|lsattr|mkdir|mktemp|mv|newgrp|pathchk|printf|profiler|pwd|readlink|rebase|rm|rmdir|' +
        'sdiff|sed|sort|tail|test|touch|tr|true|uname|uniq|wc|xargs|getprocaddr(32|64)|printf_n?gettext|git-sh-i18n--envsubst|' +
        'brotli|docx2txt|docx-strip-pii|JxrDecApp|createdump|fastlist-[\d.]+-x(64|86)|(cli|gui)(-32|-64|-arm64)?|[tw](32|64|64-arm))$'
    if ($packages -and (Test-Path "$root\AppModel\Repository\Packages")) {
        foreach ($key in Get-ChildItem "$root\AppModel\Repository\Packages") {
            $package=($key.PSChildName -split '_')[0]
            if (!($packages | Where-Object { $package -like $_ })) { continue }
            $folder=$key.GetValue('PackageRootFolder')
            if (!$folder -or $folder -notlike "$env:ProgramFiles\WindowsApps\*") { continue }
            # После обновления запись о прежней версии может пережить ее папку.
            if (![IO.Directory]::Exists($folder)) { continue }
            # Полные пути нужны и для обычных Win32-процессов внутри пакета.
            foreach ($file in [IO.Directory]::GetFiles($folder,'*.exe','AllDirectories')) {
                if ([IO.Path]::GetFileNameWithoutExtension($file) -notmatch $offline) { $file }
            }
        }
        foreach ($key in Get-ChildItem "$root\AppContainer\Mappings" -ErrorAction SilentlyContinue) {
            $package=($key.GetValue('Moniker') -split '_')[0]
            if (($packages | Where-Object { $package -like $_ }) -and $key.PSChildName -match '^S-1-15-2-(\d+-){6}\d+$') { $key.PSChildName }
        }
    }
    foreach ($name in $Names) {
        if ($name -notmatch '^[\w .+&()-]+$' -or $name -match $ProtectedApps -or $name -match $NeverClose) { continue }
        foreach ($hive in 'HKCU:','HKLM:') {
            $key=Get-Item -LiteralPath "$hive\Software\Microsoft\Windows\CurrentVersion\App Paths\$name.exe" -ErrorAction SilentlyContinue
            if ($key) {
                $file=([string]$key.GetValue('')).Trim('"')
                if ($file -match '^[a-z]:\\' -and [IO.Path]::GetFileName($file) -eq "$name.exe" -and [IO.File]::Exists($file)) { $file }
            }
        }
        $file="$env:LOCALAPPDATA\Programs\$name\$name.exe"
        if ([IO.File]::Exists($file)) { $file }
        $file="$HOME\.local\bin\$name.exe"
        if ([IO.File]::Exists($file)) { $file }
    }
}

# --- поиск программ для списка ------------------------------------------------------
# Строка «процесс, файл, название, 1 – обычный ярлык». Пусто, если добавлять такую программу нельзя.
function New-ProgramLine([string]$Title,[string]$Target,[string]$Arguments) {
    $path=$Target.Trim().Trim('"') -replace '/','\'
    # Discord, Slack и подобные запускаются через Update.exe, а сама программа лежит рядом в app-<версия>.
    if ($path -match '\\Update\.exe$' -and $Arguments -match '--processStart[= ]+"?([^"]+?\.exe)') {
        $file=$Matches[1]
        $folder=Get-ChildItem -LiteralPath (Split-Path $path) -Directory -Filter 'app-*' -ErrorAction SilentlyContinue |
            Where-Object { [IO.File]::Exists("$($_.FullName)\$file") } | Sort-Object LastWriteTime | Select-Object -Last 1
        if (!$folder) { return }
        $path="$($folder.FullName)\$file"
        $Arguments=''
    }
    if ($path -notmatch '^[a-z]:\\[^*?%"<>|:]+\.exe$' -or $path -like "$env:SystemRoot\*") { return }
    $name=[IO.Path]::GetFileNameWithoutExtension($path)
    if ($name -notmatch $AppNamePattern -or $name -match $ProtectedApps -or $name -match $NeverClose) { return }
    if ("$name $Title" -match 'uninst|\bunins\d*\b|деинстал|удалить|удаление') { return }
    "$name`t$path`t$($Title -replace '\s+',' ')`t$([int]!$Arguments)"
}

# Установленные программы: ярлыки меню «Пуск» и рабочего стола, приложения из пакетов Windows.
# Занимает 2–3 с, поэтому вызывается только в фоне.
function Get-InstalledPrograms {
    $shell=New-Object -ComObject WScript.Shell
    foreach ($folder in "$env:ProgramData\Microsoft\Windows\Start Menu\Programs","$env:APPDATA\Microsoft\Windows\Start Menu\Programs",
        [Environment]::GetFolderPath('Desktop'),[Environment]::GetFolderPath('CommonDesktopDirectory')) {
        if (!$folder) { continue }
        foreach ($file in Get-ChildItem -LiteralPath $folder -Filter '*.lnk' -Recurse -File -ErrorAction SilentlyContinue) {
            try { $link=$shell.CreateShortcut($file.FullName); New-ProgramLine $file.BaseName $link.TargetPath $link.Arguments } catch { }
        }
    }
    $folders=@{}
    foreach ($key in Get-ChildItem 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages' -ErrorAction SilentlyContinue) {
        $parts=$key.PSChildName -split '_'
        $path=[string]$key.GetValue('PackageRootFolder')
        if ($parts.Count -ge 5 -and $path -and [IO.File]::Exists("$path\AppxManifest.xml")) { $folders["$($parts[0])_$($parts[-1])"]=$path }
    }
    foreach ($app in Get-StartApps -ErrorAction SilentlyContinue) {
        $family,$id=$app.AppID -split '!',2
        if (!$id -or !$folders[$family]) { continue }
        try {
            $manifest=New-Object Xml.XmlDocument
            $manifest.Load("$($folders[$family])\AppxManifest.xml")
            foreach ($node in $manifest.SelectNodes('//*[local-name()="Application"]')) {
                if ($node.GetAttribute('Id') -eq $id -and $node.GetAttribute('Executable')) {
                    New-ProgramLine $app.Name "$($folders[$family])\$($node.GetAttribute('Executable'))" ''
                }
            }
        } catch { }
    }
}

# Одна запись на процесс: у Chrome бывает десяток ярлыков, а закрывается он целиком.
function ConvertFrom-ProgramLines([string[]]$Lines) {
    $all=[ordered]@{}
    foreach ($line in $Lines) {
        $name,$path,$title,$plain=$line -split "`t"
        if (!$plain) { continue }
        if (!$all.Contains($name)) { $all[$name]=[pscustomobject]@{ Name=$name; Title=''; Plain=$false; Titles=@(); Paths=@() } }
        $item=$all[$name]
        # Название берем с обычного ярлыка, а не с ярлыка сайта или профиля; из равных – короткое.
        $isPlain=$plain -eq '1'
        if (!$item.Title -or ($isPlain -and !$item.Plain) -or ($isPlain -eq $item.Plain -and $title.Length -lt $item.Title.Length)) {
            $item.Title=$title; $item.Plain=$isPlain
        }
        if ($title -notin $item.Titles) { $item.Titles+=$title }
        if ($path -notin $item.Paths) { $item.Paths+=$path }
    }
    @($all.Values)
}

function ConvertTo-SearchText([string]$Text) { $Text.ToLowerInvariant().Replace([string][char]0x451,[string][char]0x435) -replace '[^\p{L}\p{Nd}]','' }

# Русские названия, которые набирают чаще всего.
$AppAliases = @{ claude='клод клауд'; chatgpt='чатгпт чат гпт'; codex='кодекс'; chrome='хром гугл'; msedge='эдж'; firefox='файрфокс фаерфокс'
    telegram='телеграм телеграмм'; discord='дискорд'; cursor='курсор'; opera='опера'; code='vscode вскод'; notepad='блокнот'; steam='стим'; zoom='зум' }

# Installed – из ConvertFrom-ProgramLines, Running – @{ Name; Window }. Сначала точное совпадение, потом начало слова,
# потом середина; при равенстве – открытые. Без запроса – программы с окном и все установленные.
function Select-Programs([object[]]$Installed,[object[]]$Running,[string[]]$Taken,[string]$Filter,[hashtable]$Names=@{}) {
    $items=[ordered]@{}
    foreach ($p in $Installed) { if ($p) { $items[$p.Name]=@{ Name=$p.Name; Title=$p.Title; Texts=@($p.Titles); Open=$false; Window='' } } }
    foreach ($p in $Running) {
        if (!$p) { continue }
        if (!$items.Contains($p.Name)) {
            if (!$Filter -and !$p.Window) { continue }
            $items[$p.Name]=@{ Name=$p.Name; Title=$p.Name; Texts=@(); Open=$true; Window='' }
        }
        $items[$p.Name].Open=$true
        if ($p.Window) { $items[$p.Name].Window=$p.Window }
    }
    $query=ConvertTo-SearchText $Filter
    if ($Filter -and !$query) { return }
    $found=foreach ($item in $items.Values) {
        $title=if ($Names[$item.Name]) { $Names[$item.Name] } else { $item.Title }
        $rank=3
        if ($query) {
            $rank=9
            foreach ($text in @($item.Name,$title)+$item.Texts+@("$($AppAliases[$item.Name])" -split ' ')) {
                $key=ConvertTo-SearchText $text
                if (!$key) { continue }
                $value=if ($key -eq $query) { 0 } elseif ($key.StartsWith($query,[StringComparison]::Ordinal)) { 1 } elseif ($key.Contains($query)) { 2 } else { 9 }
                if ($value -lt $rank) { $rank=$value }
            }
            # Название окна – последняя надежда: во вкладке браузера может быть любое слово.
            if ($rank -eq 9 -and $item.Window -and (ConvertTo-SearchText $item.Window).Contains($query)) { $rank=4 }
            if ($rank -eq 9) { continue }
        }
        [pscustomobject]@{ Name=$item.Name; Title=$title; Open=$item.Open; Window=$item.Window; Taken=$item.Name -in $Taken; Rank=$rank }
    }
    $found | Sort-Object Rank,@{ Expression={ !$_.Open } },Title
}

# Сначала проверяем новую пару запретов и только после этого снимаем прежнюю.
# Медленные вызовы Windows – в фоновом потоке: чтение действующей политики занимает около 3 с,
# обход папок приложений – около 1,5 с, а такт окна идет раз в секунду. Такт только забирает готовое.
function Start-AppBackground($State,[string]$Key,[scriptblock]$Script,[object[]]$Arguments) {
    if ($State.Jobs[$Key]) { return }
    $shell=[powershell]::Create().AddScript($Script)
    foreach ($argument in $Arguments) { [void]$shell.AddArgument($argument) }
    $State.Jobs[$Key]=@{ Shell=$shell; Async=$shell.BeginInvoke(); Started=Get-Date }
}

# Готовый результат фонового вызова или $null, если он еще идет (или не запускался).
function Receive-AppBackground($State,[string]$Key) {
    $job=$State.Jobs[$Key]
    if (!$job) { return $null }
    if (!$job.Async.IsCompleted) {
        if (((Get-Date)-$job.Started).TotalSeconds -lt 60) { return $null }
        # Вызов Windows завис. Ждать его дальше нельзя: пока он числится за программой, новый запрет не начнется.
        if ($Key -eq 'write' -and $State.Cancel) { $State.Cancel.Stop=$true }
        [void]$job.Shell.BeginStop($null,$null)
        $State.Jobs.Remove($Key)
        return @{ Items=@(); Error='Windows не ответила за минуту' }
    }
    $State.Jobs.Remove($Key)
    $result=@{ Items=@(); Error='' }
    try {
        $result.Items=@($job.Shell.EndInvoke($job.Async) | ForEach-Object { "$_" })
        if ($job.Shell.Streams.Error.Count) { $result.Error="$($job.Shell.Streams.Error[0])" }
    } catch { $result.Error=$_.Exception.Message }
    finally { $job.Shell.Dispose() }
    $result
}

# Только ошибки доставки запроса WMI. Отрицательный ответ ActiveStore остается окончательным.
function Test-PolicyReadFailure($Record,[string]$Command) {
    $Record.FullyQualifiedErrorId -in "MI RESULT 1,$Command","HRESULT 0x80041001,$Command","HRESULT 0x80041032,$Command"
}

function Assert-LocalPolicy($Fw,[string]$Group) {
    $ErrorActionPreference='Stop'
    if (!$Fw.CurrentProfileTypes -or "$($Fw.LocalPolicyModifyState)" -ne '0') { throw 'Windows не подтвердила действие локальных правил.' }
    foreach ($profile in 1,2,4) {
        if (!$Fw.FirewallEnabled($profile) -or $Fw.ExcludedInterfaces($profile) -or
            ($Group -and !$Fw.IsRuleGroupEnabled($profile,$Group))) { throw 'Не подтверждена защита всех сетевых профилей.' }
    }
}

function Read-FirewallMonitor {
    $info=[Diagnostics.ProcessStartInfo]::new("$env:windir\System32\netsh.exe",'advfirewall monitor show firewall rule name=all verbose')
    $info.UseShellExecute=$false
    $info.CreateNoWindow=$true
    $info.RedirectStandardOutput=$true
    $reader=[Diagnostics.Process]::Start($info)
    try {
        $output=$reader.StandardOutput.ReadToEndAsync()
        if (!$reader.WaitForExit(2500) -or $reader.ExitCode -ne 0 -or !$output.Wait(250)) { throw 'Нет ответа брандмауэра.' }
        $output.GetAwaiter().GetResult()
    } finally {
        try { if (!$reader.HasExited) { $reader.Kill() } } finally { $reader.Dispose() }
    }
}

function Get-MonitoredAppRules($Fw,[string]$Group) {
    $ErrorActionPreference='Stop'
    Assert-LocalPolicy $Fw $Group
    $text=Read-FirewallMonitor
    if (!$text -or $text.TrimEnd() -notmatch '(?m)^Ok\.$') { throw 'Неполный ответ брандмауэра.' }
    $local=@{}
    foreach ($r in $Fw.Rules) {
        if ($r.Grouping -ne $Group) { continue }
        if ($local.ContainsKey($r.Name) -or !$r.Enabled -or $r.Action -ne 0 -or $r.Direction -notin 1,2) {
            throw 'Неоднозначное или отключенное правило.'
        }
        $local[$r.Name]=if ($r.Direction -eq 1) { 'In' } else { 'Out' }
    }
    # Каждое имя и направление должны совпасть с локальным правилом, которое сверяет Sync-AppRules.
    $active=@{}
    foreach ($block in ($text -split '(?m)^Rule Name:[ \t]*')) {
        $lines=$block -split '\r?\n'
        $name=$lines[0].Trim()
        if (!$local.ContainsKey($name)) { continue }
        $fields=@{}
        foreach ($line in $lines) {
            if ($line -notmatch '^([^:]+):[ \t]*(.*?)\s*$') { continue }
            if ($fields.ContainsKey($Matches[1])) { throw 'Неоднозначные параметры правила.' }
            $fields[$Matches[1]]=$Matches[2]
        }
        if ($active[$name] -or $fields.Grouping -ne $Group -or $fields.Enabled -ne 'Yes' -or
            $fields.Action -ne 'Block' -or $fields.Direction -ne $local[$name] -or
            $fields.Profiles -ne 'Domain,Private,Public' -or $fields['Rule source'] -ne 'Local Setting' -or
            $fields.RemoteIP -ne 'Any' -or $fields.Protocol -ne 'Any' -or $fields.InterfaceTypes -ne 'Any') {
            throw 'Параметры действующего запрета не совпали.'
        }
        $active[$name]=$true
    }
    if (!$active.Count) { throw 'Нет подтвержденных правил.' }
    $active.Keys
}

function Read-AppPolicy([string]$Group) {
    try { $rules=@(Get-NetFirewallRule -PolicyStore ActiveStore -Group $Group -ErrorAction Stop) }
    catch {
        if (!(Test-PolicyReadFailure $_ 'Get-NetFirewallRule')) { throw }
        return Get-MonitoredAppRules (New-Object -ComObject HNetCfg.FwPolicy2) $Group
    }
    foreach ($rule in $rules) {
        if ($rule.Enabled -eq 'True' -and $rule.Action -eq 'Block' -and $rule.PrimaryStatus -eq 'OK') { $rule.DisplayName }
    }
}

# В фоновом потоке нет функций основного окна.
$policyFunctions=foreach ($fn in 'Test-PolicyReadFailure','Assert-LocalPolicy','Read-FirewallMonitor','Get-MonitoredAppRules','Read-AppPolicy') {
    "function $fn { $((Get-Item Function:\$fn).Definition) }"
}
$AppPolicyReader=[scriptblock]::Create('param($Group)' + [Environment]::NewLine + ($policyFunctions -join [Environment]::NewLine) + [Environment]::NewLine + 'Read-AppPolicy $Group')

# Сетевые профили брандмауэра: строки с найденными проблемами. Запрос к Windows бывает быстрым, а бывает
# и на десятки секунд, поэтому идет в фоне. Known – проблемы, найденные раньше: их снимает только полный ответ.
$ProfileReader=[scriptblock]::Create('param($Group,$Known)' + [Environment]::NewLine + ($policyFunctions -join [Environment]::NewLine) + [Environment]::NewLine + {
    try { $profiles=@(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop) }
    catch {
        if (!(Test-PolicyReadFailure $_ 'Get-NetFirewallProfile') -or $Known) { throw 'Windows не подтвердила состояние сетевых профилей.' }
        Assert-LocalPolicy (New-Object -ComObject HNetCfg.FwPolicy2) $Group
        return
    }
    if ($profiles.Count -ne 3 -or 'Domain' -notin $profiles.Name -or 'Private' -notin $profiles.Name -or 'Public' -notin $profiles.Name) {
        throw 'Windows вернула не все сетевые профили.'
    }
    foreach ($item in $profiles) {
        if ("$($item.Enabled)" -ne 'True') { 'брандмауэр Windows выключен' }
        if ("$($item.AllowLocalFirewallRules)" -ne 'True') { 'групповая политика отключает правила Заслона' }
        $excluded=@($item.DisabledInterfaceAliases | Where-Object { $_ -and "$_" -ne 'NotConfigured' })
        if ($excluded.Count) { "брандмауэр не действует на: $($excluded -join ', ')" }
    }
}.ToString())

# Одна неудача еще ничего не значит: повторяем, а сбой сообщаем, если ответа нет больше минуты.
function Step-FirewallProfiles($Run,[datetime]$Now,[scriptblock]$Reader=$ProfileReader) {
    # После паузы или долгого перерыва прежний ответ не годится.
    if (!$Run.PolicyStep -or ($Now-$Run.PolicyStep).TotalSeconds -gt 30) {
        $Run.PolicyPending=$true
        $Run.PolicySince=$Run.PolicyAt=$Run.NextPolicy=$Now
    }
    $Run.PolicyStep=$Now
    $done=Receive-AppBackground $Run.Apps 'profiles'
    if ($done -and !$done.Error) {
        $Run.Policy=@($done.Items | Sort-Object -Unique)
        $Run.PolicyAt=$Now
        # Ответ на вопрос, заданный до смены сети, новую сеть не подтверждает.
        if ($Run.PolicyAsked -ge $Run.PolicySince) { $Run.PolicyPending=$false }
        $Run.NextPolicy=if ($Run.PolicyPending) { $Now } else { $Now.AddSeconds(10) }
    }
    elseif ($done) { $Run.NextPolicy=$Now.AddSeconds(1) }
    if (!$Run.Apps.Jobs['profiles'] -and $Now -ge $Run.NextPolicy) {
        $Run.PolicyAsked=$Now
        Start-AppBackground $Run.Apps 'profiles' $Reader @($AppGroup,[bool]$Run.Policy.Count)
    }
    if (($Now-$Run.PolicyAt).TotalSeconds -gt 60) { throw 'Windows больше минуты не подтверждает состояние брандмауэра.' }
}

# Записывает правила. В программе работает в отдельном потоке: одна запись занимает 20–35 мс, и сотня записей
# в потоке окна останавливала проверки VPN. Cancel.Stop прерывает работу между записями.
$AppRuleWriter={
    param($Open,$Add,$Remove,$Sources,$Group,$Cancel)
    $fw=& ([scriptblock]::Create($Open))
    foreach ($spec in $Add) {
        if ($Cancel.Stop) { return }
        $new=New-AppRule $spec.Id $Sources $spec.Direction $Group
        $fw.Rules.Add($new)
        $saved=$fw.Rules.Item($new.Name)
        if ($saved.Grouping -ne $Group -or !(Test-AppRule $saved $spec.Id $spec.Direction $Sources)) {
            throw 'Windows не подтвердила параметры запрета.'
        }
        $new.Name
    }
    foreach ($name in $Remove) {
        if ($Cancel.Stop) { return }
        $fw.Rules.Remove($name)
    }
}

function Start-AppRuleWriter($State,[object[]]$Add,[string[]]$Remove,[string]$Sources,[string]$Group) {
    $State.Cancel=[hashtable]::Synchronized(@{ Stop=$false })
    $State.WriteFor=$Sources
    # В другом потоке функций программы нет, поэтому их текст передается вместе с заданием.
    $script=[scriptblock]::Create("param(`$Open,`$Add,`$Remove,`$Sources,`$Group,`$Cancel)`nfunction New-AppRule {`n${function:New-AppRule}`n}`nfunction Test-AppRule {`n${function:Test-AppRule}`n}`n& {`n$AppRuleWriter`n} `$Open `$Add `$Remove `$Sources `$Group `$Cancel")
    Start-AppBackground $State 'write' $script @($State.OpenFirewall,$Add,$Remove,$Sources,$Group,$State.Cancel)
}

# Приводит правила программ к нужному виду. Порядок всегда один: добавить новые, дождаться, пока Windows
# подтвердит их в действующей политике, и только потом снять лишние. Запрет сильнее разрешения, поэтому
# в промежутке программы остаются без сети, но не без защиты.
# Async: такт сравнивает правила и отдает запись в фон, результат видит следующий такт. Без Async все сразу.
function Sync-AppRules([string[]]$Targets,[string]$Sources,$Fw,[object[]]$Existing,$State,[string]$Group=$AppGroup,[int]$Limit=0) {
    $async=[bool]$State.Async
    if ($async) {
        $done=Receive-AppBackground $State 'write'
        if ($done -and $done.Error) { $State.Verified=$false; throw "Не удалось записать правила программ: $($done.Error)" }
    }
    $wanted=[ordered]@{}
    foreach ($id in $Targets) {
        foreach ($dir in 2,1) { $wanted["$dir|$id"]=@{ Id=$id; Direction=$dir } }
    }
    $all=@{}
    foreach ($key in $wanted.Keys) { $all[$key]=$true }
    $remove=@()
    $keep=@{}
    foreach ($item in $Existing) {
        if ($item.Grouping -ne $Group -or !$item.Name.StartsWith("$Group ")) { continue }
        # Правил сотни, сверка идет каждый такт: вызов функции здесь дороже самого чтения свойств.
        $id=if ($item.ApplicationName) { $item.ApplicationName } else { $item.LocalAppPackageId }
        $key="$($item.Direction)|$id"
        if ($wanted.Contains($key) -and (Test-AppRule $item $id $item.Direction $Sources)) {
            $keep[$item.Name]=$true
            $wanted.Remove($key)
        }
        # Сеть закрывается целиком: запреты «все, кроме туннеля» не мешают. Они остаются, и вернуть сеть
        # можно без новой записи, только сняв полные запреты.
        elseif ($async -and $Sources -eq '*' -and $all[$key] -and $item.LocalAddresses -ne '*') { continue }
        else { $remove+=$item.Name }
    }
    foreach ($name in $remove) { if ($keep[$name]) { throw 'Повторяется имя правила программ.' } }
    $State.Pending=$wanted.Count+$remove.Count
    $State.Changed=0
    if ($async) {
        $done=Receive-AppBackground $State 'policy'
        if ($done) {
            $State.Confirmed=@{}
            if ($done.Error) { $State.Verified=$false; throw 'Windows не подтвердила действующие запреты для программ. Повторяю проверку.' }
            foreach ($name in $done.Items) { $State.Confirmed[$name]=$true }
            foreach ($name in $State.PolicyNames) {
                if ($keep[$name] -and !$State.Confirmed[$name]) { $State.Confirmed=@{}; $State.Verified=$false; throw 'Правило программ отсутствует в действующей политике Windows.' }
            }
            $State.CheckAt=(Get-Date).AddSeconds($State.CheckEvery)
        }
        $State.Verified=$true
        foreach ($name in $keep.Keys) { if (!$State.Confirmed[$name]) { $State.Verified=$false; break } }
        if ($State.Jobs['write']) {
            # Решение изменилось, пока шла запись: прерываем ее, следующий такт начнет нужную.
            if ($State.WriteFor -ne $Sources) { $State.Cancel.Stop=$true }
        }
        elseif ($wanted.Count) {
            $add=@($wanted.Values)
            if ($Limit) { $add=@($add | Select-Object -First $Limit) }
            $State.Changed=$add.Count
            Start-AppRuleWriter $State $add @() $Sources $Group
        }
        else {
            if ($remove.Count -and (!$keep.Count -or $State.Verified)) {
                if ($Limit) { $remove=@($remove | Select-Object -First $Limit) }
                Start-AppRuleWriter $State @() $remove $Sources $Group
            }
            if ($keep.Count -and !$State.Jobs['policy'] -and (!$State.Verified -or (Get-Date) -ge $State.CheckAt)) {
                $State.PolicyNames=@($keep.Keys)
                Start-AppBackground $State 'policy' $State.PolicyReader @($Group)
            }
        }
        $State.Count=$keep.Count
        $State.Sources=$Sources
        return
    }
    if ($wanted.Count) {
        foreach ($name in & $AppRuleWriter '$Fw' @($wanted.Values) @() $Sources $Group @{}) { $keep[$name]=$true }
    }
    if ($keep.Count -and ($wanted.Count -or $remove.Count -or (Get-Date) -ge $State.CheckAt)) {
        $active=@{}
        foreach ($rule in Get-NetFirewallRule -PolicyStore ActiveStore -Group $Group -ErrorAction Stop) {
            if ($rule.Enabled -eq 'True' -and $rule.Action -eq 'Block' -and $rule.PrimaryStatus -eq 'OK') {
                $active[$rule.DisplayName]=$true
            }
        }
        foreach ($name in $keep.Keys) {
            if (!$active[$name]) { throw 'Правило программ отсутствует в действующей политике Windows.' }
        }
        $State.CheckAt=(Get-Date).AddSeconds($State.CheckEvery)
    }
    foreach ($name in $remove) { $Fw.Rules.Remove($name) }
    $State.Pending=0
    $State.Count=$keep.Count
    $State.Sources=$Sources
    $State.Changed=$wanted.Count
}

function New-AppState {
    @{ Targets=@(); Learned=@{}; Known=@{}; Names=''; CheckAt=[datetime]::MinValue; ScanAt=[datetime]::MinValue; RuleTicks=0L
       Async=$false; Jobs=@{}; Verified=$false; Pending=0; CheckEvery=20; Runtime=$null; Confirmed=@{}; Cancel=$null; WriteFor=''; OpenFirewall='New-Object -ComObject HNetCfg.FwPolicy2'; PolicyNames=@(); PolicyReader=$AppPolicyReader; ScanKey=''
       Count=0; Children=0; Shared=0; Missing=@(); NotInstalled=@(); Alerts=@(); Bypassed=@(); Watched=@(); Hold='Проверяю программы'; Error=''; Sources='' }
}

function Update-AppTargets($State,[string[]]$Names,[object[]]$Processes,[datetime]$Now) {
    $key=$Names -join '|'
    if ($key -ne $State.Names -or $Now -ge $State.ScanAt) {
        $installed=$null
        if ($State.Async) {
            # Обход папок – в фоне; до результата действует прежний список.
            $done=Receive-AppBackground $State 'scan'
            if ($done -and $done.Error) { $State.ScanAt=$Now.AddSeconds(45) }
            elseif ($done -and $State.ScanKey -eq $key) { $installed=$done.Items }
            elseif (!$State.Jobs['scan']) {
                $State.ScanKey=$key
                $reader=[scriptblock]::Create("param(`$Names,`$ProtectedApps,`$NeverClose)`nfunction Get-InstalledAppTargets {`n$(${function:Get-InstalledAppTargets})`n}`nGet-InstalledAppTargets `$Names")
                Start-AppBackground $State 'scan' $reader @($Names, $ProtectedApps, $NeverClose)
            }
        }
        else { $installed=@(Get-InstalledAppTargets $Names) }
        if ($null -ne $installed) {
            $State.Installed=@($installed)
            $State.Names=$key
            $State.ScanAt=$Now.AddSeconds(45)
            foreach ($file in @($State.Learned.Keys)) {
                if ([IO.Path]::GetFileNameWithoutExtension($file) -notin $Names -or ![IO.File]::Exists($file)) { $State.Learned.Remove($file) }
            }
        }
    }
    $targets=@{}
    foreach ($id in $State.Installed) { $targets[$id]=$true }
    # Файл, найденный по ярлыку, получает запрет до первого запуска программы.
    foreach ($name in $Names) { foreach ($file in $State.Known[$name]) { if ($file) { $targets[$file]=$true } } }
    foreach ($p in $Processes) {
        if (!$p.Child -and $p.Path -and $p.Name -notmatch $ProtectedApps -and $p.Name -notmatch $NeverClose) {
            $State.Learned[$p.Path]=$true
        }
    }
    foreach ($file in $State.Learned.Keys) { $targets[$file]=$true }
    $State.Targets=@($targets.Keys)
    $known=@(foreach ($id in $State.Targets) { [IO.Path]::GetFileNameWithoutExtension($id) })
    # Не установлена – просто нечего защищать; «Missing» – только запущенные без правила.
    $State.NotInstalled=@($Names | Where-Object { $_ -notin $known })
    $State.Missing=@()
    $State.Children=0
    $State.Shared=0
    $sharedNames=@{}
    foreach ($p in $Processes) {
        if ($p.Child) {
            $State.Children++
            if (!$p.Path -or !$targets[$p.Path]) {
                $State.Shared++
                if ($p.Name) { $sharedNames[$p.Name]=$true }
            }
        } elseif (!$p.Path -or !$targets[$p.Path]) { $State.Missing+=@($p.Name) }
    }
    $State.SharedNames=@($sharedNames.Keys | Sort-Object)
}

function Set-AppBarrier($State,[string]$Sources) {
    $main=@(); $runtime=@()
    foreach ($rule in Get-ZaslonFwRule) {
        if ($rule.Grouping -ne $AppGroup) { continue }
        if ($rule.ApplicationName -match $RuntimeFiles) { $runtime+=$rule } else { $main+=$rule }
    }
    Sync-AppRules @($State.Targets -notmatch $RuntimeFiles) $Sources $(if (!$State.Async) { Get-Fw }) $main $State
    if ($State.Changed -or $main.Count -ne $State.Count) { $script:fwSnap=$null }
    if ($State.Async) { Update-RuntimeRules $State $Sources $runtime }
}

# Среде выполнения Codex всегда закрыты все адреса, кроме адреса туннеля. При паузе, проверке или
# обрыве эти правила не переписываются: сотни записей подряд останавливали окно и проверки VPN
# на 7–13 с, за это время проверки могли устареть, и сеть программ закрылась бы снова.
function Update-RuntimeRules($State,[string]$Sources,[object[]]$Existing) {
    if (!$State.Runtime) { $State.Runtime=New-AppState; $State.Runtime.CheckEvery=300; $State.Runtime.NextAt=[datetime]::MinValue }
    $rt=$State.Runtime
    $rt.Async=$true
    $targets=@($State.Targets -match $RuntimeFiles)
    $key="$($targets.Count)|$($Existing.Count)"
    # Адрес туннеля берем, только когда связь через VPN подтверждена. До этого верим прежним правилам.
    if ($Sources -ne '*' -and $Sources -ne $rt.Wanted) { $rt.Wanted=$Sources; $rt.NextAt=[datetime]::MinValue }
    if ($key -eq $rt.Key -and !$rt.Pending -and !$rt.Jobs['policy'] -and !$rt.Jobs['write'] -and (Get-Date) -lt $rt.NextAt) { return }
    $wanted=if ($rt.Wanted) { $rt.Wanted } elseif ($Existing.Count) { $Existing[0].LocalAddresses } else { '*' }
    Sync-AppRules $targets $wanted $null $Existing $rt $AppGroup 16
    $rt.Key=$key
    $rt.NextAt=(Get-Date).AddSeconds(30)
    if ($rt.Changed -or $Existing.Count -ne $rt.Count) { $script:fwSnap=$null }
}

function Set-AppHoldReason($Guard,[string]$Reason) {
    if ($Guard.Hold -eq $Reason -and !$Guard.Error) { return }
    if ($Reason) {
        if (!$Guard.Hold -or !$Guard.Since) { $Guard.Since=Get-Date }
        Show-Note 'Сеть программ закрыта' $Reason 'Warning' -Quiet
    } else {
        $elapsed=if ($Guard.Since) { " Блокировка длилась $([int]((Get-Date)-$Guard.Since).TotalSeconds) с." }
        Show-Note 'Доступ программ восстановлен' "Разрешена связь через VPN.$elapsed" -Quiet
        $Guard.Since=$null
    }
    $Guard.Hold=$Reason
}
function Close-AppNetwork([string]$Reason) {
    if ($Mock) { return }
    $guard=$run.Apps
    $run.LinkVerified=$false
    $run.CountryOkAt=[datetime]::MinValue
    $run.LeakProof=''
    $run.LeakStats=$null
    $run.LeakAt=[datetime]::MinValue
    $run.LeakRetries=0
    $run.LeakDue=Get-Date
    $guard.CheckAt=[datetime]::MinValue
    $script:fwSnap=$null
    Set-AppBarrier $guard '*'
    Set-AppHoldReason $guard $Reason
}

function Update-AppProtection {
    $guard=$run.Apps
    $now=Get-Date
    $vpn=@($run.Net | Where-Object { $_.Name -eq $Config.VpnAdapter -and $_.Up })
    $run.Tunnel=@()
    if ($vpn.Count -eq 1) {
        $run.Tunnel=@($vpn[0].IPv4 | Where-Object { $_ -and $_ -notlike '169.254.*' } | Select-Object -First 1)
        $run.Tunnel+=@($vpn[0].IPv6 | Where-Object { $_ } | Select-Object -First 1)
    }
    # Свежесть проверок считаем на начало такта: собственная работа такта не делает их устаревшими.
    $hold=Get-AppHold $run $facts $Config $(if ($run.LastTick) { $run.LastTick } else { $now })
    if ($Mock) {
        $guard.Hold=$hold
        $guard.Count=2*@($Config.CloseApps).Count
        return
    }
    $names=@($Config.CloseApps)
    $procs=[Zaslon.AppReader]::Processes($names)
    Update-AppTargets $guard $names $procs $now
    # BypassSet заполнен, только если вы разрешили исключения AmneziaVPN. Адреса Claude из него не считаются,
    # а пока они неизвестны, исключения не действуют.
    $claudeIps=@($run.ClaudeIps | Where-Object { $_ })
    $sites=if ($claudeIps.Count) { $run.BypassSet }
    $alerts=@([Zaslon.AppReader]::Audit($procs,$run.Tunnel,$guard.Targets,$sites.Starts,$sites.Ends,$claudeIps))
    $guard.Bypassed=@([Zaslon.AppReader]::Bypassed)
    $guard.Watched=@([Zaslon.AppReader]::Watched)
    if ($alerts.Count -and !$guard.Alerts.Count) {
        Show-Note 'Обнаружен адрес вне VPN' ($alerts -join ', ') 'Warning'
    }
    $guard.Alerts=$alerts
    if ($alerts.Count) { $hold="Сокет вне VPN · $($alerts -join ', ')" }
    $sources=if ($hold) { '*' } else { Get-BlockedSources $run.Tunnel }
    $old=$guard.Sources
    Set-AppBarrier $guard $sources
    if ($old -eq $sources -and $guard.Changed) {
        Write-ZaslonLog "Программы | добавлено или восстановлено правил: $($guard.Changed)"
    }
    Set-AppHoldReason $guard $hold
    $guard.Error=''
}

# Windows может принять UDP-датаграмму и затем отбросить ее. Время в XML дано в миллисекундах.
function Test-UdpDrop($Probe,$Items) {
    if ($Probe.Type -ne 'Udp' -or $Probe.Outcome -ne 'Silent' -or !$Probe.SentUtc -or !$Probe.LocalPort) { return $false }
    $start=$Probe.SentUtc.AddTicks(-($Probe.SentUtc.Ticks % [TimeSpan]::TicksPerMillisecond))
    foreach ($item in $Items) {
        $h=$item.header
        if ($item.type -notin 'FWPM_NET_EVENT_TYPE_PUBLIC_CLASSIFY_DROP','FWPM_NET_EVENT_TYPE_CLASSIFY_DROP' -or
            $item.classifyDrop.msFwpDirection -ne 'MS_FWP_DIRECTION_OUT' -or !$h.appId.asString -or
            $h.ipVersion -ne 'FWP_IP_VERSION_V4' -or $h.ipProtocol -ne '17' -or
            $h.localAddrV4 -ne $Probe.Local -or $h.localPort -ne "$($Probe.LocalPort)" -or
            $h.remoteAddrV4 -ne $Probe.Remote -or $h.remotePort -ne "$($Probe.Port)") { continue }
        $at=[datetime]::MinValue
        if ([datetime]::TryParseExact($h.timeStamp,'yyyy-MM-ddTHH:mm:ss.fffZ',[cultureinfo]::InvariantCulture,
                [Globalization.DateTimeStyles]::AdjustToUniversal,[ref]$at) -and
            $at -ge $start -and $at -le [datetime]::UtcNow) { return $true }
    }
    $false
}

function Stop-UdpRead($Job) {
    if (!$Job.Reader) { return }
    try { if (!$Job.Reader.HasExited) { $Job.Reader.Kill() } } catch {}
    try { $Job.Reader.Dispose() } catch {}
    $Job.Reader=$Job.Output=$null
}

function Start-UdpRead($Job) {
    try {
        $path=[Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
        $info=[Diagnostics.ProcessStartInfo]::new("$env:windir\System32\netsh.exe",
            ('wfp show netevents file=- protocol=17 remoteport=53 "appid={0}" timewindow=30' -f $path))
        $info.UseShellExecute=$false
        $info.CreateNoWindow=$true
        $info.RedirectStandardOutput=$true
        $Job.Reader=[Diagnostics.Process]::Start($info)
        $Job.Output=$Job.Reader.StandardOutput.ReadToEndAsync()
    } catch { Stop-UdpRead $Job }
}

# Читаем один снимок для всех проб. Повторяем в пределах прежнего срока, пока есть пробелы.
function Step-UdpRead($Job,[bool]$CanRetry) {
    if ($Job.Native) {
        foreach ($probe in $Job.Probes) {
            if ($probe.Type -ne 'Udp' -or !$probe.SentUtc -or $probe.DropConfirmed -or $probe.Outcome -ne 'Silent') { continue }
            try {
                $probe.DropConfirmed=[Zaslon.UdpDrops]::Seen($probe.Local,$probe.LocalPort,$probe.Remote,$probe.Port,$probe.SentUtc)
            } catch { } # Останется проверка через netsh.
        }
    }
    if ($Job.Reader) {
        try {
            if (!$Job.Reader.HasExited -or !$Job.Output.IsCompleted) { return }
            if ($Job.Reader.ExitCode -eq 0) {
                $xml=[xml]$Job.Output.GetAwaiter().GetResult().Trim()
                foreach ($probe in $Job.Probes) {
                    if (Test-UdpDrop $probe $xml.netEvents.item) { $probe.DropConfirmed=$true }
                }
            }
        } catch { } # Без записи Windows запрет не подтвержден.
        Stop-UdpRead $Job
    }
    if ($CanRetry) {
        foreach ($probe in $Job.Probes) {
            if ($probe.SentUtc -and !$probe.DropConfirmed -and $probe.Outcome -eq 'Silent') {
                Start-UdpRead $Job
                break
            }
        }
    }
}
