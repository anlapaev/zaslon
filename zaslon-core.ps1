# Логика «Заслона» без побочных действий: проверяется на выдуманных данных.

$LockGroup = 'Zaslon Lock'
$CountryGroup = 'Zaslon Country'
$OldGroups = @('Amnezia Internet Lock', 'Geo Guard')   # прежние версии
$TravelGroup = 'Zaslon Travel'
# Сеть Anthropic: в ней Claude, Claude Code и сайты Anthropic. Используется режимом «Поездка».
$AnthropicRanges = @('160.79.104.0/21', '2607:6bc0::/48')
$ClaudeDomains = @('claude.ai', 'claude.com', 'api.anthropic.com', 'anthropic.com', 'console.anthropic.com', 'platform.claude.com')

# Правило поездки: запрет соединений с Anthropic на всех подключениях, включая VPN.
function Get-TravelSpec([string[]]$Addresses, [string]$Tag) {
    $list = @(@($AnthropicRanges) + @($Addresses) | Where-Object { $_ } | Sort-Object -Unique)
    @{ Name = "Zaslon Travel $Tag"; Group = $TravelGroup; InterfaceTypes = 'All'; Enabled = $true
       Protocol = 256; RemotePorts = '*'; RemoteAddresses = $list -join ',' }
}

# Переносим только параметры пользователя. Сетевые адреса и источники обновлений остаются локальными.
# Имя процесса без .exe. Пробелы бывают («Docker Desktop»), кавычек и знаков подстановки быть не должно.
$AppNamePattern = '\A[\w-](?:[\w .+&()-]{0,98}[\w+)-])?\z'
$NeverClose = 'amnezia|openvpn|wireguard|tun2socks|xray'
$ProtectedApps = '^(explorer|dwm|winlogon|csrss|lsass|services|svchost|smss|wininit|system|registry|idle|powershell|pwsh|conhost|' +
    'sihost|taskhostw|ctfmon|fontdrvhost|searchhost|startmenuexperiencehost|shellexperiencehost|textinputhost|' +
    'applicationframehost|systemsettings|lockapp|runtimebroker|securityhealthsystray|msmpeng|amnezia.*|openvpn|wireguard|tun2socks|xray)$'
$profileFlags = @('CheckCountry','CloseAppsOnForeign','CloseAppsOnVpnDrop','RepairFirewall','KeepLog')
$profileKeys = $profileFlags + @('AllowedCountries','CloseApps','CloseAppsDelaySeconds','ExclusionsPolicy')

function New-ZaslonProfile($Settings, [string]$Dns = 'Keep') {
    $data = [ordered]@{ Format='Zaslon/1'; Dns=$Dns }
    foreach ($key in $profileKeys) { $data[$key] = $Settings.$key }
    [pscustomobject]$data
}

function Assert-ZaslonProfile($Profile) {
    $keys = $profileKeys + @('Format','Dns')
    if ($Profile -isnot [pscustomobject] -or $Profile.Format -isnot [string] -or $Profile.Format -cne 'Zaslon/1' -or
        (Compare-Object $keys @($Profile.PSObject.Properties.Name) -CaseSensitive)) { throw 'Нужен файл настроек Заслона формата Zaslon/1 без лишних полей.' }
    foreach ($key in $profileFlags) {
        if ($Profile.$key -isnot [bool]) { throw "Ожидался переключатель $key." }
    }
    if ($Profile.Dns -isnot [string] -or $Profile.Dns -cnotin 'Keep','Https','Auto') { throw 'Неизвестный режим DNS.' }
    if ($Profile.ExclusionsPolicy -isnot [string] -or $Profile.ExclusionsPolicy -cnotin 'ask','block','allow') { throw 'Неизвестный режим исключений.' }
    $delay = $Profile.CloseAppsDelaySeconds
    if (($delay -isnot [int] -and $delay -isnot [long]) -or $delay -lt 0 -or $delay -gt 60) { throw 'Задержка закрытия программ должна быть от 0 до 60 секунд.' }
    if ($Profile.AllowedCountries -isnot [array] -or !$Profile.AllowedCountries.Count -or $Profile.AllowedCountries.Count -gt 250) { throw 'Укажите хотя бы одну разрешенную страну.' }
    foreach ($country in $Profile.AllowedCountries) {
        if ($country -isnot [string] -or $country -cnotmatch '\A[A-Z]{2}\z') { throw 'Для каждой страны укажите двухбуквенный код латиницей.' }
    }
    if ($Profile.CloseApps -isnot [array] -or $Profile.CloseApps.Count -gt 100) { throw 'Укажите не более 100 программ.' }
    foreach ($app in $Profile.CloseApps) {
        if ($app -isnot [string] -or $app -notmatch $AppNamePattern -or $app -match '\.exe$' -or
            $app -match $ProtectedApps -or $app -match $NeverClose) { throw 'Проверьте имена программ. Системные процессы, VPN и пути к файлам запрещены.' }
    }
    foreach ($key in 'AllowedCountries','CloseApps') {
        if (@($Profile.$key | Sort-Object -Unique).Count -ne $Profile.$key.Count) { throw 'Уберите повторяющиеся страны или программы.' }
    }
}

function Read-ZaslonProfile([string]$Path) {
    $file = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($file.PSIsContainer -or $file.Extension -ine '.json' -or $file.Length -gt 65536) { throw 'Выберите файл JSON размером до 64 КБ.' }
    $raw = [IO.File]::ReadAllText($file.FullName, [Text.UTF8Encoding]::new($false,$true))
    if ($raw -notmatch '^\s*\{') { throw 'В файле нет профиля Заслона.' }
    try { $profile = ConvertFrom-Json -InputObject $raw -ErrorAction Stop } catch { throw 'Не удалось прочитать JSON. Настройки не изменены.' }
    Assert-ZaslonProfile $profile
    $profile
}

function Write-ZaslonProfile([string]$Path,$Profile) {
    Assert-ZaslonProfile $Profile
    if ([IO.Path]::GetExtension($Path) -ine '.json' -or $Path -match ':[^\\/]*:|[^\\/](:)(?![\\/])') { throw 'Выберите новый файл с расширением .json.' }
    $bytes = [Text.Encoding]::UTF8.GetBytes(($Profile | ConvertTo-Json -Depth 4))
    if ([IO.File]::Exists($Path)) { throw 'Файл уже существует. Выберите другое имя.' }
    $file = [IO.File]::Open($Path,'CreateNew','Write','None')
    try { $file.Write($bytes,0,$bytes.Length) } finally { $file.Dispose() }
}

function Merge-ZaslonProfile($Current,$Profile) {
    Assert-ZaslonProfile $Profile
    $copy = $Current.PSObject.Copy()
    foreach ($key in $profileKeys) { $copy.$key = $Profile.$key }
    $copy
}

function Write-ZaslonConfig([string]$Path,[string]$Expected,$Settings,[string]$Backup) {
    $temp = "$Path.$([guid]::NewGuid()).tmp"
    try {
        [IO.File]::WriteAllText($temp, ($Settings | ConvertTo-Json -Depth 6), [Text.Encoding]::UTF8)
        if ((Get-FileHash -LiteralPath $Path).Hash -ne $Expected) { throw 'Настройки изменились на диске. Перезапустите Заслон и повторите попытку.' }
        if ($Backup) { [IO.File]::Replace($temp,$Path,$Backup) }
        else { [IO.File]::Replace($temp,$Path,[NullString]::Value) }
        (Get-FileHash -LiteralPath $Path).Hash
    } finally { if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) } }
}

# Файлы программы: их ставит установщик и обновляет само приложение.
$AppFiles = @('zaslon.ps1', 'zaslon-core.ps1', 'zaslon-ui.xaml', 'zaslon-flyout.xaml', 'release-key.xml', 'update.ps1', 'CHANGELOG.md',
    'zaslon-dns.ps1', 'zaslon-apps.ps1', 'install.ps1', 'install.cmd', 'off.cmd', 'uninstall.cmd')

# Отпечаток версии: меняется при любом изменении файлов программы.
function Get-AppHash([string]$Folder) {
    $parts = foreach ($file in $AppFiles) {
        $path = Join-Path $Folder $file
        if (Test-Path $path) { "$file=$((Get-FileHash $path -Algorithm SHA256).Hash)" } else { "$file=-" }
    }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { -join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($parts -join ';')) | ForEach-Object { $_.ToString('x2') }) }
    finally { $sha.Dispose() }
}
$PhysicalTypes = 'Lan,Wireless,RemoteAccess'

# Адреса, которые не ведут в интернет: домашняя сеть и служебные.
# 100.64.0.0/10 сюда не входит: за обычной сетевой картой это сеть провайдера.
$LocalNetworks = @(
    '10.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
    '192.168.0.0/16', '224.0.0.0/4', '255.255.255.255/32'
)
# Такие адреса не могут быть VPN-сервером в интернете.
$NotServerNetworks = $LocalNetworks + @('0.0.0.0/8', '100.64.0.0/10')

# Типы сетей, которые правила брандмауэра точно закрывают.
$CoveredTypes = @(
    'Ethernet', 'Ethernet3Megabit', 'FastEthernetT', 'FastEthernetFx', 'GigabitEthernet',
    'Wireless80211', 'Ppp', 'Tunnel', 'Loopback'
)

function ConvertTo-IpNumber([string]$Ip) {
    $bytes = [System.Net.IPAddress]::Parse($Ip).GetAddressBytes()
    [array]::Reverse($bytes)
    [uint64][BitConverter]::ToUInt32($bytes, 0)
}

function Get-IpSpan([string]$Cidr) {
    $address, $bits = $Cidr -split '/'
    $start = ConvertTo-IpNumber $address
    $size = [uint64][math]::Pow(2, 32 - [int]$bits)
    [pscustomobject]@{ Start = $start; End = $start + $size - 1 }
}

function Test-InNetwork([string]$Ip, [string[]]$Networks) {
    $n = ConvertTo-IpNumber $Ip
    foreach ($cidr in $Networks) {
        $span = Get-IpSpan $cidr
        if ($n -ge $span.Start -and $n -le $span.End) { return $true }
    }
    $false
}

# Быстрый поиск адреса в большом списке диапазонов: диапазоны сортируются и сливаются
# один раз, дальше поиск двоичный. Нужен, когда исключений Amnezia тысячи.
function New-SpanSet([string[]]$Items) {
    $spans = @($Items | Where-Object { $_ -and $_ -notmatch ':' } |
        ForEach-Object { Get-IpSpan $(if ($_ -match '/') { $_ } else { "$_/32" }) } | Sort-Object Start)
    $starts = New-Object System.Collections.Generic.List[uint64]
    $ends = New-Object System.Collections.Generic.List[uint64]
    foreach ($span in $spans) {
        $last = $ends.Count - 1
        if ($last -ge 0 -and $span.Start -le $ends[$last] + 1) { if ($span.End -gt $ends[$last]) { $ends[$last] = $span.End } }
        else { $starts.Add($span.Start); $ends.Add($span.End) }
    }
    @{ Starts = $starts.ToArray(); Ends = $ends.ToArray() }
}

function Test-SpanSet($Set, [string]$Ip) {
    if (-not $Set -or $Set.Starts.Count -eq 0 -or $Ip -match ':') { return $false }
    $n = ConvertTo-IpNumber $Ip
    $lo = 0; $hi = $Set.Starts.Count - 1
    while ($lo -le $hi) {
        $mid = [int][math]::Floor(($lo + $hi) / 2)
        if ($n -lt $Set.Starts[$mid]) { $hi = $mid - 1 }
        elseif ($n -gt $Set.Ends[$mid]) { $lo = $mid + 1 }
        else { return $true }
    }
    $false
}

$NotServerSet = New-SpanSet $NotServerNetworks
function Test-NotServerIp([string]$Ip) { Test-SpanSet $NotServerSet $Ip }

# Все интернет-адреса, кроме домашней сети и VPN-серверов.
function Get-BlockRange([string[]]$ServerIp) {
    $set = New-SpanSet ($LocalNetworks + @($ServerIp | Where-Object { $_ }))
    $next = [uint64]16777216          # 1.0.0.0
    $last = [uint64]4294967295        # 255.255.255.255
    $format = { param([uint64]$n) '{0}.{1}.{2}.{3}' -f ($n -shr 24), (($n -shr 16) -band 255), (($n -shr 8) -band 255), ($n -band 255) }
    for ($i = 0; $i -lt $set.Starts.Count; $i++) {
        if ($set.Starts[$i] -gt $next) { '{0}-{1}' -f (& $format $next), (& $format ($set.Starts[$i] - 1)) }
        if ($set.Ends[$i] + 1 -gt $next) { $next = $set.Ends[$i] + 1 }
    }
    if ($next -le $last) { '{0}-{1}' -f (& $format $next), (& $format $last) }
    '2000::/3'   # весь интернет по IPv6
    '64:ff9b::/96'; '64:ff9b:1::/48'   # NAT64: интернет IPv4, спрятанный в IPv6
}

# Серверы VPN по свежести: увиденные сейчас – в конце. Хранятся последние $Keep, чтобы
# адрес, однажды принятый за сервер, не оставался открытым навсегда.
function Update-ServerList([string[]]$Servers, [string[]]$Seen, [int]$Keep = 5) {
    $Seen = @($Seen | Where-Object { $_ } | Select-Object -Unique)
    @(@($Servers | Where-Object { $_ -and $Seen -notcontains $_ }) + $Seen | Select-Object -Last $Keep)
}

# Набор правил. У каждого поколения свое имя, чтобы новые правила можно было
# создать раньше, чем удалить старые, и не остаться ни на миг без защиты.
function Get-RuleSpec([string[]]$Servers, [string]$Tag, [bool]$Foreign, [string[]]$Bypass = @(), [int]$PartSize = 400) {
    $all = @(Get-BlockRange (@($Servers) + @($Bypass)))
    $countryRanges = (Get-BlockRange $Servers) -join ','
    $lock = @{ Group = $LockGroup; InterfaceTypes = $PhysicalTypes; Enabled = $true }
    # Тысячи исключений дают тысячи диапазонов: делим их на несколько правил поменьше.
    for ($i = 0; $i -lt $all.Count; $i += $PartSize) {
        $suffix = if ($i) { " p$($i / $PartSize + 1)" } else { '' }
        $part = ($all[$i..([math]::Min($i + $PartSize, $all.Count) - 1)]) -join ','
        $lock + @{ Name = "Zaslon Lock addresses $Tag$suffix"; Protocol = 256; RemotePorts = '*'; RemoteAddresses = $part }
        # Входящие с тех же адресов: проброс порта или UPnP на роутере открыл бы настоящий адрес.
        $lock + @{ Name = "Zaslon Lock inbound $Tag$suffix"; Protocol = 256; RemotePorts = '*'; RemoteAddresses = $part; Direction = 1 }
    }
    @(
        $lock + @{ Name = "Zaslon Lock DNS UDP $Tag"; Protocol = 17; RemotePorts = '53'; RemoteAddresses = '*' }
        $lock + @{ Name = "Zaslon Lock DNS TCP $Tag"; Protocol = 6; RemotePorts = '53'; RemoteAddresses = '*' }
        @{ Name = "Zaslon Country $Tag"; Group = $CountryGroup; InterfaceTypes = 'All'; Enabled = $Foreign
           Protocol = 256; RemotePorts = '*'; RemoteAddresses = $countryRanges }
    )
}

# --- сайты-исключения Amnezia (раздельное туннелирование) -------------------------------
# Amnezia пускает сайты-исключения мимо туннеля отдельными маршрутами через Wi-Fi или кабель.
# Один туннель – один сервер: если маршрут к известному серверу на месте, все остальное
# мимо туннеля – исключения. Решение одно на все исключения: пропускать или нет.
#   NewServer - новый сервер VPN (сервер сменился, а исключений нет);
#   Bypass    - подтвержденные исключения, которые Amnezia сейчас ведет мимо туннеля;
#   Pending   - новые исключения, ждут подтверждения (пока закрыты);
#   Ambiguous - сервер сменился и одновременно есть исключения: отличить нельзя.
function Get-RouteClasses([string[]]$Routes, [string[]]$Servers, [bool]$Allow) {
    $known = 0
    $unknown = New-Object System.Collections.Generic.List[string]
    foreach ($route in @($Routes | Where-Object { $_ } | Sort-Object -Unique)) {
        if ($Servers -contains $route) { $known++ } else { $unknown.Add($route) }
    }
    $newServer = if ($known -eq 0 -and $unknown.Count -eq 1 -and $unknown[0] -notmatch '/') { $unknown[0] }
    $sites = New-Object System.Collections.Generic.List[string]
    $huge = New-Object System.Collections.Generic.List[string]
    foreach ($route in $unknown) {
        if ($route -eq $newServer) { continue }
        # Огромные диапазоны мимо VPN не разрешаются никогда: это уже не «сайты».
        if ($route -match '/(\d+)$' -and [int]$Matches[1] -lt 16) { $huge.Add($route) } else { $sites.Add($route) }
    }
    @{
        NewServer = $newServer
        Bypass    = $(if ($Allow) { $sites.ToArray() } else { @() })
        Pending   = $(if ($Allow) { @() } else { $sites.ToArray() })
        Huge      = $huge.ToArray()
        Ambiguous = $known -eq 0 -and $unknown.Count -gt 1
    }
}

# Системный прокси: в домашней сети он может выпустить программы мимо VPN.
# ProxyServer бывает «host:port» или «http=host:port;https=host:port».
function Get-ProxyRisk([string]$ProxyServer) {
    $hosts = @($ProxyServer -split ';' | ForEach-Object { ($_ -replace '^\w+=', '') -replace '^\w+://', '' } |
        ForEach-Object { ($_ -split ':')[0].Trim() } | Where-Object { $_ } | Sort-Object -Unique)
    $lan = @($hosts | Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}$' -and $_ -notlike '127.*' -and (Test-InNetwork $_ $LocalNetworks) })
    $local = @($hosts | Where-Object { $_ -in 'localhost', '::1' -or $_ -like '127.*' })
    @{ Hosts = $hosts; Lan = $lan; Local = $local; Other = @($hosts | Where-Object { $lan -notcontains $_ -and $local -notcontains $_ }) }
}

# Прокси WinHTTP (netsh winhttp set proxy) из двоичного WinHttpSettings: после 8 байт
# заголовка флаги (2 – задан прокси), затем длина строки прокси и сама строка.
function Get-WinHttpProxy([byte[]]$Bytes) {
    if (-not $Bytes -or $Bytes.Count -lt 16 -or -not ([BitConverter]::ToInt32($Bytes, 8) -band 2)) { return '' }
    $length = [BitConverter]::ToInt32($Bytes, 12)
    if ($length -le 0 -or 16 + $length -gt $Bytes.Count) { return '' }
    [Text.Encoding]::ASCII.GetString($Bytes, 16, $length)
}

# --- обновление по воздуху -------------------------------------------------------
# Автор выпускает версию: описание (manifest.json) с версией, тегом и SHA-256 каждого файла,
# подписанное его закрытым ключом RSA (manifest.sig). Программа ставит версию, только если
# подпись сходится с открытым ключом из release-key.xml, версия новее установленной
# (старую подписанную версию подсунуть нельзя) и каждый скачанный файл совпадает с описанием.
$ReleaseKeyFile = Join-Path $PSScriptRoot 'release-key.xml'
$ReleaseFiles = @($AppFiles) + 'config.json'   # config.json нужен установщику: из него берутся новые пункты

function New-ReleaseManifest([string]$Folder, [string]$Version) {
    $files = [ordered]@{}
    foreach ($name in $ReleaseFiles | Sort-Object) {
        $files[$name] = (Get-FileHash (Join-Path $Folder $name) -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    [ordered]@{ version = $Version; ref = "v$Version"; files = $files } | ConvertTo-Json -Depth 3
}

function New-ReleaseSignature([byte[]]$Data, [string]$PrivateKeyXml) {
    $rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider
    try { $rsa.FromXmlString($PrivateKeyXml); [Convert]::ToBase64String($rsa.SignData($Data, [System.Security.Cryptography.SHA256]::Create())) }
    finally { $rsa.Dispose() }
}

function Test-ReleaseSignature([byte[]]$Data, [string]$Signature, [string]$PublicKeyXml) {
    $key = [regex]::Match("$PublicKeyXml", '(?s)<RSAKeyValue>.*?</RSAKeyValue>').Value
    if (-not $Data -or -not $Signature -or -not $key) { return $false }
    $rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider
    try {
        $rsa.FromXmlString($key)
        if (-not $rsa.PublicOnly) { return $false }   # в программе должен лежать только открытый ключ
        $rsa.VerifyData($Data, [System.Security.Cryptography.SHA256]::Create(), [Convert]::FromBase64String($Signature.Trim()))
    }
    catch { $false }
    finally { $rsa.Dispose() }
}

# Описание версии после проверки подписи: версия новее установленной, имена файлов – только
# простые имена (никаких путей), у каждого файла SHA-256. Иначе – исключение с причиной.
function Read-ReleaseManifest([byte[]]$Data, [string]$InstalledVersion) {
    $manifest = [Text.Encoding]::UTF8.GetString($Data).TrimStart([char]0xFEFF) | ConvertFrom-Json
    $version = [version]$manifest.version
    if ($version -le [version]$InstalledVersion) { throw "версия $($manifest.version) не новее установленной $InstalledVersion" }
    if ($manifest.ref -notmatch '^v[\d.]+$') { throw 'неверный тег версии' }
    $names = @($manifest.files.PSObject.Properties | ForEach-Object { $_.Name })
    foreach ($name in $names) {
        if ($name -notmatch '^[\w-]+(\.[\w-]+)+$') { throw "недопустимое имя файла: $name" }
        if ($manifest.files.$name -notmatch '^[0-9a-f]{64}$') { throw "нет контрольной суммы у $name" }
    }
    foreach ($name in 'zaslon.ps1', 'zaslon-core.ps1', 'update.ps1', 'config.json') {
        if ($names -notcontains $name) { throw "в описании нет файла $name" }
    }
    $manifest
}

# Следующая версия: последняя часть номера на единицу больше (3.9 -> 3.10).
function Get-NextVersion([string]$Version) {
    $parts = @($Version -split '\.' | ForEach-Object { [int]$_ })
    $parts[-1]++
    $parts -join '.'
}

# Новый номер в строке $AppVersion программы. Только в строке, которая с нее начинается:
# такие же строки встречаются внутри кода (автотест), их трогать нельзя.
function Set-AppVersion([string]$Text, [string]$Version) {
    $Text -replace "(?m)^\`$AppVersion = '[\d.]+'", "`$AppVersion = '$Version'"
}

# Раздел версии в начало списка изменений, сразу под заголовком файла.
function Add-ChangelogSection([string]$Text, [string]$Version, [string]$Date, [string[]]$Items) {
    $section = "## $Version – $Date`r`n" + (($Items | ForEach-Object { "- $_" }) -join "`r`n") + "`r`n`r`n"
    $at = [regex]::Match($Text, '(?m)^## ')
    if ($at.Success) { $Text.Insert($at.Index, $section) } else { $Text.TrimEnd() + "`r`n`r`n" + $section }
}

# Файлы, которые не совпали с описанием (пусто – все в порядке).
function Get-ReleaseMismatch([string]$Folder, $Manifest) {
    @(foreach ($property in $Manifest.files.PSObject.Properties) {
            $path = Join-Path $Folder $property.Name
            if (-not (Test-Path $path) -or (Get-FileHash $path -Algorithm SHA256).Hash -ne $property.Value.ToUpperInvariant()) { $property.Name }
        })
}

# --- поездка: ChatGPT отрезан по именам сайтов через файл hosts --------------------
# Адреса OpenAI – общие адреса Cloudflare: закрыть их по адресу значит сломать чужие сайты.
# Строки Заслона помечены, поэтому снимаются, не задевая остальное содержимое файла.
$HostsFile = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$HostsMark = '# Zaslon travel'
$HostsEncoding = [Text.Encoding]::GetEncoding(28591)   # байт в байт: чужие строки не портятся
$TravelHostNames = @('chatgpt.com', 'www.chatgpt.com', 'ab.chatgpt.com', 'chat.openai.com', 'openai.com', 'www.openai.com',
    'api.openai.com', 'auth.openai.com', 'auth0.openai.com', 'platform.openai.com', 'ios.chat.openai.com',
    'android.chat.openai.com', 'cdn.oaistatic.com', 'files.oaiusercontent.com', 'sora.chatgpt.com')

function Set-HostsBlock([string]$Text, [bool]$On) {
    if (-not $On -and $Text -notlike "*$HostsMark*") { return $Text }
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($line in ($Text -split "`r?`n")) { if ($line -notlike "*$HostsMark") { $lines.Add($line) } }
    if ($On) {
        $at = if ($lines.Count -and $lines[$lines.Count - 1] -eq '') { $lines.Count - 1 } else { $lines.Count }
        $block = foreach ($name in $TravelHostNames) { "0.0.0.0 $name $HostsMark"; ":: $name $HostsMark" }
        $lines.InsertRange($at, [string[]]@($block))
        if ($lines[$lines.Count - 1] -ne '') { $lines.Add('') }
    }
    $lines -join "`r`n"
}

function Test-HostsBlock([string]$Text) {
    @($TravelHostNames | Where-Object { $Text -notmatch ('(?m)^0\.0\.0\.0 ' + [regex]::Escape($_) + ' ') }).Count -eq 0
}

# Привести файл hosts к нужному виду; $true, если файл пришлось переписать.
function Sync-HostsFile([bool]$On) {
    $text = if (Test-Path $HostsFile) { [IO.File]::ReadAllText($HostsFile, $HostsEncoding) } else { '' }
    $wanted = Set-HostsBlock $text $On
    if ($wanted -eq $text) { return $false }
    [IO.File]::WriteAllText($HostsFile, $wanted, $HostsEncoding)
    try { Clear-DnsClientCache -ErrorAction Stop } catch { }
    $true
}

# Все, что меняет действие правила, кроме включенности.
function Get-RuleFingerprint($Rule) {
    @($Rule.Name, $Rule.Grouping, $Rule.Direction, $Rule.Action, $Rule.Protocol, $Rule.RemotePorts,
        $Rule.RemoteAddresses, $Rule.InterfaceTypes, $Rule.Profiles, $Rule.ApplicationName,
        $Rule.ServiceName, $Rule.LocalAddresses, $Rule.LocalPorts, (@($Rule.Interfaces) -join ';')) -join '|'
}

# $null, если правила такие же, какими их создали; иначе причина.
function Compare-RuleSet([object[]]$Actual, [hashtable]$Expected, [bool]$Foreign) {
    if ($Expected.Count -eq 0) { return 'правил нет' }
    $byName = @{}
    foreach ($rule in $Actual) {
        $name = $rule.Name
        if (-not $name -or -not $Expected.ContainsKey($name)) { return 'лишние правила' }
        if ($byName.ContainsKey($name)) { return 'правило удалено' }
        $byName[$name] = $rule
    }
    if ($byName.Count -ne $Expected.Count) { return 'правило удалено' }
    foreach ($name in $Expected.Keys) {
        $rule = $byName[$name]
        if ((Get-RuleFingerprint $rule) -ne $Expected[$name]) { return 'правило изменено' }
        $wanted = if ($rule.Grouping -eq $CountryGroup) { $Foreign } else { $true }
        if ([bool]$rule.Enabled -ne $wanted) { return 'правило выключено' }
    }
    $null
}

# Работающие сети, которые правила могут не закрыть: модемы и сети неизвестного
# типа, виртуальные машины и WSL, раздача интернета (через них трафик идет транзитом,
# а транзит брандмауэр не фильтрует).
function Get-UncoveredAdapter([object[]]$Adapters, [string]$VpnName) {
    $Adapters | Where-Object {
        $_.Up -and $_.Name -ne $VpnName -and $_.Type -ne 'Loopback' -and (
            $CoveredTypes -notcontains $_.Type -or
            "$($_.Name) $($_.Description)" -match 'vEthernet|Hyper-V|WSL|Wi-Fi Direct' -or
            @($_.IPv4) -contains '192.168.137.1')
    } | ForEach-Object { $_.Name }
}

function New-Facts {
    @{ Paused = $false; Foreign = $false; CountryHold = $false; VpnUp = $false; Online = $true; ServerCount = 0; LockOk = $false; Problems = @() }
}

# Что показывает щит.
function Get-ShieldState([hashtable]$Facts) {
    # Чужая страна важнее всего: страна проверяется и без VPN.
    if ($Facts.Foreign) { return 'Foreign' }
    if ($Facts.CountryHold -and $Facts.Online -and ($Facts.Paused -or $Facts.VpnUp) -and !$Facts.Problems.Count) { return 'CountryHold' }
    if ($Facts.Paused) { return 'Paused' }
    if (@($Facts.Problems).Count -gt 0) { return 'Broken' }
    if ($Facts.ServerCount -eq 0) { return 'NeedVpn' }
    if (-not $Facts.LockOk) { return 'Broken' }
    # Зеленый щит – только когда VPN не просто включен, а через него реально идет связь.
    if ($Facts.VpnUp -and $Facts.Online) { return 'Protected' }
    'Closed'
}

# Срок действует с начала наблюдения или с последнего подтверждения страны.
function Update-CountryGuard($Run, $Facts, $Config, [datetime]$Now) {
    if (!$Config.CheckCountry -or !$Config.CloseAppsOnForeign -or $Run.Travel -or $Facts.Foreign) {
        $Run.CountrySince = $null
        $Facts.CountryHold = $false
        return
    }
    # Без связи страну не проверить, но и программы в сеть не выйдут: срок не идет, решает обрыв.
    if (!$Facts.Online) { $Run.CountrySince = $Now; $Facts.CountryHold = $false; return }
    if (!$Run.CountrySince) { $Run.CountrySince = $Now }
    if ($Run.CountryOkAt -gt $Run.CountrySince) { $Run.CountrySince = $Run.CountryOkAt }
    $Facts.CountryHold = ($Now - $Run.CountrySince).TotalSeconds -ge 30
}

function Update-GuardConfig($Settings) {
    if ($Settings.ConfigVersion -ge 7) { return $false }
    if (@($Settings.CloseApps) -notcontains 'codex') { $Settings.CloseApps = @($Settings.CloseApps) + 'codex' }
    $Settings.ConfigVersion = 7
    $true
}
# DNS-запрос адреса имени: если на него кто-то ответил мимо VPN, это утечка.
function New-DnsQuery([string]$Name) {
    $bytes = New-Object System.Collections.Generic.List[byte]
    $bytes.AddRange([byte[]](0x5A, 0x53, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
    foreach ($label in $Name.Split('.')) {
        $bytes.Add([byte]$label.Length)
        $bytes.AddRange([Text.Encoding]::ASCII.GetBytes($label))
    }
    $bytes.AddRange([byte[]](0, 0, 1, 0, 1))
    , $bytes.ToArray()
}

# Итог проверки утечек по результатам отдельных попыток выйти мимо VPN.
# Outcome: Answered - кто-то ответил (пакет ушел в сеть); Denied - Windows не выпустила
# соединение; Silent - ответа нет. Control - попытка в домашнюю сеть: ее Заслон
# пропускает намеренно, а сама Amnezia (пока VPN подключен) закрывает.
#   Leak    - мимо VPN что-то прошло;
#   Proven  - все контрольные подключения успешны, все пробы TCP и UDP запрещены.
#   Masked  - даже контрольные подключения запрещены. Источник блокировки неизвестен.
#   Unknown - явных доказательств нет ни в ту, ни в другую сторону.
function Get-LeakVerdict([object[]]$Probes) {
    $tests = @($Probes | Where-Object { -not $_.Control })
    $controls = @($Probes | Where-Object { $_.Control })
    $found = @($tests | Where-Object { $_.Outcome -eq 'Answered' } | ForEach-Object { $_.Kind } | Sort-Object -Unique)
    $wan = @($tests | Where-Object { -not $_.Lan })
    $denied = @($tests | Where-Object { $_.Outcome -eq 'Denied' }).Count
    $complete = $controls.Count -gt 0 -and $denied -eq $tests.Count -and
        @($wan | Where-Object Type -eq 'Tcp').Count -gt 0 -and @($wan | Where-Object Type -eq 'Udp').Count -gt 0
    $proof = if ($found.Count) { 'Leak' }
        elseif ($complete -and !@($controls | Where-Object Outcome -ne 'Answered').Count) { 'Proven' }
        elseif ($complete -and !@($controls | Where-Object Outcome -ne 'Denied').Count) { 'Masked' }
        else { 'Unknown' }
    # Контроль через роутер уточняет источник запрета. Он не проверяет выход в интернет.
    $controlOnly = $complete -and $proof -eq 'Unknown' -and
        !@($controls | Where-Object { $_.Outcome -notin 'Denied','Answered','Silent' }).Count
    $reason = if ($found.Count) { "Ответ вне VPN · $($found -join ', ')" }
        elseif ($controlOnly) {
            if (@($controls | Where-Object Outcome -eq 'Silent').Count) { 'Роутер не ответил. Все попытки обхода заблокированы.' }
            else { 'Ответы роутеров различаются. Все попытки обхода заблокированы.' }
        }
        elseif ($proof -eq 'Unknown') {
            $missing = @(foreach ($p in $tests) {
                if ($p.Outcome -ne 'Denied') { if ($p.Kind) { $p.Kind } else { $p.Type } }
            })
            foreach ($type in 'Tcp','Udp') {
                if (!@($wan | Where-Object Type -eq $type).Count) { $missing += $type.ToUpperInvariant() }
            }
            if (!$controls.Count) { $missing += 'контрольное подключение' }
            if ($missing.Count) { "Нет подтверждения блокировки · $(($missing | Sort-Object -Unique) -join ', ')" }
            else { 'Не удалось проверить контрольное подключение' }
        }
    @{ Found=$found; Proof=$proof; Denied=$denied; Total=$tests.Count; ControlOnly=$controlOnly; Reason=$reason }
}

# --- страна по нескольким независимым источникам ------------------------------------
# Format: trace - ответ Cloudflare «loc=KZ» (так страну видят серверы Claude);
#         json  - {"country":"KZ"}; text - просто «KZ».
function Get-CountryFromText([string]$Text, [string]$Format) {
    if (-not $Text) { return $null }
    $code = switch ($Format) {
        'trace' { if ($Text -match '(?m)^loc=([A-Z]{2})\s*$') { $Matches[1] } }
        'json' { if ($Text -match '"country(?:_?code)?"\s*:\s*"([A-Za-z]{2})"') { $Matches[1].ToUpper() } }
        'text' { if ($Text -match '^\s*([A-Za-z]{2})\s*$') { $Matches[1].ToUpper() } }
    }
    if ($code -and $code -ne 'XX' -and $code -ne 'T1') { return $code }
    return $null
}

# Results: @{ Name; Primary; Country }. Главные источники – то, что видит сам Claude:
# хоть один из них видит чужую страну – значит, чужая. Независимые сервисы геолокации
# подтверждают: если все ответившие (не меньше двух) видят чужую страну – тоже чужая.
#   Foreign - чужая; Ok - главные ответили, все разрешено; Unknown - главные не ответили.
function Get-SourceVerdict([object[]]$Results, [string[]]$Allowed) {
    $primary = @($Results | Where-Object { $_.Primary })
    $other = @($Results | Where-Object { -not $_.Primary -and $_.Country })
    $foreign = @($Results | Where-Object { $_.Country -and $Allowed -notcontains $_.Country })
    $foreignPrimary = @($foreign | Where-Object { $_.Primary })
    $foreignOther = @($foreign | Where-Object { -not $_.Primary })
    $by = @(if ($foreignPrimary.Count) { $foreignPrimary } elseif ($other.Count -ge 2 -and $foreignOther.Count -eq $other.Count) { $foreignOther })
    $verdict = if ($by.Count) { 'Foreign' }
        elseif ($primary.Count -gt 0 -and @($primary | Where-Object { $_.Country }).Count -eq $primary.Count) { 'Ok' }
        else { 'Unknown' }
    @{ Verdict = $verdict; By = @($by | ForEach-Object { "$($_.Name): $($_.Country)" }) }
}

# --- живая связь --------------------------------------------------------------------
# Значок VPN может гореть, когда связи уже нет (пропал Wi-Fi, а Amnezia еще
# переподключается). Поэтому связь проверяется настоящими соединениями.
# Возвращает новое значение «связь есть» по итогу очередной попытки.
function Step-Online([hashtable]$State, [bool]$Answered, [int]$FailLimit = 2) {
    if ($Answered) { $State.Fails = 0; $State.Online = $true }
    else {
        $State.Fails++
        if ($State.Fails -ge $FailLimit) { $State.Online = $false }
    }
    $State.Online
}

# --- описание изменений ---------------------------------------------------------------
# CHANGELOG.md: разделы «## 3.2 – дата», под ними строки «- что изменилось».
# Возвращает разделы версий новее $Since: @{ Version; Title; Items }.
function Get-ReleaseNotes([string]$Text, [string]$Since) {
    $notes = @()
    $current = $null
    foreach ($line in ($Text -split "`r?`n")) {
        if ($line -match '^##\s+(\d+(?:\.\d+)+)\s*(.*)$') {
            if ($current) { $notes += $current }
            $current = @{ Version = $Matches[1]; Title = $Matches[2].Trim(' ', '–', '-'); Items = @() }
        }
        elseif ($current -and $line -match '^\s*[-*]\s+(.+)$') { $current.Items += $Matches[1].Trim() }
    }
    if ($current) { $notes += $current }
    $sinceVersion = try { [version]$Since } catch { [version]'0.0' }
    @($notes | Where-Object { [version]$_.Version -gt $sinceVersion } | Sort-Object { [version]$_.Version } -Descending)
}

function Get-TraceCountry([string]$Text) {
    if ($Text -match '(?m)^loc=([A-Z]{2})\s*$' -and $Matches[1] -ne 'XX') { return $Matches[1] }
    return $null
}

# Возвращает 'Foreign', 'Unknown' (один раз после трех неудач) или ничего.
function Step-Country([hashtable]$Counter, [string]$Verdict) {
    if ($Verdict -eq 'Unknown') {
        $Counter.Failures++
        if ($Counter.Failures -eq 3) { 'Unknown' }
        return
    }
    $Counter.Failures = 0
    if ($Verdict -eq 'Foreign') { 'Foreign' }
}
