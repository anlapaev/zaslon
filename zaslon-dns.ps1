# Защищенный DNS Windows 11. Отдельный сеанс PowerShell на время одной операции.
param(
    [ValidateSet('Inspect','Check','Apply','Undo')][string]$Action = 'Inspect',
    [string]$Adapter = 'AmneziaVPN',
    [string]$Restore
)
$ErrorActionPreference = 'Stop'
$dnsFile = Join-Path $PSScriptRoot 'dns-restore.json'
$providers = [ordered]@{
    '8.8.4.4' = 'https://dns.google/dns-query'
    '1.0.0.1' = 'https://cloudflare-dns.com/dns-query'
    '8.8.8.8' = 'https://dns.google/dns-query'
}
$legacyName = 'Google and Cloudflare DoH for AmneziaVPN 2026-12-24'

function Test-DnsList($Rule) {
    $ips = @(($Rule.NameServers -join ',') -split '[,;\s]+' | Where-Object { $_ })
    ($Rule.Namespace -join ',') -eq '.' -and ($ips -join ',') -eq ($providers.Keys -join ',')
}

function Get-DnsEntries {
    $all = @(Get-DnsClientDohServerAddress)
    foreach ($ip in $providers.Keys) {
        $entry = @($all | Where-Object ServerAddress -eq $ip)
        if ($entry.Count -gt 1 -or ($entry.Count -and $entry[0].DohTemplate -cne $providers[$ip])) {
            throw "В Windows задан другой адрес службы HTTPS для $ip. Настройки сохранены."
        }
        [pscustomobject]@{ IP=$ip; Exists=[bool]$entry.Count; Auto=[bool]$entry[0].AutoUpgrade; Fallback=[bool]$entry[0].AllowFallbackToUdp }
    }
}

function Test-DnsReady($Entry) { $Entry.Exists -and $Entry.Auto -and !$Entry.Fallback }
function Test-SameDnsEntry($a,$b) {
    $a.IP -eq $b.IP -and $a.Exists -eq $b.Exists -and $a.Auto -eq $b.Auto -and $a.Fallback -eq $b.Fallback
}

function Read-DnsBackup {
    if (!(Test-Path -LiteralPath $dnsFile)) { return }
    $saved = Get-Content -LiteralPath $dnsFile -Encoding UTF8 -Raw | ConvertFrom-Json
    if ($saved.Label -notmatch '^Zaslon DNS [0-9a-f]{32}$' -and $saved.Label -cne $legacyName) { throw 'Неизвестный формат копии DNS.' }
    if (($saved.Before.IP -join ',') -ne ($providers.Keys -join ',')) { throw 'Неверный список серверов в копии DNS.' }
    foreach ($e in $saved.Before) {
        if ($e.Exists -isnot [bool] -or $e.Auto -isnot [bool] -or $e.Fallback -isnot [bool]) { throw 'Не удалось прочитать копию DNS.' }
    }
    $saved
}

function Save-DnsBackup($Saved, $Previous = $null) {
    $temp = "$dnsFile.$([guid]::NewGuid()).tmp"
    try {
        [IO.File]::WriteAllText($temp, ($Saved | ConvertTo-Json -Depth 4), [Text.Encoding]::UTF8)
        if ($Previous) {
            if (((Read-DnsBackup) | ConvertTo-Json -Compress) -cne ($Previous | ConvertTo-Json -Compress)) { throw 'Копия DNS изменилась.' }
            [IO.File]::Replace($temp,$dnsFile,[NullString]::Value)
        } else { [IO.File]::Move($temp,$dnsFile) }
    } finally { if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) } }
}

function Get-DnsState {
    $local = @(Get-DnsClientNrptRule)
    $effective = @(Get-DnsClientNrptPolicy -Effective)
    $saved = Read-DnsBackup
    $entries = @(Get-DnsEntries)
    $active = $effective.Count -eq 1 -and (Test-DnsList $effective[0]) -and !@($entries | Where-Object { !(Test-DnsReady $_) }).Count
    $free = !$local.Count -and !$effective.Count
    $own = $false
    if ($local.Count -eq 1 -and (Test-DnsList $local[0])) {
        $rule = $local[0]
        $own = !$rule.Comment -and !$rule.DnsSecEnabled -and !$rule.DirectAccessEnabled -and !$rule.DnsSecValidationRequired -and
            !$rule.DnsSecQueryIPsecRequired -and !$rule.IPsecCARestriction -and !$rule.DirectAccessDnsServers -and
            !$rule.DirectAccessProxyName -and !$rule.DirectAccessQueryIPsecRequired -and $rule.NameEncoding -eq 'Disable' -and
            ($rule.DisplayName -ceq $legacyName -or ($saved -and $rule.DisplayName -ceq $saved.Label))
    }
    $undo = if ($saved) { 'Saved' } elseif ($own -and $active -and $rule.DisplayName -ceq $legacyName) { 'Legacy' }
    @{ Active=$active; Free=$free; Local=$local; Effective=$effective; Own=$own; Entries=$entries; Saved=$saved; Restore=$undo }
}

function Assert-VpnDnsPath {
    $nic = Get-NetAdapter -Name $Adapter | Where-Object { $_.Name -eq $Adapter -and $_.Status -eq 'Up' }
    if (!$nic) { throw "Подключите $Adapter и повторите проверку." }
    foreach ($ip in $providers.Keys) {
        $route = @(Find-NetRoute -RemoteIPAddress $ip | Where-Object DestinationPrefix)
        if ($route.Count -ne 1 -or $route[0].InterfaceIndex -ne $nic.ifIndex) { throw "Маршрут к $ip проходит вне $Adapter. Проверьте исключения VPN." }
    }
    $source = @(Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -AddressState Preferred)
    if (!$source.Count) { throw 'Нет адреса IPv4 у VPN.' }
    $source[0].IPAddress
}

function Get-DnsNetworkStamp {
    $key = Get-Item -LiteralPath 'HKCU:\Software\AmneziaVPN.ORG\AmneziaVPN\Conf' -ErrorAction SilentlyContinue
    if ($key) {
        foreach ($name in 'ExceptSites','ExceptApps','sitesSplitTunnelingEnabled','appsSplitTunnelingEnabled','routeMode') {
            $value = $key.GetValue($name)
            if ($value -is [byte[]]) { [Convert]::ToBase64String($value) } else { "$value" }
        }
    }
    Get-NetRoute -AddressFamily IPv4 | ForEach-Object { "$($_.InterfaceIndex) $($_.DestinationPrefix) $($_.NextHop)" } | Sort-Object
}

function Test-DnsEndpoint($Ip,$Source) {
    $url = [uri]$providers[$Ip]
    # Запрос A для example.com в формате DNS. Привязываем соединение к адресу VPN.
    $uri = $url.AbsoluteUri + '?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE'
    $file = [IO.Path]::GetTempFileName()
    try {
        & "$env:windir\System32\curl.exe" -q -fs --noproxy '*' --interface $Source --max-time 5 --max-filesize 65535 --resolve "$($url.Host):443:$Ip" -H 'accept: application/dns-message' -o $file $uri
        if ($LASTEXITCODE -ne 0) { return $false }
        $bytes = [IO.File]::ReadAllBytes($file)
        return $bytes.Length -gt 29 -and ($bytes[2] -band 0x82) -eq 0x80 -and ($bytes[3] -band 15) -eq 0 -and
            ($bytes[6] -or $bytes[7]) -and [Text.Encoding]::ASCII.GetString($bytes,13,7) -eq 'example'
    } finally { [IO.File]::Delete($file) }
}

function Test-DnsSystem {
    foreach ($site in 'intuit.ru','ya.ru','www.microsoft.com') {
        try { $addresses = @(Resolve-DnsName -Name $site -Type A -DnsOnly -NoHostsFile -QuickTimeout | Where-Object IPAddress) }
        catch { $addresses = @() }
        if (!$addresses.Count) { throw "Windows не получила адрес $site. Проверьте системный DNS." }
    }
}

function Set-DnsEntry($Entry) {
    $argsDns = @{ ServerAddress=$Entry.IP; DohTemplate=$providers[$Entry.IP]; AutoUpgrade=$true; AllowFallbackToUdp=$false }
    if ($Entry.Exists) { Set-DnsClientDohServerAddress @argsDns } else { Add-DnsClientDohServerAddress @argsDns }
}

function Restore-DnsState($Saved) {
    $now = Get-DnsState
    if (!$now.Saved -or ($now.Saved | ConvertTo-Json -Compress) -cne ($Saved | ConvertTo-Json -Compress)) {
        throw 'Копия DNS изменилась. Восстановление остановлено.'
    }
    if (!$now.Free -and (!$now.Own -or $now.Local[0].DisplayName -cne $Saved.Label -or
            ($Saved.Id -and $Saved.Id -ne $now.Local[0].Name) -or
            ($now.Effective.Count -and ($now.Effective.Count -ne 1 -or !(Test-DnsList $now.Effective[0]))))) {
        throw 'Политика DNS изменилась. Проверьте правила Windows перед восстановлением.'
    }
    foreach ($old in $Saved.Before) {
        $entry = $now.Entries | Where-Object IP -eq $old.IP
        if (!(Test-SameDnsEntry $entry $old) -and !(Test-DnsReady $entry)) { throw "Параметры $($old.IP) изменились. Проверьте DNS в Windows." }
    }
    if ($now.Local.Count) {
        Remove-DnsClientNrptRule -Name $now.Local[0].Name -Force
        Start-Sleep -Seconds 2
    }
    if ((Get-DnsClientNrptRule) -or (Get-DnsClientNrptPolicy -Effective)) { throw 'Правило DNS осталось активным. Копия сохранена.' }
    foreach ($old in $Saved.Before) {
        $entry = Get-DnsEntries | Where-Object IP -eq $old.IP
        if (Test-SameDnsEntry $entry $old) { continue }
        if (!(Test-DnsReady $entry)) { throw "Настройки $($old.IP) изменились. Копия сохранена." }
        if ($old.Exists) {
            Set-DnsClientDohServerAddress -ServerAddress $old.IP -DohTemplate $providers[$old.IP] -AutoUpgrade $old.Auto -AllowFallbackToUdp $old.Fallback
        } else { Remove-DnsClientDohServerAddress -ServerAddress $old.IP -Confirm:$false }
    }
    Clear-DnsClientCache
    $after = Get-DnsState
    if (!$after.Free -or ($after.Entries | ConvertTo-Json -Compress) -cne ($Saved.Before | ConvertTo-Json -Compress)) {
        throw 'Windows не подтвердила восстановление DNS. Копия сохранена.'
    }
    if (($after.Saved | ConvertTo-Json -Compress) -cne ($Saved | ConvertTo-Json -Compress)) { throw 'Копия DNS изменилась. Файл сохранен.' }
    Remove-Item -LiteralPath $dnsFile -ErrorAction Stop
}

function Install-DnsState($State) {
    $before = @(Get-DnsNetworkStamp)
    $saved = [pscustomobject]@{ Label=('Zaslon DNS ' + [guid]::NewGuid().ToString('N')); Before=$State.Entries }
    Save-DnsBackup $saved
    try {
        if ((Get-DnsClientNrptRule) -or (Get-DnsClientNrptPolicy -Effective)) { throw 'Появилась другая политика DNS.' }
        foreach ($old in $saved.Before) {
            $current = Get-DnsEntries | Where-Object IP -eq $old.IP
            if (!(Test-SameDnsEntry $current $old)) { throw 'Настройки DNS изменились во время проверки.' }
            if (!(Test-DnsReady $old)) { Set-DnsEntry $old }
        }
        if ((Get-DnsClientNrptRule) -or (Get-DnsClientNrptPolicy -Effective)) { throw 'Появилась другая политика DNS.' }
        $null = Assert-VpnDnsPath
        $created = Add-DnsClientNrptRule -Namespace '.' -NameServers @($providers.Keys) -DisplayName $saved.Label -PassThru
        if (!$created.Name) { throw 'Windows не вернула идентификатор правила DNS.' }
        $record = [pscustomobject]@{ Label=$saved.Label; Id=$created.Name; Before=$saved.Before }
        Save-DnsBackup $record $saved
        $saved = $record
        Clear-DnsClientCache
        Start-Sleep -Seconds 2
        $after = Get-DnsState
        if (!$after.Active -or !$after.Own -or $after.Local[0].DisplayName -cne $saved.Label -or $after.Local[0].Name -ne $saved.Id) { throw 'Windows не применила правило защищенного DNS.' }
        Test-DnsSystem
        $null = Assert-VpnDnsPath
        if (Compare-Object $before @(Get-DnsNetworkStamp)) { throw 'Во время настройки изменились маршруты или исключения VPN.' }
    } catch {
        $reason = $_.Exception.Message
        try { Restore-DnsState $saved } catch { throw "$reason Откат не завершен. $($_.Exception.Message)" }
        throw "$reason Прежние настройки восстановлены."
    }
}

function Invoke-DnsAction {
    $result = @{ Title='Проверка не пройдена'; Servers=@('Нет данных') * 3; CanApply=$false }
    try {
        $state = Get-DnsState
        $result.Restore = $state.Restore
        $result.CanApply = $state.Free -and !$state.Saved
        if ($Action -eq 'Undo') {
            if (!$Restore -or $Restore -ne $state.Restore) { throw 'Настройки изменились. Откройте вкладку DNS заново.' }
            if ($Restore -eq 'Legacy') {
                # Оба прежних скрипта проверяли эти параметры до изменения Windows.
                $old = @(foreach ($ip in $providers.Keys) { [pscustomobject]@{ IP=$ip; Exists=$true; Auto=$false; Fallback=$false } })
                $state.Saved = [pscustomobject]@{ Label=$legacyName; Id=$state.Local[0].Name; Before=$old }
                Save-DnsBackup $state.Saved
            }
            Restore-DnsState $state.Saved
            return @{ Title='Параметры восстановлены'; Info='Windows снова использует прежние настройки DNS.'; CanApply=$true }
        }
        if ($Action -eq 'Inspect') {
            if ($state.Active) {
                $result.Title = 'DNS через HTTPS включен'
                $result.Info = 'Windows запрещает открытый DNS для этих серверов. Нажмите «Проверить», чтобы проверить связь через VPN.'
            } elseif ($state.Saved) {
                $result.Title = 'Проверьте настройки DNS'
                $result.Info = 'Параметры отличаются от ожидаемых. Доступна сохраненная копия.'
            } elseif ($state.Free) {
                $result.Title = 'Профиль DNS не настроен'
                $result.Info = 'Подключите AmneziaVPN и запустите настройку. Исключения VPN сохранятся.'
            } else {
                $result.Title = 'Другая политика DNS'
                $result.Info = 'Windows уже использует отдельное правило. Заслон не будет его менять.'
            }
            return $result
        }
        if ($Action -eq 'Apply' -and !$result.CanApply -and !$state.Active) { throw 'Уже есть другая политика или сохраненная копия DNS. Настройки не изменены.' }
        $source = Assert-VpnDnsPath
        $i = 0
        foreach ($ip in $providers.Keys) {
            $result.Servers[$i] = if (Test-DnsEndpoint $ip $source) { 'Доступен' } else { 'Нет ответа' }
            $i++
        }
        $null = Assert-VpnDnsPath
        if ($result.Servers -contains 'Нет ответа') { throw 'Не все серверы ответили через HTTPS. Повторите проверку при стабильном VPN.' }
        if ($Action -eq 'Apply' -and !$state.Active) {
            Install-DnsState $state
            $result.Restore = 'Saved'
            $result.CanApply = $false
        } else {
            $current = Get-DnsState
            if (!$current.Active) { throw 'Серверы доступны, но Windows не использует этот профиль защищенного DNS.' }
            Test-DnsSystem
            $null = Assert-VpnDnsPath
        }
        $result.Title = 'DNS через HTTPS включен'
        $result.Info = "Все три сервера ответили через $Adapter. Windows определила адреса сайтов."
    } catch {
        $result.Info = $_.Exception.Message
        try {
            $state = Get-DnsState
            $result.Restore = $state.Restore
            $result.CanApply = $state.Free -and !$state.Saved
        } catch { $result.CanApply = $false }
    }
    $result
}

if ($MyInvocation.InvocationName -ne '.') { Invoke-DnsAction }
