# Перенос настроек. Все записи выполняются в новой временной папке.
& {
    $dir = [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('zaslon-profile-' + [guid]::NewGuid())))
    $file = Join-Path $dir.FullName 'settings.json'
    $active = Join-Path $dir.FullName 'config.json'
    $backup = Join-Path $dir.FullName 'previous.json'
    $badFile = Join-Path $dir.FullName 'invalid.json'
    try {
        $current = Get-Content (Join-Path $Folder 'config.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        $current.VpnAdapter = 'Local adapter'
        $current.UpdateRepo = 'local-only-value'
        $profile = New-ZaslonProfile $current 'Auto'
        $profile.AllowedCountries = @('KZ','RU')
        $profile.ExclusionsPolicy = 'allow'
        $profile.CloseAppsDelaySeconds = 12
        Write-ZaslonProfile $file $profile
        $loaded = Read-ZaslonProfile $file
        Assert-Equal 'profile roundtrip' ($loaded | ConvertTo-Json -Compress) ($profile | ConvertTo-Json -Compress)
        Assert-Equal 'no sensitive fields' ((Get-Content $file -Raw) -match 'VpnAdapter|CountrySources|UpdateRepo|local-only|server|https:|token|proxy|[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+') $false
        Assert-Equal 'no overwrite' (Test-Throws { Write-ZaslonProfile $file $profile }) $true
        $next = Merge-ZaslonProfile $current $loaded
        Assert-Equal 'original unchanged' $current.CloseAppsDelaySeconds 5
        Assert-Equal 'new config delay' $next.CloseAppsDelaySeconds 12
        Assert-Equal 'preserves adapter' $next.VpnAdapter 'Local adapter'
        Assert-Equal 'preserves repo' $next.UpdateRepo 'local-only-value'
        Assert-Equal 'preserves sources' $next.CountrySources.Count $current.CountrySources.Count
        Assert-Equal 'no metadata in config' ($null -eq $next.Format -and $null -eq $next.Dns) $true
        $current | ConvertTo-Json -Depth 6 | Set-Content $active -Encoding UTF8
        $first=(Get-FileHash $active).Hash
        $second=Write-ZaslonConfig $active $first $next $backup
        Assert-Equal 'backup initial' (Get-FileHash $backup).Hash $first
        Assert-Equal 'saved correctly' (Get-Content $active -Raw | ConvertFrom-Json).CloseAppsDelaySeconds 12
        Assert-Equal 'refuse stale write' (Test-Throws { Write-ZaslonConfig $active $first $current $backup }) $true
        Assert-Equal 'preserve newer file' (Get-FileHash $active).Hash $second
        $revert=New-ZaslonProfile (Get-Content $backup -Raw | ConvertFrom-Json)
        $third=Write-ZaslonConfig $active $second (Merge-ZaslonProfile $next $revert) $backup
        Assert-Equal 'rollback' (Get-Content $active -Raw | ConvertFrom-Json).CloseAppsDelaySeconds 5
        Assert-Equal 'backup latest' (Get-FileHash $backup).Hash $second
        $fourth=Write-ZaslonConfig $active $third $next
        Assert-Equal 'ordinary save' (Get-FileHash $active).Hash $fourth
        Assert-Equal 'ordinary save keeps backup' (Get-FileHash $backup).Hash $second
        foreach ($mode in 'Https','Keep','Auto') {
            $p=New-ZaslonProfile $current $mode
            $p.CloseApps=@()
            $p.CloseAppsDelaySeconds=0
            Assert-Equal "valid mode $mode" (Test-Throws { Assert-ZaslonProfile $p }) $false
        }
        foreach ($invalid in @(
                @{Format='Other/2'}, @{AllowedCountries=@()}, @{AllowedCountries=@('RU','RU')}, @{AllowedCountries='RU'},
                @{AllowedCountries=@('RUS')}, @{AllowedCountries=@('РФ')}, @{CloseApps=@('explorer')}, @{CloseApps=@('amnezia')},
                @{CloseApps=@('pwsh')}, @{CloseApps=@('a*')}, @{CloseApps=@('foo.exe')}, @{CloseApps=@('..\files')},
                @{CloseApps=@('codex','CODEX')}, @{CloseApps='codex'}, @{CloseAppsDelaySeconds=-1}, @{CloseAppsDelaySeconds=61},
                @{CloseAppsDelaySeconds=3.1}, @{CloseAppsDelaySeconds='5'}, @{Dns='bad'}, @{CheckCountry='false'},
                @{ExclusionsPolicy='all'}, @{RepairFirewall=0}, @{KeepLog=$null}, @{CloseAppsOnForeign=@($false)}
            )) {
            $p=New-ZaslonProfile $current
            foreach ($key in $invalid.Keys) { $p.$key=$invalid[$key] }
            Assert-Equal "reject $key" (Test-Throws { Merge-ZaslonProfile $current $p }) $true
        }
        $p=New-ZaslonProfile $current
        $p | Add-Member -NotePropertyName UpdateRepo -NotePropertyValue 'example.invalid'
        Assert-Equal 'unknown field rejected' (Test-Throws { Assert-ZaslonProfile $p }) $true
        $p=New-ZaslonProfile $current
        $p.PSObject.Properties.Remove('AllowedCountries')
        Assert-Equal 'missing field rejected' (Test-Throws { Assert-ZaslonProfile $p }) $true
        foreach ($bad in '{', '[]', '{}', (' ' * 66000)) {
            [IO.File]::WriteAllText($badFile,$bad)
            Assert-Equal 'invalid profile rejected' (Test-Throws { Read-ZaslonProfile $badFile }) $true
        }
    } finally {
        foreach ($path in $file,$active,$backup,$badFile) { if ([IO.File]::Exists($path)) { [IO.File]::Delete($path) } }
        [IO.Directory]::Delete($dir.FullName)
    }
}
