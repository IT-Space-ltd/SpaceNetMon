$ErrorActionPreference = 'SilentlyContinue'
$build = (Get-CimInstance Win32_OperatingSystem).BuildNumber
$version = (Get-CimInstance Win32_OperatingSystem).Caption
$rows = @()
foreach ($service in Get-CimInstance Win32_Service) {
    $description = ''
    $query = sc.exe qdescription $service.Name 2>$null
    if ($query) {
        $line = $query | Where-Object { $_ -match 'DESCRIPTION' } | Select-Object -First 1
        if ($line) { $description = ($line -replace '^\s*DESCRIPTION\s*:\s*', '').Trim() }
    }
    $rows += [pscustomobject]@{
        service_name = $service.Name
        display_name = $service.DisplayName
        description = $description
        startup_type = $service.StartMode
        os_build = $build
        os_version = $version
        collected_at = (Get-Date).ToUniversalTime().ToString('o')
    }
}
$rows | ConvertTo-Json -Depth 3
