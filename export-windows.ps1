# Read local Security log entries only. Output one JSON object per event.
$ErrorActionPreference = 'Stop'
$allowedLogonTypes = 2, 3, 7, 8, 10, 11, 12, 13
$systemAccounts = 'SYSTEM', 'LOCAL SERVICE', 'NETWORK SERVICE', 'ANONYMOUS LOGON'

Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625} |
    ForEach-Object {
        $record = $_
        $data = @{}
        ([xml]$record.ToXml()).Event.EventData.Data | ForEach-Object {
            if ($_.Name) { $data[$_.Name] = $_.'#text' }
        }
        $logonType = 0
        $user = ([string]$data['TargetUserName']).Trim()
        $ipText = ([string]$data['IpAddress']).Trim()
        $leafUser = ($user -split '\\')[-1].ToUpperInvariant()
        $parsedIp = $null
        $validLogon = [int]::TryParse(([string]$data['LogonType']).Trim(), [ref]$logonType) -and ($allowedLogonTypes -contains $logonType)
        $validUser = -not [string]::IsNullOrWhiteSpace($user) -and ($systemAccounts -notcontains $leafUser) -and (-not $leafUser.EndsWith('$')) -and ($leafUser -notmatch '^(DWM|UMFD)-\d+$')
        $validIp = -not [string]::IsNullOrWhiteSpace($ipText) -and ($ipText -ne '-') -and [System.Net.IPAddress]::TryParse($ipText, [ref]$parsedIp)
        if ($validIp) {
            if ($parsedIp.IsIPv4MappedToIPv6) { $parsedIp = $parsedIp.MapToIPv4() }
            if ([System.Net.IPAddress]::IsLoopback($parsedIp) -or $parsedIp.Equals([System.Net.IPAddress]::Any) -or $parsedIp.Equals([System.Net.IPAddress]::IPv6Any)) {
                $validIp = $false
            }
        }
        if ($validLogon -and $validUser -and $validIp) {
            [ordered]@{
                EventID = $record.Id
                TimeCreated = $record.TimeCreated.ToUniversalTime().ToString('o')
                Computer = $record.MachineName
                TargetUserName = $user
                IpAddress = $ipText
                LogonType = $logonType
            } | ConvertTo-Json -Compress
        }
    } |
    Select-Object -First 5000
