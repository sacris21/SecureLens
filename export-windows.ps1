# Read local Security log entries only. Output one JSON object per event.
$ErrorActionPreference = 'Stop'
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625} -MaxEvents 5000 |
    ForEach-Object {
        $record = $_
        $data = @{}
        ([xml]$record.ToXml()).Event.EventData.Data | ForEach-Object {
            $data[$_.Name] = $_.'#text'
        }
        [ordered]@{
            EventID = $record.Id
            TimeCreated = $record.TimeCreated.ToUniversalTime().ToString('o')
            Computer = $record.MachineName
            TargetUserName = $data['TargetUserName']
            IpAddress = $data['IpAddress']
        } | ConvertTo-Json -Compress
    }
