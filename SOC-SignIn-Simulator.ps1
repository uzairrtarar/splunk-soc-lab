[CmdletBinding()]
param(
    [ValidateRange(0, 60)]
    [int]$DelaySeconds = 3,

    [string]$OutputDirectory = (Join-Path $env:LOCALAPPDATA 'SOCSignInLab')
)

$ErrorActionPreference = 'Stop'
$feedDirectory = Join-Path $OutputDirectory 'feed'
$answerDirectory = Join-Path $OutputDirectory 'answers'
New-Item -ItemType Directory -Path $feedDirectory, $answerDirectory -Force | Out-Null

$sessionId = [guid]::NewGuid().ToString('N').Substring(0, 12)
$feedPath = Join-Path $feedDirectory 'signins.jsonl'
$answerPath = Join-Path $answerDirectory "answers-$sessionId.csv"
$encoding = New-Object System.Text.UTF8Encoding($false)
$csvOptions = @{ LiteralPath = $answerPath; Encoding = 'UTF8'; Append = $true }
if ($PSVersionTable.PSVersion.Major -lt 6) {
    $csvOptions.NoTypeInformation = $true
}
$users = @('avery.chen', 'devon.shah', 'robin.kim', 'sam.rivera', 'drew.patel', 'quinn.brooks',
    'taylor.rao', 'jamie.lee', 'alex.reed', 'blair.tan', 'riley.jones', 'charlie.diaz')
$applications = @('Microsoft 365', 'SharePoint', 'Microsoft Teams')

function Write-SignIn {
    param($User, $Application, $Address, $Device, $Result, $MfaResult)

    $timestamp = [DateTime]::UtcNow.ToString('o')
    $event = [ordered]@{
        timestamp   = $timestamp
        session_id  = $sessionId
        user        = $User
        application = $Application
        src_ip      = $Address
        device      = $Device
        result      = $Result
        mfa_result  = $MfaResult
    }
    $line = $event | ConvertTo-Json -Compress
    [IO.File]::AppendAllText($feedPath, $line + [Environment]::NewLine, $encoding)
    $timestamp
}

Write-Host "Session: $sessionId"
Write-Host "Splunk feed: $feedPath"
Write-Host 'Writing simulated sign-ins. Press Ctrl+C to stop.'

$cases = @(
    @{ Name = 'Unexpected success after MFA denials'; Review = 'Escalate for verification'; Alternate = $true; Events = @('denied', 'denied', 'approved') },
    @{ Name = 'MFA denials with no successful retry'; Review = 'Investigate denials; no successful access observed'; Alternate = $true; Events = @('denied', 'denied') },
    @{ Name = 'Success before the MFA denials'; Review = 'Investigate denials; success came before them'; Alternate = $true; Events = @('approved', 'denied', 'denied') },
    @{ Name = 'Same-device retry without prior MFA prompt'; Review = 'Lower priority based on available evidence'; Alternate = $false; Events = @('not_prompted', 'approved') },
    @{ Name = 'Same-device approval after repeated denials'; Review = 'Verify with user; habitual device alone does not clear it'; Alternate = $false; Events = @('denied', 'denied', 'approved') },
    @{ Name = 'Single denial then approval'; Review = 'Below threshold; should NOT alert'; Alternate = $true; Events = @('denied', 'approved') }
) | Get-Random -Count 6

$selectedUsers = $users | Get-Random -Count 9
$step = 0

foreach ($case in $cases) {
    $user = $selectedUsers[$step]
    $application = $applications | Get-Random
    $knownAddress = '192.0.2.' + (20 + $step)
    $knownDevice = 'LT-' + (210 + $step)
    $address = $knownAddress
    $device = $knownDevice
    if ($case.Alternate) {
        $address = '203.0.113.' + (40 + $step)
        $device = 'unknown'
    }

    Write-SignIn $user $application $knownAddress $knownDevice 'success' 'approved' | Out-Null

    $startedAt = $null
    $noiseCount = Get-Random -Minimum 1 -Maximum 5
    1..$noiseCount | ForEach-Object {
        Start-Sleep -Seconds $DelaySeconds
        $backgroundIndex = Get-Random -Minimum 6 -Maximum 9
        $backgroundAddress = '192.0.2.' + (90 + $backgroundIndex)
        $backgroundDevice = 'LT-' + (390 + $backgroundIndex)
        Write-SignIn $selectedUsers[$backgroundIndex] ($applications | Get-Random) $backgroundAddress $backgroundDevice 'success' 'approved' | Out-Null
    }

    foreach ($mfaResult in $case.Events) {
        Start-Sleep -Seconds $DelaySeconds
        $result = 'failure'
        if ($mfaResult -eq 'approved') {
            $result = 'success'
        }
        $timestamp = Write-SignIn $user $application $address $device $result $mfaResult
        if ($null -eq $startedAt) {
            $startedAt = $timestamp
        }
    }

    [pscustomobject]@{
        user      = $user
        start_utc = $startedAt
        end_utc   = $timestamp
        expected  = $case.Name
        decision  = $case.Review
    } | Export-Csv @csvOptions

    $step++
    Start-Sleep -Seconds $DelaySeconds
}

Write-Host 'Session finished. Open the answer key when you are done investigating.'
Write-Host "Answer key: $answerPath"
