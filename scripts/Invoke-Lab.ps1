#Requires -Version 5.1
#Requires -RunAsAdministrator
#Requires -Modules ActiveDirectory, GroupPolicy

<#
.SYNOPSIS
    Lab 38: Account lockout troubleshooting. Breaks, resets, and verifies lockouts and lockout policy.

.EXAMPLE
    C:\Lab\Invoke-Lab.ps1 -Action Break -Scenario 1
    C:\Lab\Invoke-Lab.ps1 -Action Verify
    C:\Lab\Invoke-Lab.ps1 -Action Reset
#>

param(
    [Parameter(Mandatory)]
    [ValidateSet('Reset', 'Break', 'Verify')]
    [string]$Action,

    [ValidateRange(1, 2)]
    [int]$Scenario
)

$ErrorActionPreference = 'Stop'
$expectedDomain = 'corp.example.test'
$computer = Get-CimInstance -ClassName Win32_ComputerSystem
if ($computer.Name -ne 'DC01' -or $computer.Domain -ne $expectedDomain -or $computer.DomainRole -ne 5) {
    throw 'Run this script on DC01, the lab domain controller.'
}
if ($Action -eq 'Break' -and -not $Scenario) {
    throw 'Choose a scenario: -Scenario 1 or 2.'
}

$domain = Get-ADDomain -Identity $expectedDomain
$domainDn = $domain.DistinguishedName
$root = "OU=Corp,$domainDn"
$servers = "OU=Servers,$root"
$users = "OU=Users,$root"
$serviceAccounts = "OU=Service Accounts,$root"
$stateFile = 'C:\Lab\state.json'

$serviceAccount = 'svc_reports'
$staffUser = 'a.patel'
$staffGroup = 'Staff'
$taskName = 'Nightly Sales Report'
$staffGpo = 'Staff Lockout Policy'
$defaultDomainPolicyId = '31B2F340-016D-11D2-945F-00C04FB984F9'
$securityExtension = '[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]'
$domainLockout = @{ LockoutBadCount = 5; ResetLockoutCount = 10; LockoutDuration = 10 }

$tickets = @{
    1 = @'
TICKET 1 - svc_reports keeps locking out
From: Finance
The sales report stopped arriving. IT unlocked the svc_reports account twice this morning,
and it locked again within minutes both times. Nobody types that password; it's a service
account. Find what keeps locking it, fix the cause, and get the report running again.
Don't turn off account lockout to make the problem go away.
'@
    2 = @'
TICKET 2 - Staff lockout threshold isn't working
From: Compliance
Policy says staff accounts lock after 3 bad passwords. Service accounts stay at the domain
default of 5. An admin created the "Staff Lockout Policy" GPO with a threshold of 3 and
linked it to the Users OU. Testing shows a.patel still gets 5 attempts. Find out why the GPO
has no effect, and implement the policy correctly.
'@
}

function Write-Pass([string]$Message) { Write-Host "PASS  $Message" -ForegroundColor Green }
function Write-Fail([string]$Message) { Write-Host "FAIL  $Message" -ForegroundColor Red }
function Write-Hint([string]$Message) { Write-Host "      $Message" -ForegroundColor Yellow }

function Initialize-OrganizationalUnit([string]$Name, [string]$Path) {
    $dn = "OU=$Name,$Path"
    if (-not (Get-ADOrganizationalUnit -LDAPFilter "(distinguishedName=$dn)" -SearchBase $Path -SearchScope OneLevel)) {
        New-ADOrganizationalUnit -Name $Name -Path $Path -ProtectedFromAccidentalDeletion $true
    }
}

function New-LabPassword {
    $bytes = [byte[]]::new(15)
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    'Lab38!' + [Convert]::ToBase64String($bytes).Replace('/', 'x').Replace('+', 'y')
}

# Security settings, such as account lockout, live in the GPO's GptTmpl.inf in SYSVOL. Writing one
# by hand means registering the Security client-side extension and raising the GPO version.
function Set-GpoSecuritySetting([guid]$GpoId, [string]$Section, [hashtable]$Values) {
    $policyFolder = "C:\Windows\SYSVOL\domain\Policies\{$GpoId}"
    $secEdit = Join-Path $policyFolder 'Machine\Microsoft\Windows NT\SecEdit'
    $template = Join-Path $secEdit 'GptTmpl.inf'
    New-Item -ItemType Directory -Path $secEdit -Force | Out-Null

    $lines = if (Test-Path $template) {
        @(Get-Content -Path $template -Encoding Unicode)
    } else {
        @('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1')
    }

    $sections = [ordered]@{}
    $current = $null
    foreach ($line in $lines) {
        if ($line -match '^\s*\[(.+)\]\s*$') {
            $current = $Matches[1]
            if (-not $sections.Contains($current)) { $sections[$current] = [System.Collections.Generic.List[string]]::new() }
        } elseif ($current -and $line.Trim()) {
            $sections[$current].Add($line)
        }
    }
    if (-not $sections.Contains($Section)) { $sections[$Section] = [System.Collections.Generic.List[string]]::new() }
    foreach ($key in $Values.Keys) {
        $existing = $sections[$Section] | Where-Object { $_ -match "^\s*$([regex]::Escape($key))\s*=" }
        foreach ($entry in @($existing)) { [void]$sections[$Section].Remove($entry) }
        $sections[$Section].Add("$key = $($Values[$key])")
    }

    $output = foreach ($name in $sections.Keys) { "[$name]"; $sections[$name] }
    Set-Content -Path $template -Value $output -Encoding Unicode

    $container = "CN={$GpoId},CN=Policies,CN=System,$domainDn"
    $object = Get-ADObject -Identity $container -Properties versionNumber, gPCMachineExtensionNames
    $extensions = @([regex]::Matches([string]$object.gPCMachineExtensionNames, '\[[^\]]+\]') | ForEach-Object Value)
    if ($extensions -notcontains $securityExtension) { $extensions += $securityExtension }
    $version = [int]$object.versionNumber + 1
    Set-ADObject -Identity $container -Replace @{
        versionNumber            = $version
        gPCMachineExtensionNames = (($extensions | Sort-Object) -join '')
    }

    $gptIni = Join-Path $policyFolder 'gpt.ini'
    $ini = if (Test-Path $gptIni) { Get-Content $gptIni } else { @('[General]') }
    if ($ini -match '^\s*Version\s*=') {
        $ini = $ini -replace '^\s*Version\s*=.*$', "Version=$version"
    } else {
        $ini += "Version=$version"
    }
    Set-Content -Path $gptIni -Value $ini -Encoding ASCII
}

function Invoke-OnApp01([scriptblock]$Script, [object[]]$Arguments = @()) {
    Invoke-Command -ComputerName APP01 -ScriptBlock $Script -ArgumentList $Arguments
}

function Reset-Lab {
    Initialize-OrganizationalUnit 'Corp' $domainDn
    Initialize-OrganizationalUnit 'Servers' $root
    Initialize-OrganizationalUnit 'Users' $root
    Initialize-OrganizationalUnit 'Service Accounts' $root

    # Domain-wide lockout: account policies for domain accounts come from the domain level.
    Set-GpoSecuritySetting $defaultDomainPolicyId 'System Access' $domainLockout
    Set-ADDefaultDomainPasswordPolicy -Identity $expectedDomain -LockoutThreshold 5 `
        -LockoutDuration '00:10:00' -LockoutObservationWindow '00:10:00'

    Get-ADFineGrainedPasswordPolicy -Filter * | Remove-ADFineGrainedPasswordPolicy -Confirm:$false
    $legacy = Get-GPO -All | Where-Object DisplayName -eq $staffGpo
    if ($legacy) { Remove-GPO -Guid $legacy.Id | Out-Null }

    if (-not (Get-ADGroup -LDAPFilter "(sAMAccountName=$staffGroup)")) {
        New-ADGroup -Name $staffGroup -SamAccountName $staffGroup -GroupScope Global -GroupCategory Security -Path $users
    }
    if (-not (Get-ADUser -LDAPFilter "(sAMAccountName=$staffUser)")) {
        New-ADUser -Name 'Asha Patel' -SamAccountName $staffUser -UserPrincipalName "$staffUser@$expectedDomain" `
            -Path $users -AccountPassword (ConvertTo-SecureString (New-LabPassword) -AsPlainText -Force) -Enabled $true
    }
    if (-not (Get-ADGroupMember $staffGroup | Where-Object SamAccountName -eq $staffUser)) {
        Add-ADGroupMember -Identity $staffGroup -Members $staffUser
    }

    $password = New-LabPassword
    $securePassword = ConvertTo-SecureString $password -AsPlainText -Force
    if (-not (Get-ADUser -LDAPFilter "(sAMAccountName=$serviceAccount)")) {
        New-ADUser -Name $serviceAccount -SamAccountName $serviceAccount -Path $serviceAccounts `
            -Description 'Runs the nightly sales report on APP01' -AccountPassword $securePassword `
            -Enabled $true -PasswordNeverExpires $true
    } else {
        Set-ADAccountPassword -Identity $serviceAccount -Reset -NewPassword $securePassword
    }
    Enable-ADAccount -Identity $serviceAccount
    Unlock-ADAccount -Identity $serviceAccount

    $app01 = Get-ADComputer -LDAPFilter '(sAMAccountName=APP01$)'
    if (-not $app01) { throw 'APP01 has no computer account. Check the join-domain Run Command.' }
    if ($app01.DistinguishedName -ne "CN=APP01,$servers") {
        Move-ADObject -Identity $app01.DistinguishedName -TargetPath $servers
    }

    # The report runs every minute so a stale password locks the account within minutes.
    Invoke-OnApp01 -Arguments "CORP\$serviceAccount", $password, $taskName -Script {
        param($User, $Password, $TaskName)
        New-Item -ItemType Directory -Path 'C:\Reports' -Force | Out-Null
        icacls.exe 'C:\Reports' /grant "${User}:(OI)(CI)M" | Out-Null
        # Performance Log Users holds "Log on as a batch job", which scheduled tasks need.
        if (-not (Get-LocalGroupMember -Group 'Performance Log Users' | Where-Object Name -eq $User)) {
            Add-LocalGroupMember -Group 'Performance Log Users' -Member $User
        }
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
        $action = New-ScheduledTaskAction -Execute 'cmd.exe' `
            -Argument '/c echo %DATE% %TIME% report generated>> C:\Reports\sales-report.log'
        $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
            -RepetitionInterval (New-TimeSpan -Minutes 1)
        Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger `
            -User $User -Password $Password -RunLevel Limited | Out-Null
    }

    Set-Content -Path $stateFile -Value (@{ Scenario = 0 } | ConvertTo-Json)
    Write-Output 'Reset complete. svc_reports runs the report every minute, and lockout policy is healthy.'
}

function Invoke-Break([int]$Number) {
    Reset-Lab | Out-Null

    switch ($Number) {
        1 {
            # Someone rotated the password in AD but not in the scheduled task.
            Set-ADAccountPassword -Identity $serviceAccount -Reset `
                -NewPassword (ConvertTo-SecureString (New-LabPassword) -AsPlainText -Force)
        }
        2 {
            $gpo = New-GPO -Name $staffGpo -Comment 'Staff accounts lock after 3 bad passwords.'
            Set-GpoSecuritySetting $gpo.Id 'System Access' @{ LockoutBadCount = 3; ResetLockoutCount = 10; LockoutDuration = 10 }
            New-GPLink -Name $staffGpo -Target $users -LinkEnabled Yes | Out-Null
        }
    }

    Set-Content -Path $stateFile -Value (@{ Scenario = $Number } | ConvertTo-Json)
    Write-Output ''
    Write-Output $tickets[$Number]
    Write-Output ''
    if ($Number -eq 1) { Write-Output 'Give it three to five minutes, and svc_reports will lock out.' }
    Write-Output 'When you think it''s fixed, run:  C:\Lab\Invoke-Lab.ps1 -Action Verify'
}

function Test-Lab {
    $scenario = 0
    if (Test-Path $stateFile) { $scenario = (Get-Content $stateFile -Raw | ConvertFrom-Json).Scenario }
    if ($scenario) { Write-Output "Checking scenario $scenario." }
    $failed = 0

    $default = Get-ADDefaultDomainPasswordPolicy -Identity $expectedDomain
    if ($default.LockoutThreshold -eq 5) {
        Write-Pass 'The domain lockout threshold is still 5.'
    } else {
        Write-Fail "The domain lockout threshold is $($default.LockoutThreshold). It must stay at 5."
        Write-Hint 'Lockout protects every account from password guessing. Fix the cause, not the policy.'
        $failed++
    }

    # Unlock first so a lockout left over from before the fix doesn't count.
    Unlock-ADAccount -Identity $serviceAccount
    try {
        $task = Invoke-OnApp01 -Arguments $taskName -Script {
            param($TaskName)
            $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
            if (-not $task) { return [pscustomobject]@{ Exists = $false } }
            $before = (Get-ScheduledTaskInfo -TaskName $TaskName).LastRunTime
            Start-ScheduledTask -TaskName $TaskName
            $deadline = (Get-Date).AddSeconds(60)
            do {
                Start-Sleep -Seconds 5
                $info = Get-ScheduledTaskInfo -TaskName $TaskName
            } while ((Get-Date) -lt $deadline -and ($info.LastRunTime -eq $before -or $info.LastTaskResult -eq 267009))
            [pscustomobject]@{
                Exists  = $true
                Enabled = $task.State -ne 'Disabled'
                User    = $task.Principal.UserId
                Ran     = $info.LastRunTime -ne $before
                Result  = $info.LastTaskResult
            }
        }
    } catch {
        Write-Fail "DC01 couldn't reach APP01: $($_.Exception.Message)"
        throw 'Verification stopped. Make sure APP01 is running, then rerun Verify.'
    }

    if (-not $task.Exists -or -not $task.Enabled) {
        Write-Fail "The ""$taskName"" task on APP01 is missing or disabled. Finance still needs the report."
        $failed++
    } elseif ($task.User -notmatch "$serviceAccount$") {
        Write-Fail "The task runs as $($task.User). It must keep running as $serviceAccount."
        $failed++
    } elseif (-not $task.Ran -or $task.Result -ne 0) {
        Write-Fail "The task ran with result 0x$('{0:X}' -f $task.Result). It isn't logging on successfully."
        Write-Hint 'On DC01, check the Security log for event 4740 and its Caller Computer Name.'
        $failed++
    } else {
        Write-Pass "The ""$taskName"" task on APP01 runs as $serviceAccount and succeeds."
    }

    Start-Sleep -Seconds 5
    $account = Get-ADUser -Identity $serviceAccount -Server $domain.PDCEmulator -Properties LockedOut, badPwdCount
    if ($account.LockedOut -or $account.badPwdCount -gt 0) {
        Write-Fail "$serviceAccount had $($account.badPwdCount) bad password attempt(s) since Verify unlocked it."
        Write-Hint 'Something on the network still uses an old password for this account.'
        $failed++
    } else {
        Write-Pass "$serviceAccount has no new bad password attempts and isn't locked out."
    }

    if ($scenario -eq 2) {
        $staff = Get-ADUserResultantPasswordPolicy -Identity $staffUser
        $service = Get-ADUserResultantPasswordPolicy -Identity $serviceAccount
        if ($staff -and $staff.LockoutThreshold -eq 3) {
            Write-Pass "$staffUser's effective lockout threshold is 3."
        } else {
            $actual = if ($staff) { $staff.LockoutThreshold } else { "$($default.LockoutThreshold) (domain default)" }
            Write-Fail "$staffUser's effective lockout threshold is $actual."
            Write-Hint 'Check it yourself: Get-ADUserResultantPasswordPolicy a.patel. Why is a GPO on an OU ignored here?'
            $failed++
        }
        if (-not $service) {
            Write-Pass "$serviceAccount still uses the domain default."
        } else {
            Write-Fail "$serviceAccount now gets ""$($service.Name)"". Only staff should get the stricter threshold."
            $failed++
        }
    }

    if ($failed -gt 0) { throw "$failed check(s) failed. Keep investigating, then rerun Verify." }
    Write-Pass 'All checks passed.'
}

switch ($Action) {
    'Reset'  { Reset-Lab }
    'Break'  { Invoke-Break $Scenario }
    'Verify' { Test-Lab }
}
