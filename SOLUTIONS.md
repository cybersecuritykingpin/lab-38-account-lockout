# Lab 38 solutions

**Spoilers.** Try each ticket first. The point is the investigation, not the answer.

---

## Scenario 1 — Stale password in a scheduled task

**Cause:** svc_reports' password was rotated in AD, but the **Nightly Sales Report** task on APP01 still has the old one saved. The task runs every minute, each run is a bad password, and after 5 the account locks.

**Evidence:**

- On DC01, Security log **event 4740** for svc_reports shows **Caller Computer Name: APP01**.
- On APP01, Task Scheduler shows the task running as `CORP\svc_reports`, with failed runs. Security log event **4625** shows the failed logons.

**Fix:**

1. Reset svc_reports' password to a new value you know (Active Directory Users and Computers or `Set-ADAccountPassword -Reset`).
2. On APP01, update the task's saved password: open the task, select **Change User or Group**, keep svc_reports, and enter the new password. Or run `Set-ScheduledTask -TaskName 'Nightly Sales Report' -User 'CORP\svc_reports' -Password '<new password>'`.
3. Unlock the account: `Unlock-ADAccount svc_reports`.

**Trap:** Raising the lockout threshold or setting it to 0 makes the symptom disappear and leaves every account open to password guessing. Verify fails it.

**Rule:** Lockouts have a source. Read 4740 for the computer, then look there for tasks, services, mapped drives, or saved credentials.

---

## Scenario 2 — Lockout policy in an OU GPO

**Cause:** "Staff Lockout Policy" sets a threshold of 3 and is linked to the Users OU. Account policies for domain accounts come only from the domain level. Domain controllers enforce the policy linked at the domain, so this GPO has no effect on domain accounts.

**Evidence:** `Get-ADUserResultantPasswordPolicy a.patel` returns nothing, so a.patel gets the domain default. `Get-ADDefaultDomainPasswordPolicy` shows a threshold of 5.

**Fix:** Create a **fine-grained password policy** with a lockout threshold of 3 and apply it to the **Staff** group, for example in Active Directory Administrative Center › System › Password Settings Container, or:

```powershell
New-ADFineGrainedPasswordPolicy -Name 'Staff Lockout' -Precedence 10 -LockoutThreshold 3 `
    -LockoutDuration '00:10:00' -LockoutObservationWindow '00:10:00' -ComplexityEnabled $true `
    -MinPasswordLength 7 -PasswordHistoryCount 24 -MaxPasswordAge '42.00:00:00' -MinPasswordAge '1.00:00:00'
Add-ADFineGrainedPasswordPolicySubject 'Staff Lockout' -Subjects Staff
```

Then unlink or delete the ineffective GPO so it doesn't mislead the next admin.

**Rule:** One account policy per domain, set at the domain level. Use fine-grained password policies for exceptions.
