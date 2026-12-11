# Lab 38 — Troubleshoot account lockouts

A service account keeps locking out, and an account lockout policy doesn't do what the policy document says. Both are among the most common identity tickets, and both are solved with evidence, not guesses.

You deploy a small Active Directory environment in your own Azure subscription: a domain controller, **DC01**, and a member server, **APP01**. A script breaks something in one of 2 ways. Each break comes with a ticket. You investigate with the same tools admins use at work, fix the cause, and run a verifier that reports `PASS` or `FAIL`.

## What you'll learn

- **Tracing a lockout to its source.** When an account locks, the domain controller logs **event 4740** in its Security log. Its **Caller Computer Name** field names the computer the bad passwords came from. On that computer, find what still uses the old password: a scheduled task, a service, a mapped drive, or saved credentials.
- **Where lockout policy comes from.** Account policies for domain accounts (password and lockout) come only from GPOs linked at the **domain** level, normally Default Domain Policy. A GPO with lockout settings linked to an OU doesn't change domain accounts. To give some users a different policy, use a **fine-grained password policy** (a password settings object).

Microsoft's references: [Troubleshooting account lockouts](https://learn.microsoft.com/entra/identity/domain-services/troubleshoot-account-lockout) · [Fine-grained password policies](https://learn.microsoft.com/windows-server/identity/ad-ds/get-started/adac/fine-grained-password-policies).

## The environment

```text
corp.example.test
└── Corp
    ├── Servers            ← APP01
    ├── Service Accounts   ← svc_reports
    └── Users              ← a.patel, a member of Staff
```

- **Default Domain Policy** locks accounts after **5** bad passwords, for 10 minutes.
- On APP01, the scheduled task **Nightly Sales Report** runs every minute as `CORP\svc_reports`, with a saved password. It appends to `C:\Reports\sales-report.log`.

## 1. Deploy the lab

You need:

- An Azure subscription where you can create a resource group, two Windows VMs, networking, and VM Run Commands
- [Terraform](https://developer.hashicorp.com/terraform/install) 1.7 or later and the [Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli)
- A Remote Desktop client
- Your current public IPv4 address (search "what is my IP")

Run these commands locally from the repository root:

```sh
az login
terraform init
terraform apply
```

Enter your Azure subscription ID and your public IPv4 address with `/32` on the end, for example `203.0.113.42/32`. Review the plan and approve it.

Terraform creates both VMs, promotes DC01 to a new forest, joins APP01 to the domain, and sets up the lockout policy, accounts, and the scheduled task. Each VM restarts once on its own. **The whole apply takes about 30–45 minutes.** Azure charges apply while the lab exists.

When it finishes, get your connection details:

```sh
terraform output -raw dc_rdp_address
terraform output -raw app01_rdp_address
terraform output -raw domain_admin_password
```

Run the password command in a private terminal. Terraform state holds the generated passwords, so keep state, plans, and passwords private until teardown is complete.

## 2. Connect

Use Remote Desktop to connect to both servers as `CORP\Administrator` with the domain admin password:

- **DC01** is where you run the lab script and make most changes.
- **APP01** is the server where users hit the problem.

In scenario 1 the lockout builds up over a few minutes, so give it time before you start digging.

## 3. Work a ticket

On DC01, open **Windows PowerShell as Administrator** and start a scenario:

```powershell
C:\Lab\Invoke-Lab.ps1 -Action Break -Scenario 1
```

The script breaks the environment and prints the ticket. Then:

1. Reproduce the symptom.
2. Collect evidence (see the tools below).
3. Find the cause and fix it.
4. Check your fix:

   ```powershell
   C:\Lab\Invoke-Lab.ps1 -Action Verify
   ```

Verify unlocks svc_reports, runs the report task on APP01, and checks that the account picked up no new bad password attempts. In scenario 2 it also checks each account's effective lockout policy. A fix that works only by breaking something else fails.

Work through scenarios 1 to 2. Each `Break` starts from a clean, healthy state.

| Scenario | Ticket |
|---|---|
| 1 | The svc_reports service account keeps locking out |
| 2 | A stricter lockout threshold for staff has no effect |

Stuck? The answers and explanations are in [SOLUTIONS.md](SOLUTIONS.md). Try each ticket on your own first.

### Tools to use

On **DC01**:

| Where | What to look for |
|---|---|
| Event Viewer › Windows Logs › **Security**, event **4740** | The locked account and its **Caller Computer Name** |
| `Get-ADUser svc_reports -Properties LockedOut, badPwdCount, lastBadPasswordAttempt` | Lockout state and failed attempts |
| `Unlock-ADAccount svc_reports` | Unlocks the account. It locks again if the cause remains |
| `Get-ADDefaultDomainPasswordPolicy` | The domain-wide lockout policy |
| `Get-ADUserResultantPasswordPolicy a.patel` | The fine-grained policy that applies to a user, if any |
| **Active Directory Administrative Center** › System › Password Settings Container | Create and edit fine-grained password policies |

On **APP01**: **Task Scheduler** (the task's **Run as** account and history), and Event Viewer › Security, event **4625** (failed logons).

### Start over

If you get lost or break something else, restore the healthy state:

```powershell
C:\Lab\Invoke-Lab.ps1 -Action Reset
```

## 4. Tear down

From your local repository, record the resource group name, then destroy everything. Enter the same values you used to deploy.

```sh
terraform output -raw resource_group_name
terraform destroy
az group exists --name YOUR_LAB_RESOURCE_GROUP --subscription YOUR_SUBSCRIPTION_ID
```

The last command should print `false`. After teardown, delete local state backups, saved plans, and any copies of the passwords.

## Troubleshooting the lab itself

- **Apply fails at a Run Command step** (`initialize-forest`, `join-domain`, or `initialize-lab`). Read that step's output in the Azure portal: open the VM, then **Operations → Run command**. From the command line: `az vm run-command show --resource-group YOUR_LAB_RESOURCE_GROUP --vm-name lab38-dc --name initialize-lab --expand instanceView`. Steps on APP01 use `--vm-name lab38-app01`. Run `terraform apply` again to retry; finished steps are skipped.
- **RDP times out.** Make sure both VMs are running and that your public IP still matches the `/32` you entered. If it changed, run `terraform apply` with the new address.
- **You can't log on to APP01 with a domain account.** Log on as `.\labbootstrap` with `terraform output -raw bootstrap_password`, then check that APP01 can reach DC01.
- **Verify says it can't reach APP01.** Wait for APP01 to finish any restart and try again.
- **Terraform reports a VM size restriction.** Pick a size or region your subscription allows: `-var 'vm_size=YOUR_SIZE'`, `-var 'member_vm_size=YOUR_SIZE'`, or `-var 'location=YOUR_REGION'`. Use the same values at teardown.

## Safety notes

- Inbound RDP is allowed only from the single IP address you enter. Everything else from the internet is denied. No scenario changes the network rules or Remote Desktop.
- Each VM reaches the internet outbound through its own public IP (for Windows Update and activation). Nothing from the internet can start a connection to the VMs except RDP from your IP.
- All names, accounts, passwords, and the `corp.example.test` domain are fictional. Test account passwords the lab prints are for this lab only.

To check the Terraform configuration locally, run `terraform fmt -check -recursive`, `terraform validate`, and `terraform test` after `terraform init`.

## License

[MIT](LICENSE)
