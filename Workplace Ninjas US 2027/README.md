# Copilot and Fabric access profiles

Least-privilege access profiles for Microsoft 365 Copilot, agents and Microsoft Fabric, built on Entra groups
and PIM for Groups. Two scripts: `New-AccessProfile.ps1` prepares the groups and activation policies,
`Set-AccessProfileRoles.ps1` assigns the roles.

Provided as is, without warranty. Read the plan output and try it in a test tenant before production.

## What you get

| Group (`SG-AI-<name>-<env>`) | Access | Activation through PIM | Approval |
| --- | --- | --- | --- |
| `FabricEngineer` | Fabric Contributor in named workspaces | up to 8 h | No |
| `FabricReader` | Fabric Viewer in named workspaces | Standing | No |
| `AgentEngineer` | Environment Maker in named environments | up to 8 h | No |
| `AgentReader` | Your own read-only Dataverse role | Standing | No |
| `AI-Reader` | Entra AI Reader | up to 8 h | No |
| `AI-Admin` | Entra AI Administrator | up to 2 h | Yes |
| `AI-AppAdmin` | Cloud Application Administrator, on demand | up to 2 h | Yes |
| `AI-AgentIdAdmin` | Agent ID Administrator, on demand | up to 2 h | Yes |

## Before you start

- PowerShell 7.2 or later.
- Modules: `Microsoft.Graph.Authentication`; `Az.Accounts` (Fabric and Dataverse);
  `ExchangeOnlineManagement` (Brand Kit groups only).
- Microsoft Entra ID P2 or ID Governance licences for PIM for Groups.
- Roles for the person running the scripts:
  - Privileged Role Administrator (role-assignable groups and Entra role assignments)
  - Admin in each Fabric workspace
  - System Administrator in each Dataverse environment
  - Exchange Administrator (Brand Kit groups only)
- Decide: environment label (`Dev`, `Test`, `Prod`), eligible users, approvers, workspace IDs,
  Dataverse URLs.
- Note: bringing a group into PIM cannot be undone.

Install missing modules:

```powershell
Install-Module Microsoft.Graph.Authentication, Az.Accounts, ExchangeOnlineManagement -Scope CurrentUser
```

## 1. Set your values

```powershell
$tenant   = '<tenant id>'        # use the GUID, the role script requires it
$eligible = @{
    FabricEngineer = 'developer@contoso.com'
    AgentEngineer  = 'developer@contoso.com'
    'AI-Reader'    = 'developer@contoso.com'
    'AI-Admin'     = 'developer@contoso.com'
}
$approver = 'approver1@contoso.com', 'approver2@contoso.com'
$state    = "./access-profiles.$tenant.SG-AI.Test.json"
```

An approver cannot approve their own request, so use two approvers where possible.

## 2. Create groups, PIM policies and eligibility

Without `-Apply` the script only prints a plan and signs nobody in. Read the plan first.

```powershell
./New-AccessProfile.ps1 -TenantId $tenant -Environment Test -Eligible $eligible -Approver $approver
./New-AccessProfile.ps1 -TenantId $tenant -Environment Test -Eligible $eligible -Approver $approver -Apply
```

The script asks for confirmation before each change. In the result, every PIM profile should show
`Policy: verified` and no error. Rerunning is safe.

**Keep the state file** (`$state`). It records the group IDs, and both scripts depend on it.

## 3. Assign the roles

```powershell
$roles = @{
    TenantId          = $tenant
    StatePath         = $state
    FabricWorkspaceId = '<workspace id>', '<workspace id>'
    DataverseUrl      = 'https://<org>.crm4.dynamics.com'
    # ReaderRoleName  = '<your read-only role>'
}
./Set-AccessProfileRoles.ps1 @roles          # plan
./Set-AccessProfileRoles.ps1 @roles -Apply
```

Leave out `FabricWorkspaceId` or `DataverseUrl` if you don't use them. The two on-demand admin roles are
assigned only with `-IncludeOnDemandAdmins`. Use `-SkipEntraRoles` to leave Entra roles alone.
Every row in the result should show `assigned` or `already ...`.

## 4. Brand Kit groups (optional)

```powershell
./New-AccessProfile.ps1 -TenantId $tenant -Environment Test -BrandKitOnly -Apply
```

Creates the Managers and Creators mail-enabled security groups. Run it in a new PowerShell session.
Add members **before** you point the Brand Kit policies at the groups.

## 5. Finish by hand

- Share each agent with named users for co-authoring.
- Give SharePoint Read on agent sources, and Edit on the template library only.
- Set Fabric data access (SQL and OneLake security) and approve access to shortcuts and data sources.
- Add members to the reader groups and set up access reviews.
- Set the two Brand Kit policies.
- Activate each profile once with a test user and check what it can and can't do.

## Azure Cloud Shell

Clone this repository and go to this folder, or upload the two scripts. Cloud Shell needs
device codes, and Graph sign-in must be done at the prompt before running the scripts:

```powershell
Connect-MgGraph -TenantId $tenant -ContextScope Process -UseDeviceCode `
  -ClientId 14d82eec-204b-4c2f-b7e8-296a70dab67e -Scopes Group.ReadWrite.All,Group.Read.All,`
  User.ReadBasic.All,PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup,`
  RoleManagement.ReadWrite.Directory,RoleManagementPolicy.ReadWrite.AzureADGroup
```

Then add `-UseDeviceCode` to the commands above. Device codes for Graph expire after about two minutes.
Run the Brand Kit step in a clean session: `pwsh -NoProfile`.

## Options

| Option | Use |
| --- | --- |
| `-ProfileName` | Create only some profiles |
| `-Prefix` | Another group name prefix than `SG-AI` (changes the state file name) |
| `-EligibilityDays` | Length of eligibility, default 180 |
| `-RequireTicket` | Require a ticket number at activation |
| `-AllowAdminWithoutApproval` | Run without approvers (small tenants and labs) |
| `-AdoptGroupId` | Reuse a group the script did not create |
| `-ClientId` | Sign in with your own app registration, limited to the permissions above |
| `-Remove` | With `-Eligible`: remove that eligibility |

The Microsoft Graph Command Line Tools app keeps every permission consented to earlier, so the sign-in
can carry more than these scripts need. The script warns about this.
