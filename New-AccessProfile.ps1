#Requires -Version 7.2
<#
.SYNOPSIS
  Prepare the Entra groups, PIM for Groups policies and eligibility behind the access profiles.
.DESCRIPTION
  Plan only unless -Apply is given. For each profile the script
    1. creates the security group, or reuses the one it created earlier (recorded in the state file),
    2. for PIM profiles, sets the activation policy and reads it back,
    3. makes the named users eligible, only after the policy has been verified.
  It never assigns Entra, Azure, Fabric, Dataverse or SharePoint roles. Those are printed as manual steps.
  Requires the Microsoft.Graph.Authentication module (all Graph calls are plain v1.0 REST), and
  ExchangeOnlineManagement for the Brand Kit groups. Delegated sign-in only; no secrets are stored.
  PIM for Groups needs Microsoft Entra ID P2 or ID Governance licences. Bringing a group into PIM
  cannot be undone, and a group can only be made role-assignable when it is created.
  Role needed: Privileged Role Administrator for role-assignable groups; Groups Administrator otherwise.
.PARAMETER Eligible
  Who may activate each profile, for example @{ FabricEngineer = 'user@contoso.com' }.
  Values are user principal names or object IDs.
.PARAMETER Approver
  Users who approve activation of the admin profiles. An approver cannot approve their own request.
.PARAMETER AdoptGroupId
  Reuse a group this script did not create, for example @{ FabricReader = '<group id>' }.
  Check its owners and members first.
.PARAMETER Remove
  Remove the eligibility listed in -Eligible instead of adding it. Active activations expire by themselves.
.EXAMPLE
  ./New-AccessProfile.ps1 -TenantId contoso.com -Environment Test
.EXAMPLE
  ./New-AccessProfile.ps1 -TenantId contoso.com -Environment Prod -Approver admin@contoso.com `
    -Eligible @{ FabricEngineer = 'dev@contoso.com'; 'AI-Admin' = 'dev@contoso.com' } -Apply
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)][string]$TenantId,
    [ValidateSet('FabricEngineer', 'FabricReader', 'AgentEngineer', 'AgentReader',
        'AI-Admin', 'AI-Reader', 'AI-AppAdmin', 'AI-AgentIdAdmin')]
    [string[]]$ProfileName = @('FabricEngineer', 'FabricReader', 'AgentEngineer', 'AgentReader',
        'AI-Admin', 'AI-Reader', 'AI-AppAdmin', 'AI-AgentIdAdmin'),
    [ValidatePattern('^[A-Za-z0-9-]{1,20}$')][string]$Prefix = 'SG-AI',
    [ValidateSet('Dev', 'Test', 'Prod')][string]$Environment = 'Test',
    [hashtable]$Eligible = @{},
    [string[]]$Approver = @(),
    [switch]$AllowAdminWithoutApproval,
    [switch]$RequireTicket,
    [ValidateRange(1, 365)][int]$EligibilityDays = 180,
    [string]$Justification,
    [hashtable]$AdoptGroupId = @{},
    [string]$StatePath,
    [switch]$BrandKitGroups,
    [switch]$BrandKitOnly,
    [string]$ExchangeAdmin,
    [guid]$ClientId,
    [switch]$UseDeviceCode,
    [switch]$Remove,
    [switch]$Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Activation = longest time one activation lasts. Admin = needs approval.
$profiles = [ordered]@{
    FabricEngineer    = @{ RoleAssignable = $false; Pim = $true; Admin = $false; Activation = 'PT8H'
        Description = 'Fabric engineering: Contributor in approved solution workspaces only.'
        Manual = @('Assign Fabric workspace role Contributor in each solution workspace.',
                   'Get source-owner approval for Read on each shortcut or data source.') }
    FabricReader      = @{ RoleAssignable = $false; Pim = $false; Admin = $false
        Description = 'Fabric review: Viewer. Viewer can read warehouse and SQL endpoint data.'
        Manual = @('Assign Fabric workspace role Viewer.',
                   'Decide in SQL and OneLake security which data Viewers may see. Add members; set up an access review.') }
    AgentEngineer     = @{ RoleAssignable = $false; Pim = $true; Admin = $false; Activation = 'PT8H'
        Description = 'Agent engineering: maker in one Power Platform environment.'
        Manual = @('Create a Dataverse group team for the group and give it Environment Maker.',
                   'Share each agent for co-authoring with named users (groups cannot be Editor).',
                   'Grant SharePoint Read on sources, Edit on the template library only.') }
    AgentReader       = @{ RoleAssignable = $false; Pim = $false; Admin = $false
        Description = 'Agent review: read-only Dataverse role and SharePoint Read.'
        Manual = @('Create a Dataverse group team with a custom read-only security role.',
                   'Share agents as viewer and test what instructions are visible.',
                   'Grant SharePoint Read on approved sources. Add members; set up an access review.') }
    'AI-Admin'        = @{ RoleAssignable = $true; Pim = $true; Admin = $true; Activation = 'PT2H'
        Description = 'Role-assignable group for the Entra role AI Administrator.'
        Manual = @('Assign the Entra role AI Administrator to the group.') }
    'AI-Reader'       = @{ RoleAssignable = $true; Pim = $true; Admin = $false; Activation = 'PT8H'
        Description = 'Role-assignable group for the Entra role AI Reader.'
        Manual = @('Assign the Entra role AI Reader to the group.') }
    'AI-AppAdmin'     = @{ RoleAssignable = $true; Pim = $true; Admin = $true; Activation = 'PT2H'
        Description = 'Role-assignable group for Cloud Application Administrator, only when needed.'
        Manual = @('Only when needed: assign Cloud Application Administrator to the group.') }
    'AI-AgentIdAdmin' = @{ RoleAssignable = $true; Pim = $true; Admin = $true; Activation = 'PT2H'
        Description = 'Role-assignable group for Agent ID Administrator, only when needed.'
        Manual = @('Only when needed: assign Agent ID Administrator to the group.') }
}

# ---------- checks shared by plan and apply ----------
$selected = @(if (-not $BrandKitOnly) { $profiles.Keys | Where-Object { $_ -in $ProfileName } })
foreach ($key in @($Eligible.Keys) + @($AdoptGroupId.Keys)) {
    if (-not $profiles.Contains($key)) { throw "Unknown profile '$key'." }
}
foreach ($key in $Eligible.Keys) {
    if (-not $profiles[$key].Pim) { throw "Profile $key is standing read access; PIM eligibility is not part of it." }
}
if (-not $Remove) {
    $admins = @($selected | Where-Object { $profiles[$_].Admin })
    if ($admins -and -not $Approver -and -not $AllowAdminWithoutApproval) {
        throw "Admin profiles ($($admins -join ', ')) need -Approver, or -AllowAdminWithoutApproval."
    }
    foreach ($name in $admins) {
        $same = @($Eligible[$name] | Where-Object { $_ -and $_ -in $Approver })
        if ($same -and $Approver.Count -eq 1) { throw "$($same[0]) is the only approver and cannot approve their own $name request." }
    }
}
if (-not $Justification) { $Justification = "Access profile setup $(Get-Date -Format yyyy-MM-dd)" }
if (-not $StatePath) {
    $StatePath = Join-Path $PWD "access-profiles.$($TenantId -replace '[^A-Za-z0-9.-]', '').$Prefix.$Environment.json"
}
$brandKit = $BrandKitGroups -or $BrandKitOnly
$brandNames = 'Managers', 'Creators' | ForEach-Object { "MESG-AI-BrandKit-$_-$Environment" }

if (-not $Apply) {
    Write-Host "[PLAN] Tenant $TenantId, environment $Environment. Nothing is changed and nobody signs in."
    foreach ($name in $selected) {
        $p = $profiles[$name]
        Write-Host "`n[PLAN] $Prefix-$name-$Environment (role-assignable: $($p.RoleAssignable))"
        if ($p.Pim) {
            $approval = if ($p.Admin -and $Approver) { $Approver -join ', ' } else { 'none' }
            Write-Host "  PIM: MFA, justification, max $($p.Activation), approval: $approval"
            foreach ($who in @($Eligible[$name])) {
                if ($who) { Write-Host "  $(if ($Remove) { 'Remove eligibility for' } else { "Eligible $EligibilityDays days:" }) $who" }
            }
        }
        $p.Manual | ForEach-Object { Write-Host "  [MANUAL] $_" }
    }
    if ($brandKit) {
        Write-Host "`n[PLAN] Mail-enabled security groups: $($brandNames -join ', ')"
        Write-Host '  [MANUAL] Point the two Brand Kit policies at these groups.'
    }
    return
}

# ---------- Graph helpers ----------
$graph = 'https://graph.microsoft.com/v1.0'
function Get-All([string]$Uri) {
    while ($Uri) {
        $page = Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType Hashtable
        $page['value']
        $Uri = $page['@odata.nextLink']
    }
}
function Send([string]$Method, [string]$Uri, $Body) {
    Invoke-MgGraphRequest -Method $Method -Uri $Uri -Body ($Body | ConvertTo-Json -Depth 12) `
        -ContentType 'application/json' -OutputType Hashtable
}
# A new group takes a while to reach PIM.
function Invoke-WithRetry([scriptblock]$Action, [int]$Attempts = 8) {
    for ($i = 1; ; $i++) {
        try { return & $Action }
        catch {
            if ($i -ge $Attempts -or "$_" -notmatch 'NotFound|404|does not exist|ResourceNotFound|429|503') { throw }
            Start-Sleep -Seconds (5 * $i)
        }
    }
}
function Resolve-User([string]$Value) {
    $id = [guid]::Empty
    if ([guid]::TryParse($Value, [ref]$id)) { return "$id" }
    (Invoke-MgGraphRequest -Method GET -Uri "$graph/users/$([uri]::EscapeDataString($Value))?`$select=id" -OutputType Hashtable)['id']
}

# ---------- PIM policy ----------
# The policy ID changes when PIM first takes on a group, so it is looked up every time.
function Get-MemberPolicyId([string]$GroupId) {
    $filter = [uri]::EscapeDataString("scopeId eq '$GroupId' and scopeType eq 'Group' and roleDefinitionId eq 'member'")
    $found = @(Get-All "$graph/policies/roleManagementPolicyAssignments?`$filter=$filter")
    if ($found.Count -ne 1) { throw "PIM policy for group $GroupId does not exist yet (NotFound)." }
    $found[0]['policyId']
}
function Get-Rules([string]$GroupId) {
    $rules = @{}
    foreach ($rule in Get-All "$graph/policies/roleManagementPolicies/$(Get-MemberPolicyId $GroupId)/rules") {
        $rules[$rule['id']] = $rule
    }
    $rules
}
function Get-WantedRules($Profile_, [string[]]$ApproverIds) {
    $enabled = @('MultiFactorAuthentication', 'Justification')
    if ($RequireTicket) { $enabled += 'Ticketing' }
    $need = [bool]($Profile_.Admin -and $ApproverIds)
    $approval = @{ isApprovalRequired = $need }
    if ($need) {
        $approval = @{
            isApprovalRequired = $true; isApprovalRequiredForExtension = $false
            isRequestorJustificationRequired = $true; approvalMode = 'SingleStage'
            approvalStages = @(@{
                    approvalStageTimeOutInDays = 1; isApproverJustificationRequired = $true
                    escalationTimeInMinutes = 0; isEscalationEnabled = $false; escalationApprovers = @()
                    primaryApprovers = @($ApproverIds | ForEach-Object {
                            @{ '@odata.type' = '#microsoft.graph.singleUser'; userId = $_ } })
                })
        }
    }
    [ordered]@{
        Expiration_EndUser_Assignment = @{ type = 'Expiration'; isExpirationRequired = $true; maximumDuration = $Profile_.Activation }
        Enablement_EndUser_Assignment = @{ type = 'Enablement'; enabledRules = $enabled }
        Approval_EndUser_Assignment   = @{ type = 'Approval'; setting = $approval }
        Expiration_Admin_Eligibility  = @{ type = 'Expiration'; isExpirationRequired = $true; maximumDuration = 'P365D' }
        Expiration_Admin_Assignment   = @{ type = 'Expiration'; isExpirationRequired = $true; maximumDuration = 'P15D' }
    }
}
function Test-Rule($Current, $Wanted) {
    switch ($Wanted.type) {
        'Expiration' {
            return [bool]$Current['isExpirationRequired'] -and $Current['maximumDuration'] -and
            [Xml.XmlConvert]::ToTimeSpan($Current['maximumDuration']) -eq [Xml.XmlConvert]::ToTimeSpan($Wanted.maximumDuration)
        }
        'Enablement' {
            return (@($Current['enabledRules'] | Sort-Object) -join ',') -eq (@($Wanted.enabledRules | Sort-Object) -join ',')
        }
        'Approval' {
            $setting = $Current['setting']
            if ([bool]$setting['isApprovalRequired'] -ne $Wanted.setting.isApprovalRequired) { return $false }
            if (-not $Wanted.setting.isApprovalRequired) { return $true }
            $have = @($setting['approvalStages'] | ForEach-Object { $_['primaryApprovers'] } | ForEach-Object { $_['userId'] } | Sort-Object)
            $want = @($Wanted.setting.approvalStages[0].primaryApprovers | ForEach-Object { $_.userId } | Sort-Object)
            return ($have -join ',') -eq ($want -join ',')
        }
    }
}
function Get-Differences([string]$GroupId, $Wanted) {
    $current = Get-Rules $GroupId
    @($Wanted.Keys | Where-Object { -not (Test-Rule $current[$_] $Wanted[$_]) })
}
function Set-ActivationPolicy([string]$GroupId, $Wanted, [string[]]$RuleIds) {
    foreach ($ruleId in $RuleIds) {
        Invoke-WithRetry {
            $current = (Get-Rules $GroupId)[$ruleId]
            $body = @{ '@odata.type' = "#microsoft.graph.unifiedRoleManagementPolicy$($Wanted[$ruleId].type)Rule"
                id = $ruleId; target = $current['target'] }
            foreach ($k in $Wanted[$ruleId].Keys) { if ($k -ne 'type') { $body[$k] = $Wanted[$ruleId][$k] } }
            $null = Send PATCH "$graph/policies/roleManagementPolicies/$(Get-MemberPolicyId $GroupId)/rules/$ruleId" $body
        }
    }
}

# ---------- groups and eligibility ----------
$ownSession = $false
function Connect([string[]]$Scopes) {
    # Reuse a sign-in made before the script started, if it is this tenant and already has the permissions.
    $context = Get-MgContext
    if ($context -and "$($context.TenantId)" -eq $TenantId -and -not @($Scopes | Where-Object { $_ -notin $context.Scopes })) { return }
    $script:ownSession = $true
    $login = @{ TenantId = $TenantId; Scopes = $Scopes; ContextScope = 'Process'; NoWelcome = $true }
    if ($ClientId -ne [guid]::Empty) { $login.ClientId = $ClientId }
    if ($UseDeviceCode) {
        $login.UseDeviceCode = $true
        # Some hosts (Cloud Shell) fail with "ClientId is null" unless the app is named. This is Microsoft Graph Command Line Tools.
        if (-not $login.ContainsKey('ClientId')) { $login.ClientId = '14d82eec-204b-4c2f-b7e8-296a70dab67e' }
    }
    Connect-MgGraph @login
    $tenant = [guid]::Empty
    if ([guid]::TryParse($TenantId, [ref]$tenant) -and (Get-MgContext).TenantId -ne "$tenant") { throw 'Connected to unexpected tenant.' }
}
function Find-Group([string]$Name) {
    $filter = [uri]::EscapeDataString("displayName eq '$Name'")
    $select = 'id,displayName,securityEnabled,mailEnabled,isAssignableToRole,groupTypes'
    @(Get-All "$graph/groups?`$filter=$filter&`$select=$select")
}
function Get-Eligibility([string]$GroupId) {
    $filter = [uri]::EscapeDataString("groupId eq '$GroupId'")
    @(Get-All "$graph/identityGovernance/privilegedAccess/group/eligibilitySchedules?`$filter=$filter" |
        Where-Object { $_['accessId'] -eq 'member' })
}

$state = @{}
if (Test-Path $StatePath) { $state = Get-Content $StatePath -Raw | ConvertFrom-Json -AsHashtable }
$results = @()

if ($selected) {
    Import-Module Microsoft.Graph.Authentication
    $read = @('Group.Read.All')
    if (@($Eligible.Values) + $Approver | Where-Object { $_ -and $_ -match '@' }) { $read += 'User.ReadBasic.All' }
    try {
        # Pass 1, read-only: resolve users and check every group before anything is written.
        Connect $read
        $approverIds = @($Approver | ForEach-Object { Resolve-User $_ })
        $userIds = @{}
        foreach ($name in $Eligible.Keys) { $userIds[$name] = @($Eligible[$name] | ForEach-Object { Resolve-User $_ }) }
        $existing = @{}
        foreach ($name in $selected) {
            $p = $profiles[$name]
            $groupName = "$Prefix-$name-$Environment"
            $found = @(Find-Group $groupName)
            if ($found.Count -gt 1) { throw "Several groups are named '$groupName'." }
            if (-not $found) { continue }
            $group = $found[0]
            $known = @($state[$name], $AdoptGroupId[$name]) -contains $group['id']
            if (-not $known) {
                throw "'$groupName' exists ($($group['id'])) but this script has no record of creating it. Check owners and members, then use -AdoptGroupId."
            }
            if (-not $group['securityEnabled'] -or $group['mailEnabled'] -or
                [bool]$group['isAssignableToRole'] -ne $p.RoleAssignable -or @($group['groupTypes']) -contains 'DynamicMembership') {
                throw "Group '$groupName' does not match the profile."
            }
            $existing[$name] = $group['id']
        }

        # Pass 2: write, asking only for the permissions this run can use.
        $write = @($read)
        if (@($selected | Where-Object { $profiles[$_].Pim })) { $write += 'PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup' }
        if (-not $Remove) {
            if (@($selected | Where-Object { -not $existing[$_] })) { $write += 'Group.ReadWrite.All' }
            if (@($selected | Where-Object { -not $existing[$_] -and $profiles[$_].RoleAssignable })) { $write += 'RoleManagement.ReadWrite.Directory' }
            if (@($selected | Where-Object { $profiles[$_].Pim })) { $write += 'RoleManagementPolicy.ReadWrite.AzureADGroup' }
        }
        if ($write.Count -gt $read.Count) { Connect $write }
        $extra = @((Get-MgContext).Scopes | Where-Object { $_ -match 'ReadWrite' -and $_ -notin $write })
        if ($extra) { Write-Warning "This sign-in also carries: $($extra -join ', '). Consider -ClientId." }

        foreach ($name in $selected) {
            $p = $profiles[$name]
            $groupName = "$Prefix-$name-$Environment"
            $groupId = $existing[$name]
            $status = [ordered]@{ Profile = $name; Group = $groupName; GroupId = $groupId; Policy = '-'; Eligible = 0; Error = $null }
            Write-Host "`n== $groupName"
            try {
                if (-not $groupId) {
                    if ($Remove) { Write-Warning 'Group not found; nothing to remove.'; continue }
                    if (-not $PSCmdlet.ShouldProcess($groupName, 'Create security group')) { continue }
                    $body = @{ displayName = $groupName; description = $p.Description; mailEnabled = $false
                        securityEnabled = $true; mailNickname = ($groupName.ToLowerInvariant() -replace '[^a-z0-9]', '') }
                    # Sent only when true: setting the property at all can require role management permission.
                    if ($p.RoleAssignable) { $body.isAssignableToRole = $true }
                    $groupId = (Send POST "$graph/groups" $body)['id']
                    $status.GroupId = $groupId
                    $state[$name] = $groupId
                    $state | ConvertTo-Json | Set-Content $StatePath -WhatIf:$false -Confirm:$false
                    Write-Host "Created $groupId"
                }
                else {
                    $state[$name] = $groupId
                    $state | ConvertTo-Json | Set-Content $StatePath
                    $members = @(Get-All "$graph/groups/$groupId/members?`$select=id")
                    if ($members) { Write-Warning "$($members.Count) active member(s) now: $(($members | ForEach-Object { $_['id'] }) -join ', '). Standing members bypass PIM." }
                    $owners = @(Get-All "$graph/groups/$groupId/owners?`$select=id")
                    if ($owners) { Write-Warning "Owners can add members and bypass PIM: $(($owners | ForEach-Object { $_['id'] }) -join ', ')" }
                }

                if ($p.Pim -and $Remove) {
                    foreach ($userId in @($userIds[$name])) {
                        if (-not $userId -or -not (Get-Eligibility $groupId | Where-Object { $_['principalId'] -eq $userId })) { continue }
                        if ($PSCmdlet.ShouldProcess($groupName, "Remove eligibility for $userId")) {
                            $null = Send POST "$graph/identityGovernance/privilegedAccess/group/eligibilityScheduleRequests" @{
                                action = 'adminRemove'; accessId = 'member'; groupId = $groupId; principalId = $userId; justification = $Justification }
                            Write-Host "Removed eligibility for $userId"
                        }
                    }
                }
                elseif ($p.Pim) {
                    $wanted = Get-WantedRules $p $approverIds
                    $diff = @(Invoke-WithRetry { Get-Differences $groupId $wanted })
                    if ($diff -and $PSCmdlet.ShouldProcess($groupName, "Set PIM activation policy ($($diff -join ', '))")) {
                        Set-ActivationPolicy $groupId $wanted $diff
                        for ($i = 0; $i -lt 6 -and $diff; $i++) {
                            $diff = @(Invoke-WithRetry { Get-Differences $groupId $wanted })
                            if ($diff) { Start-Sleep -Seconds 5 }
                        }
                    }
                    if ($diff) {
                        $status.Policy = 'NOT APPLIED'
                        Write-Warning "Policy differs ($($diff -join ', ')); no eligibility added."
                    }
                    else {
                        $status.Policy = 'verified'
                        $have = @(Get-Eligibility $groupId | ForEach-Object { $_['principalId'] })
                        foreach ($userId in @($userIds[$name])) {
                            if (-not $userId) { continue }
                            if ($userId -in $have) { Write-Host "Already eligible: $userId (expiry not changed)"; continue }
                            if (-not $PSCmdlet.ShouldProcess($groupName, "Make $userId eligible for $EligibilityDays days")) { continue }
                            $start = (Get-Date).ToUniversalTime()
                            $request = @{ action = 'adminAssign'; accessId = 'member'; groupId = $groupId; principalId = $userId
                                justification = $Justification
                                scheduleInfo = @{ startDateTime = $start.ToString('o')
                                    expiration = @{ type = 'afterDateTime'; endDateTime = $start.AddDays($EligibilityDays).ToString('o') } } }
                            $null = Invoke-WithRetry { Send POST "$graph/identityGovernance/privilegedAccess/group/eligibilityScheduleRequests" $request }
                            Write-Host "Eligible: $userId"
                        }
                        $status.Eligible = @(Get-Eligibility $groupId).Count
                    }
                }
                if (-not $Remove) { $p.Manual | ForEach-Object { Write-Host "[MANUAL] $_" } }
            }
            catch {
                $status.Error = "$_"
                Write-Warning "$groupName failed: $_"
            }
            finally { $results += [pscustomobject]$status }
        }
    }
    finally { if ($ownSession) { $null = Disconnect-MgGraph -ErrorAction SilentlyContinue } }
}

# ---------- Brand Kit groups (mail-enabled, so Exchange Online rather than Graph) ----------
if ($brandKit -and -not $Remove) {
    Import-Module ExchangeOnlineManagement
    $exo = @{ ShowBanner = $false }
    # Hosts without a browser (Cloud Shell) sign in with a code instead.
    if ($UseDeviceCode) { $exo.Device = $true }
    elseif ($ExchangeAdmin) { $exo.UserPrincipalName = $ExchangeAdmin }
    try {
        Connect-ExchangeOnline @exo
        $tenant = [guid]::Empty
        if ([guid]::TryParse($TenantId, [ref]$tenant) -and "$((Get-ConnectionInformation).TenantID)" -ne "$tenant") {
            throw 'Exchange Online connected to unexpected tenant.'
        }
        foreach ($name in $brandNames) {
            if (Get-DistributionGroup -Identity $name -ErrorAction SilentlyContinue) {
                Write-Warning "$name already exists; left unchanged. Check its type, owners and members."
            }
            elseif ($PSCmdlet.ShouldProcess($name, 'Create mail-enabled security group')) {
                $null = New-DistributionGroup -Name $name -Alias ($name -replace '[^A-Za-z0-9-]', '') -Type Security `
                    -MemberJoinRestriction Closed -MemberDepartRestriction Closed -RequireSenderAuthenticationEnabled $true
                Write-Host "Created $name"
            }
        }
        Write-Host '[MANUAL] Point the two Brand Kit policies at these groups and add members.'
    }
    finally { Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue }
}

$results
$failed = @($results | Where-Object { $_.Error -or $_.Policy -eq 'NOT APPLIED' })
if ($failed) { Write-Warning "$($failed.Count) profile(s) need attention. Run again after fixing; finished work is kept." }
