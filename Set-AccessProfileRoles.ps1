#Requires -Version 7.2
<#
.SYNOPSIS
  Follow-up to New-AccessProfile.ps1: give the prepared groups their roles. Plan only unless -Apply.
.DESCRIPTION
  Uses the group IDs in the state file written by New-AccessProfile.ps1, never group names.
    Entra      AI Administrator -> AI-Admin, AI Reader -> AI-Reader
    Fabric     Contributor -> FabricEngineer, Viewer -> FabricReader, in the workspaces you name
    Dataverse  group team + Environment Maker -> AgentEngineer; group team + your read-only role -> AgentReader
  Existing assignments are left alone. Nothing is removed or lowered.
  An Entra role is assigned only if the group is role-assignable and has no owners and no active members.
  SharePoint permissions, agent sharing and the Brand Kit policies stay manual.
  Modules: Microsoft.Graph.Authentication; Az.Accounts for Fabric and Dataverse.
.EXAMPLE
  ./Set-AccessProfileRoles.ps1 -TenantId <guid> -StatePath ./access-profiles.json `
    -FabricWorkspaceId <guid> -DataverseUrl https://org.crm4.dynamics.com -Apply
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)][guid]$TenantId,
    [Parameter(Mandatory)][string]$StatePath,
    [guid[]]$FabricWorkspaceId = @(),
    [ValidatePattern('^https://[a-z0-9-]+\.crm\d*\.dynamics\.com/?$')][string[]]$DataverseUrl = @(),
    [string]$ReaderRoleName,
    [switch]$IncludeOnDemandAdmins,
    [switch]$SkipEntraRoles,
    [switch]$UseDeviceCode,
    [switch]$Apply
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not (Test-Path $StatePath)) { throw "State file not found: $StatePath. Run New-AccessProfile.ps1 -Apply first." }
$state = Get-Content $StatePath -Raw | ConvertFrom-Json -AsHashtable

$entra = [ordered]@{ 'AI-Admin' = 'AI Administrator'; 'AI-Reader' = 'AI Reader' }
if ($IncludeOnDemandAdmins) {
    $entra['AI-AppAdmin'] = 'Cloud Application Administrator'
    $entra['AI-AgentIdAdmin'] = 'Agent ID Administrator'
}
if ($SkipEntraRoles) { $entra = [ordered]@{} }
$fabric = [ordered]@{ FabricEngineer = 'Contributor'; FabricReader = 'Viewer' }
$dataverse = [ordered]@{ AgentEngineer = 'Environment Maker' }
if ($ReaderRoleName) { $dataverse['AgentReader'] = $ReaderRoleName }

$plan = @(
    foreach ($k in $entra.Keys) { [pscustomobject]@{ Area = 'Entra'; Profile = $k; Role = $entra[$k]; Target = '/' } }
    foreach ($ws in $FabricWorkspaceId) {
        foreach ($k in $fabric.Keys) { [pscustomobject]@{ Area = 'Fabric'; Profile = $k; Role = $fabric[$k]; Target = "$ws" } }
    }
    foreach ($url in $DataverseUrl) {
        foreach ($k in $dataverse.Keys) { [pscustomobject]@{ Area = 'Dataverse'; Profile = $k; Role = $dataverse[$k]; Target = $url.TrimEnd('/') } }
    }
) | Where-Object { $state.ContainsKey($_.Profile) }

if (-not $Apply) { Write-Host '[PLAN] Nothing is changed and nobody signs in.'; return $plan }
if (-not $plan) { Write-Warning 'Nothing to do.'; return }

$graph = 'https://graph.microsoft.com/v1.0'
function Get-Graph([string]$Uri) { Invoke-MgGraphRequest -Method GET -Uri "$graph/$Uri" -OutputType Hashtable }
function Get-Token([string]$Resource) {
    $token = (Get-AzAccessToken -ResourceUrl $Resource).Token
    if ($token -is [securestring]) { $token = ConvertFrom-SecureString $token -AsPlainText }
    @{ Authorization = "Bearer $token" }
}

$ownSession = $false
if ($entra.Count) {
    Import-Module Microsoft.Graph.Authentication
    $scopes = 'Group.Read.All', 'RoleManagement.ReadWrite.Directory'
    # Reuse a sign-in made before the script started, if it is this tenant and already has the permissions.
    $context = Get-MgContext
    if (-not ($context -and "$($context.TenantId)" -eq "$TenantId" -and -not @($scopes | Where-Object { $_ -notin $context.Scopes }))) {
        $ownSession = $true
        $device = @{}
        # Cloud Shell needs the app named. This is Microsoft Graph Command Line Tools.
        if ($UseDeviceCode) { $device.UseDeviceCode = $true; $device.ClientId = '14d82eec-204b-4c2f-b7e8-296a70dab67e' }
        Connect-MgGraph -TenantId $TenantId -ContextScope Process -NoWelcome @device -Scopes $scopes
    }
    if ((Get-MgContext).TenantId -ne "$TenantId") { throw 'Connected to unexpected tenant.' }
}
if (@($plan | Where-Object Area -ne 'Entra')) {
    Import-Module Az.Accounts
    # Cloud Shell and earlier sessions are already signed in; reuse that if it is the right tenant.
    $context = Get-AzContext -ErrorAction SilentlyContinue
    # The Cloud Shell token service (MSI@...) cannot issue Dataverse tokens, so sign in again for those.
    $shellOnly = $context -and $context.Account.Id -like 'MSI@*' -and @($plan | Where-Object Area -eq 'Dataverse')
    if ($context -and -not $shellOnly -and "$($context.Tenant.Id)" -eq "$TenantId") { Write-Host "Using Azure sign-in $($context.Account.Id)" }
    else {
        $device = @{}
        if ($UseDeviceCode) { $device.UseDeviceAuthentication = $true }
        $null = Connect-AzAccount -Tenant $TenantId -Scope Process @device
    }
}

$results = foreach ($item in $plan) {
    $groupId = $state[$item.Profile]
    $status = 'skipped'
    try {
        $what = "Assign $($item.Role) to $($item.Profile)"
        switch ($item.Area) {
            'Entra' {
                $role = @((Get-Graph "roleManagement/directory/roleDefinitions?`$filter=$([uri]::EscapeDataString("displayName eq '$($item.Role)'"))")['value'])
                if ($role.Count -ne 1) { throw "Entra role '$($item.Role)' not found." }
                $filter = [uri]::EscapeDataString("principalId eq '$groupId' and roleDefinitionId eq '$($role[0]['id'])'")
                if (@((Get-Graph "roleManagement/directory/roleAssignments?`$filter=$filter")['value'])) { $status = 'already assigned'; break }
                if (-not (Get-Graph "groups/$($groupId)?`$select=isAssignableToRole")['isAssignableToRole']) { throw 'Group is not role-assignable.' }
                if (@((Get-Graph "groups/$groupId/owners?`$select=id")['value'])) { throw 'Group has owners; remove them first.' }
                if (@((Get-Graph "groups/$groupId/members?`$select=id")['value'])) { throw 'Group has active members, who would get the role without activating.' }
                if ($PSCmdlet.ShouldProcess($item.Profile, $what)) {
                    $null = Invoke-MgGraphRequest -Method POST -Uri "$graph/roleManagement/directory/roleAssignments" -ContentType 'application/json' `
                        -Body (@{ principalId = $groupId; roleDefinitionId = $role[0]['id']; directoryScopeId = '/' } | ConvertTo-Json)
                    $status = 'assigned'
                }
            }
            'Fabric' {
                $auth = Get-Token 'https://api.fabric.microsoft.com'
                $uri = "https://api.fabric.microsoft.com/v1/workspaces/$($item.Target)/roleAssignments"
                $have = @(); $next = $uri
                while ($next) {
                    $page = Invoke-RestMethod -Uri $next -Headers $auth
                    $have += @($page.value)
                    $next = if ($page.PSObject.Properties['continuationUri']) { $page.continuationUri }
                }
                $mine = @($have | Where-Object { $_.principal.id -eq $groupId })
                if ($mine) { $status = "already $($mine[0].role); left unchanged"; break }
                if ($PSCmdlet.ShouldProcess($item.Target, $what)) {
                    $null = Invoke-RestMethod -Method Post -Uri $uri -Headers $auth -ContentType 'application/json' `
                        -Body (@{ principal = @{ id = $groupId; type = 'Group' }; role = $item.Role } | ConvertTo-Json)
                    $status = 'assigned'
                }
            }
            'Dataverse' {
                $auth = Get-Token $item.Target
                $api = "$($item.Target)/api/data/v9.2"
                $who = Invoke-RestMethod -Uri "$api/WhoAmI" -Headers $auth
                $name = $item.Role -replace "'", "''"
                $role = @((Invoke-RestMethod -Uri "$api/roles?`$select=roleid&`$filter=name eq '$name' and _businessunitid_value eq $($who.BusinessUnitId)" -Headers $auth).value)
                if ($role.Count -ne 1) { throw "Security role '$($item.Role)' not found in the root business unit." }
                if ($PSCmdlet.ShouldProcess($item.Target, "$what through a group team")) {
                    # Creates the group team if it does not exist yet; adding the same role twice is harmless.
                    $null = Invoke-RestMethod -Method Post -Headers $auth -ContentType 'application/json' `
                        -Uri "$api/teams(azureactivedirectoryobjectid=$groupId,membershiptype=0)/teamroles_association/`$ref" `
                        -Body (@{ '@odata.id' = "$api/roles($($role[0].roleid))" } | ConvertTo-Json)
                    $status = 'assigned'
                }
            }
        }
    }
    catch { $status = "FAILED: $_"; Write-Warning "$($item.Profile): $_" }
    [pscustomobject]@{ Area = $item.Area; Profile = $item.Profile; Role = $item.Role; Target = $item.Target; Status = $status }
}
if ($ownSession) { $null = Disconnect-MgGraph -ErrorAction SilentlyContinue }
$results
