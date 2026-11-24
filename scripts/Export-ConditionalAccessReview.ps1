<#
.SYNOPSIS
    Exports what careview reads from Entra ID: Conditional Access policies, named locations, the sign-in log of the
    last -Days days, users with their roles, and the members of the groups the policies use. Read-only.
.DESCRIPTION
    Microsoft Graph PowerShell, scopes Policy.Read.All, AuditLog.Read.All and Directory.Read.All (consented by an admin
    once). Nothing in the tenant is changed.
      policies.csv   one row per policy: state, users and groups and roles included or excluded (by name), apps,
                     client app types, locations, grant controls, operator, authentication strength, created, modified
      locations.csv  named locations: trusted or not, IP ranges, countries
      signins.csv    sign-ins of the period with the Conditional Access status, the authentication requirement and the
                     result of each policy (needs the Microsoft.Graph.Beta module for authenticationRequirement)
      users.csv      users with type, enabled, directory roles, last sign-in (needs Entra ID P1), and -BreakGlass marked
      groups.csv     members of every group a policy includes or excludes
    Large tenants: the sign-in export can take a while; -Days 7 is enough for a first look.
.EXAMPLE
    .\Export-ConditionalAccessReview.ps1 -OutputFolder .\data -Days 30 -BreakGlass bg-01@contoso.com, bg-02@contoso.com
#>
[CmdletBinding()]
param(
    [string] $OutputFolder = '.',
    [int] $Days = 30,
    [string[]] $BreakGlass = @()
)
$ErrorActionPreference = 'Stop'
foreach ($m in 'Microsoft.Graph.Authentication', 'Microsoft.Graph.Identity.SignIns', 'Microsoft.Graph.Users', 'Microsoft.Graph.Groups',
                'Microsoft.Graph.Identity.DirectoryManagement', 'Microsoft.Graph.Applications', 'Microsoft.Graph.Beta.Reports') {
    if (-not (Get-Module -ListAvailable -Name $m)) { throw "Install $m first: Install-Module $m -Scope CurrentUser" }
}
Connect-MgGraph -NoWelcome -Scopes 'Policy.Read.All', 'AuditLog.Read.All', 'Directory.Read.All'
New-Item -ItemType Directory -Force -Path $OutputFolder | Out-Null
$out = { param($name) Join-Path $OutputFolder $name }

# names for the ids the policies use
$cache = @{}
function Resolve-Id([string] $kind, [string] $id) {
    if ($id -in 'All', 'None', 'GuestsOrExternalUsers', 'Office365', 'MicrosoftAdminPortals', 'AllTrusted') { return $id }
    $k = "$kind/$id"
    if ($cache.ContainsKey($k)) { return $cache[$k] }
    $name = switch ($kind) {
        'user'     { try { (Get-MgUser -UserId $id -Property userPrincipalName).UserPrincipalName } catch { $id } }
        'group'    { try { 'group:' + (Get-MgGroup -GroupId $id -Property displayName).DisplayName } catch { "group:$id" } }
        'role'     { try { 'role:' + (Get-MgDirectoryRoleTemplate -DirectoryRoleTemplateId $id).DisplayName } catch { "role:$id" } }
        'app'      { try { (Get-MgServicePrincipal -Filter "appId eq '$id'" -Property displayName).DisplayName } catch { $id } }
        'location' { try { (Get-MgIdentityConditionalAccessNamedLocation -NamedLocationId $id).DisplayName } catch { $id } }
    }
    if (-not $name) { $name = $id }
    $cache[$k] = $name
    return $name
}
function Join-Names($kind, $ids) { (@($ids) | Where-Object { $_ } | ForEach-Object { Resolve-Id $kind $_ }) -join ';' }

$groupsUsed = @{}
$policies = foreach ($p in Get-MgIdentityConditionalAccessPolicy -All) {
    $u = $p.Conditions.Users
    $inc = @(Join-Names 'user' $u.IncludeUsers; Join-Names 'group' $u.IncludeGroups; Join-Names 'role' $u.IncludeRoles) | Where-Object { $_ }
    $exc = @(Join-Names 'user' $u.ExcludeUsers; Join-Names 'group' $u.ExcludeGroups; Join-Names 'role' $u.ExcludeRoles) | Where-Object { $_ }
    # guests can be targeted as GuestsOrExternalUsers in the user list or through the guest settings: both become Guests
    $inc = @($inc -split ';' | Where-Object { $_ } | ForEach-Object { if ($_ -eq 'GuestsOrExternalUsers') { 'Guests' } else { $_ } })
    $exc = @($exc -split ';' | Where-Object { $_ } | ForEach-Object { if ($_ -eq 'GuestsOrExternalUsers') { 'Guests' } else { $_ } })
    if ($u.IncludeGuestsOrExternalUsers) { $inc += 'Guests' }
    if ($u.ExcludeGuestsOrExternalUsers) { $exc += 'Guests' }
    @($u.IncludeGroups) + @($u.ExcludeGroups) | Where-Object { $_ } | ForEach-Object { $groupsUsed[$_] = $true }
    [pscustomobject]@{
        Policy           = $p.DisplayName
        State            = $p.State
        IncludeUsers     = (@($inc | Select-Object -Unique) -join ';')
        ExcludeUsers     = (@($exc | Select-Object -Unique) -join ';')
        IncludeApps      = Join-Names 'app' $p.Conditions.Applications.IncludeApplications
        ExcludeApps      = Join-Names 'app' $p.Conditions.Applications.ExcludeApplications
        ClientApps       = (@($p.Conditions.ClientAppTypes) -join ';')
        IncludeLocations = Join-Names 'location' $p.Conditions.Locations.IncludeLocations
        ExcludeLocations = Join-Names 'location' $p.Conditions.Locations.ExcludeLocations
        Grant            = (@($p.GrantControls.BuiltInControls) -join ';')
        Operator         = $p.GrantControls.Operator
        AuthStrength     = $p.GrantControls.AuthenticationStrength.DisplayName
        Created          = $p.CreatedDateTime
        Modified         = $p.ModifiedDateTime
    }
}
$policies | Export-Csv -Path (& $out 'policies.csv') -NoTypeInformation -Encoding UTF8

$locations = foreach ($l in Get-MgIdentityConditionalAccessNamedLocation -All) {
    $a = $l.AdditionalProperties
    [pscustomobject]@{
        Location  = $l.DisplayName
        Trusted   = $(if ($a.isTrusted) { 'yes' } else { 'no' })
        Ranges    = (@($a.ipRanges | ForEach-Object { $_.cidrAddress }) -join ';')
        Countries = (@($a.countriesAndRegions) -join ';')
    }
}
$locations | Export-Csv -Path (& $out 'locations.csv') -NoTypeInformation -Encoding UTF8

$since = (Get-Date).ToUniversalTime().AddDays(-$Days).ToString('yyyy-MM-ddTHH:mm:ssZ')
$signins = foreach ($s in Get-MgBetaAuditLogSignIn -Filter "createdDateTime ge $since" -All) {
    [pscustomobject]@{
        Time        = $s.CreatedDateTime.ToString('yyyy-MM-dd HH:mm:ss')
        User        = $s.UserPrincipalName
        App         = $s.AppDisplayName
        ClientApp   = $s.ClientAppUsed
        Interactive = $(if ($s.IsInteractive) { 'yes' } else { 'no' })
        Country     = $s.Location.CountryOrRegion
        IP          = $s.IpAddress
        Status      = $(if ($s.Status.ErrorCode -eq 0) { 'success' } else { 'failure' })
        CAStatus    = $s.ConditionalAccessStatus
        Auth        = $s.AuthenticationRequirement
        Policies    = (@($s.AppliedConditionalAccessPolicies | ForEach-Object { "$($_.DisplayName)=$($_.Result)" }) -join ';')
    }
}
$signins | Export-Csv -Path (& $out 'signins.csv') -NoTypeInformation -Encoding UTF8

$roles = @{}
foreach ($r in Get-MgDirectoryRole -All) {
    foreach ($m in Get-MgDirectoryRoleMember -DirectoryRoleId $r.Id -All) {
        $upn = $m.AdditionalProperties.userPrincipalName
        if ($upn) { $roles[$upn] = @($roles[$upn]) + $r.DisplayName | Where-Object { $_ } }
    }
}
$bg = $BreakGlass | ForEach-Object { $_.ToLower() }
$users = foreach ($u in Get-MgUser -All -Property userPrincipalName, userType, accountEnabled, signInActivity) {
    [pscustomobject]@{
        User       = $u.UserPrincipalName
        Type       = $u.UserType
        Enabled    = $(if ($u.AccountEnabled) { 'yes' } else { 'no' })
        Roles      = (@($roles[$u.UserPrincipalName]) -join ';')
        LastSignIn = $u.SignInActivity.LastSignInDateTime
        BreakGlass = $(if ($u.UserPrincipalName.ToLower() -in $bg) { 'yes' } else { 'no' })
    }
}
$users | Export-Csv -Path (& $out 'users.csv') -NoTypeInformation -Encoding UTF8

$members = foreach ($g in $groupsUsed.Keys) {
    $name = (Get-MgGroup -GroupId $g -Property displayName).DisplayName
    $m = @(Get-MgGroupMember -GroupId $g -All)
    if (-not $m) { [pscustomobject]@{ Group = $name; Member = '' } }
    foreach ($x in $m) { [pscustomobject]@{ Group = $name; Member = $x.AdditionalProperties.userPrincipalName } }
}
$members | Export-Csv -Path (& $out 'groups.csv') -NoTypeInformation -Encoding UTF8
Write-Host "$(@($policies).Count) policies, $(@($locations).Count) named locations, $(@($signins).Count) sign-ins, $(@($users).Count) users and the members of $($groupsUsed.Count) groups written to $OutputFolder"
