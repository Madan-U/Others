<#
.SYNOPSIS
    Drop-SqlLogins.ps1  (v3 + skip rules: non-writable DBs ignored)
    Drops the SQL logins listed in -InputFile on EVERY Active MSSQL instance of the inventory table
    (Status = 'Active' AND DBMS = 'MSSQL'). A login that does not exist on a server is simply ignored.
    For every login found: ownership is transferred (see below), DB users (matched by login SID,
    never by name) are dropped, then the login.

.FLOW
1. Reads InstanceIP / Instance_Port / Instance_Name from DBA_Inventory.dbo.MSSQL_InstanceDetails
       (Status = 'Active' AND DBMS = 'MSSQL') on the inventory (local) server = the server list.
2. Loops over every server and connects as IP,port (first port; second port only if the first fails).
       After connecting it verifies SERVERPROPERTY('InstanceName') matches the inventory row
       (default instance vs named instance). Wrong instance = that port is rejected.
3. ANALYSIS (read only) for every login from the file that exists on that server -> 01_Read_Analysis.log
4. DRY RUN stops here. With -Execute and typed confirmation "DROP":
       fresh re-check -> DROP USER in each DB -> DROP LOGIN -> verify  -> 02_Drop_Actions.log
5. Errors -> 03_Errors.log, one row per pair -> Summary.csv, rollback scripts -> Rollback\

.SAFETY  A login is BLOCKED (nothing is touched for it) when:
- not a SQL login / sa / ##..## / the login this script uses / listed in $AlwaysProtectedLogins
- member of sysadmin or has CONTROL SERVER
- has ACTIVE sessions right now
- used in a linked server mapping; is EXECUTE AS principal of a server trigger
- its DB user maps to guest/sys, is EXECUTE AS principal of a proc/function/trigger,
      or has granted permissions to others
- (AG secondary / read-only / inaccessible DBs are SKIPPED, not blockers; a user there is left behind)
- it owns something but the ownership cannot be handed over (see OWNERSHIP TRANSFER below)

.OWNERSHIP TRANSFER (v3)
    Ownership is NOT a blocker any more. If the login (or its DB user) owns any of these, ownership is
    transferred to $TransferOwnershipTo (default 'SqlRadar') BEFORE the DB user / login is dropped:
      server level : database, Agent job, endpoint, server role
      database level: schema, database role, object, assembly, certificate, asymmetric/symmetric key,
                      user-defined type, XML schema collection, full-text catalog
    DB-level items go to SqlRadar's user in that database (matched by SID). If SqlRadar has no user there, a bare
    user (no permissions) is created first ($CreateRadarUserIfMissing).
    Dry run lists every planned transfer; rollback scripts give ownership back to the recreated login/user.
    Set $TransferOwnershipTo = '' to switch the feature off (ownership blocks again, as in v2).

.INPUT FILE  one LOGIN NAME per line (no server column any more). Blank lines, lines starting with #,
    and a 'Login Name' header line are ignored. Duplicates (any case) and spaces around names are removed.
    Naheed.Patel
    E41935

.EXAMPLE
    .\Drop-SqlLogins.ps1 -InputFile .\drop_list.txt              # DRY RUN (default, nothing changed)
    .\Drop-SqlLogins.ps1 -InputFile .\drop_list.txt -Execute     # real drop (asks you to type DROP)
#>
[CmdletBinding()]
param(
    [string]$InputFile = '.\drop_list.txt',
    [switch]$Execute,
    [switch]$IgnoreInaccessibleDbs,      # opt-in: only NOTE offline/restoring/no-access DBs instead of blocking
    [string]$OutputDir = ".\LoginDrop_$(Get-Date -Format 'yyyyMMdd_HHmmss')"
)

# ================================== CONFIG ==================================
$SqlUser     = 'PUT_LOGIN_HERE'          # same login on all servers
$SqlPassword = 'PUT_PASSWORD_HERE'

$InventoryServer         = 'localhost'   # inventory server, e.g. 'localhost' or '10.x.x.x,1433'
$InventoryDb             = 'DBA_Inventory'
$InventoryTable          = 'dbo.MSSQL_InstanceDetails'
$InventoryUseWindowsAuth = $false        # $true = connect to inventory with your Windows login

$ConnectTimeoutSec          = 10
$UseFallbackWhenNoInventory = $false     # $true = if IP is not in inventory, try IP / IP\INSTANCE directly

# Logins that must NEVER be dropped by this script, whatever the input file says
# (add application / service logins here, e.g. 'app_user', 'BIDBA')
$AlwaysProtectedLogins = @('sa', 'SqlRadar')

# Ownership transfer: if the login / its DB user OWNS objects, hand them to this login instead of blocking.
# '' = feature off (ownership blocks the drop).
$TransferOwnershipTo = 'SqlRadar'
# If SqlRadar has no user in a database, hand that DB's objects to dbo instead of blocking ($false = block)
$FallbackToDboWhenNoRadarUser = $false
# Create a permission-less SqlRadar user where it is needed to receive ownership
$CreateRadarUserIfMissing = $true
# $true = offline / restoring / no-access DBs are only noted and the login drop continues
$IgnoreInaccessibleDbsDefault = $true
# ============================================================================

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Data

$RollbackDir = Join-Path $OutputDir 'Rollback'
New-Item -ItemType Directory -Force -Path $RollbackDir | Out-Null
$LogRead  = Join-Path $OutputDir '01_Read_Analysis.log'
$LogDrop  = Join-Path $OutputDir '02_Drop_Actions.log'
$LogError = Join-Path $OutputDir '03_Errors.log'
$Utf8 = New-Object System.Text.UTF8Encoding($false)

# ------------------------------------------------------------------ logging
function Write-Log {
    param([ValidateSet('READ', 'DROP')][string]$To, [string]$Level = 'INFO', [string]$Msg, [string]$Color)
    $line = '{0} [{1,-5}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss.fff'), $Level, $Msg
    $file = if ($To -eq 'DROP') { $LogDrop } else { $LogRead }
    [IO.File]::AppendAllText($file, $line + [Environment]::NewLine, $Utf8)
    if ($Level -eq 'ERROR') { [IO.File]::AppendAllText($LogError, $line + [Environment]::NewLine, $Utf8) }
    if (-not $Color) {
        $Color = switch ($Level) { 'ERROR' { 'Red' } 'BLOCK' { 'Red' } 'WARN' { 'Yellow' } 'OK' { 'Green' } default { 'Gray' } }
    }
    Write-Host $line -ForegroundColor $Color
}

# ------------------------------------------------------------------ helpers
function Q([string]$n) { '[' + $n.Replace(']', ']]') + ']' }
function Nz($v, $d = $null) { if ($null -eq $v -or $v -is [DBNull]) { $d } else { $v } }
function Get-Hex($b) {
    if ($null -eq $b -or $b -is [DBNull]) { return 'NULL' }
    '0x' + (([byte[]]$b | ForEach-Object { $_.ToString('X2') }) -join '')
}

function New-Xfer([string]$Scope, [string]$Db, [string]$Desc, [string]$Sql, [string]$RevertSql) {
    [pscustomobject]@{ Scope = $Scope; Db = $Db; Desc = $Desc; Sql = $Sql; RevertSql = $RevertSql }
}

function New-Conn([string]$DataSource, [string]$Database = 'master', [switch]$WindowsAuth) {
    $sb = New-Object System.Data.SqlClient.SqlConnectionStringBuilder
    $sb['Data Source']            = $DataSource
    $sb['Initial Catalog']        = $Database
    if ($WindowsAuth) { $sb['Integrated Security'] = $true }
    else { $sb['User ID'] = $SqlUser; $sb['Password'] = $SqlPassword }
    $sb['TrustServerCertificate'] = $true
    $sb['Connect Timeout']        = $ConnectTimeoutSec
    $sb['Pooling']                = $false
    $sb['Application Name']       = 'LoginDropTool'
    New-Object System.Data.SqlClient.SqlConnection $sb.ConnectionString
}

function Invoke-Query($Conn, [string]$Sql, [hashtable]$Params = @{}) {
    $cmd = $Conn.CreateCommand(); $cmd.CommandText = $Sql; $cmd.CommandTimeout = 120
    foreach ($k in $Params.Keys) { [void]$cmd.Parameters.AddWithValue($k, $Params[$k]) }
    $rdr = $cmd.ExecuteReader()
    $rows = New-Object System.Collections.Generic.List[object]
    try {
        while ($rdr.Read()) {
            $o = [ordered]@{}
            for ($i = 0; $i -lt $rdr.FieldCount; $i++) { $o[$rdr.GetName($i)] = $rdr.GetValue($i) }
            $rows.Add([pscustomobject]$o)
        }
    } finally { $rdr.Close() }
    return $rows.ToArray()
}

function Invoke-NonQuery($Conn, [string]$Sql) {
    $cmd = $Conn.CreateCommand(); $cmd.CommandText = $Sql; $cmd.CommandTimeout = 120
    [void]$cmd.ExecuteNonQuery()
}

# ------------------------------------------------------------------ SQL (all read-only)
$sqlIdentity = @"
SELECT @@SERVERNAME AS sn,
       CAST(SERVERPROPERTY('MachineName')    AS nvarchar(128)) AS mach,
       CAST(SERVERPROPERTY('InstanceName')   AS nvarchar(128)) AS inst,
       CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(50))  AS ver,
       SUSER_SNAME() AS me
"@
$sqlLogin = @'
SELECT sp.principal_id, sp.name, sp.type, sp.type_desc, sp.is_disabled, sp.sid,
       sp.create_date, sp.modify_date, sp.default_database_name, sp.default_language_name,
       CONVERT(varchar(max), sl.password_hash, 1) AS pwd_hash,
       sl.is_policy_checked, sl.is_expiration_checked
FROM sys.server_principals sp
LEFT JOIN sys.sql_logins sl ON sl.principal_id = sp.principal_id
WHERE sp.name = @n
'@
$sqlSrvRoles = 'SELECT r.name FROM sys.server_role_members m JOIN sys.server_principals r ON r.principal_id = m.role_principal_id WHERE m.member_principal_id = @p'
$sqlSrvPerms = 'SELECT permission_name, state_desc FROM sys.server_permissions WHERE grantee_principal_id = @p AND class = 100'
$sqlAllLogins = 'SELECT name FROM sys.server_principals'
$sqlSessions = 'SELECT session_id, host_name, program_name, login_time FROM sys.dm_exec_sessions WHERE login_name = @n OR original_login_name = @n'
# not transferable -> always a blocker
$sqlSrvOwns  = @'
SELECT 'used in linked server mapping' AS k, s.name AS n FROM sys.linked_logins l JOIN sys.servers s ON s.server_id = l.server_id WHERE l.local_principal_id = @p
UNION ALL SELECT 'EXECUTE AS in server trigger', t.name FROM sys.server_sql_modules m JOIN sys.server_triggers t ON t.object_id = m.object_id WHERE m.execute_as_principal_id = @p
'@
# ownership that CAN be handed to $TransferOwnershipTo
$sqlSrvXfer  = @'
SELECT 'DATABASE' AS cls, name AS nm FROM sys.databases WHERE owner_sid = @sid
UNION ALL SELECT 'ENDPOINT', name FROM sys.endpoints WHERE principal_id = @p
UNION ALL SELECT 'SERVER ROLE', name FROM sys.server_principals WHERE owning_principal_id = @p
'@
$sqlJobs     = 'SELECT name, CONVERT(varchar(36), job_id) AS job_id FROM msdb.dbo.sysjobs WHERE owner_sid = @sid'
$sqlRadar    = @'
SELECT principal_id, name, type, is_disabled, sid, IS_SRVROLEMEMBER('sysadmin', name) AS is_sa
FROM sys.server_principals WHERE name = @n
'@
$sqlDbState  = "SELECT state_desc, HAS_DBACCESS(name) AS has_access, CONVERT(nvarchar(60), DATABASEPROPERTYEX(name, 'Updateability')) AS upd FROM sys.databases WHERE name = @n"
$sqlDbList   = "SELECT name, state_desc, HAS_DBACCESS(name) AS has_access FROM sys.databases WHERE database_id <> 2 ORDER BY name"
$sqlDbUser   = "SELECT principal_id, name, type_desc, default_schema_name FROM sys.database_principals WHERE sid = @sid AND type NOT IN ('R','A')"
$sqlSameName = 'SELECT name, sid, type_desc FROM sys.database_principals WHERE name = @n AND (sid IS NULL OR sid <> @sid)'
$sqlUpd      = "SELECT CONVERT(nvarchar(60), DATABASEPROPERTYEX(DB_NAME(), 'Updateability')) AS u"
# not transferable -> always a blocker
$sqlUserOwns = @'
SELECT 'is EXECUTE AS principal of module' AS k, OBJECT_SCHEMA_NAME(object_id) + '.' + OBJECT_NAME(object_id) AS n FROM sys.sql_modules WHERE execute_as_principal_id = @p
UNION ALL SELECT 'has granted permissions to others (count)', CAST(COUNT(*) AS nvarchar(20)) FROM sys.database_permissions WHERE grantor_principal_id = @p HAVING COUNT(*) > 0
'@
# ownership that CAN be handed to the transfer login's user (cls = ALTER AUTHORIZATION class)
$sqlUserXfer = @'
SELECT 'SCHEMA' AS cls, CONVERT(nvarchar(128), NULL) AS sch, s.name AS nm FROM sys.schemas s WHERE s.principal_id = @p
UNION ALL SELECT 'ROLE', NULL, name FROM sys.database_principals WHERE owning_principal_id = @p
UNION ALL SELECT 'OBJECT', SCHEMA_NAME(schema_id), name FROM sys.objects WHERE principal_id = @p
UNION ALL SELECT 'ASSEMBLY', NULL, name FROM sys.assemblies WHERE principal_id = @p
UNION ALL SELECT 'CERTIFICATE', NULL, name FROM sys.certificates WHERE principal_id = @p
UNION ALL SELECT 'ASYMMETRIC KEY', NULL, name FROM sys.asymmetric_keys WHERE principal_id = @p
UNION ALL SELECT 'SYMMETRIC KEY', NULL, name FROM sys.symmetric_keys WHERE principal_id = @p
UNION ALL SELECT 'TYPE', SCHEMA_NAME(schema_id), name FROM sys.types WHERE is_user_defined = 1 AND principal_id = @p
UNION ALL SELECT 'XML SCHEMA COLLECTION', SCHEMA_NAME(schema_id), name FROM sys.xml_schema_collections WHERE principal_id = @p
UNION ALL SELECT 'FULLTEXT CATALOG', NULL, name FROM sys.fulltext_catalogs WHERE principal_id = @p
'@
$sqlDbRoles  = 'SELECT r.name FROM sys.database_role_members m JOIN sys.database_principals r ON r.principal_id = m.role_principal_id WHERE m.member_principal_id = @p'
$sqlDbPerms  = @'
SELECT p.class, p.class_desc, p.major_id, p.permission_name, p.state_desc,
       OBJECT_SCHEMA_NAME(p.major_id) AS obj_schema,
       OBJECT_NAME(p.major_id)        AS obj_name,
       CASE WHEN p.class = 1 AND p.minor_id > 0 THEN COL_NAME(p.major_id, p.minor_id) END AS col_name,
       CASE WHEN p.class = 3 THEN SCHEMA_NAME(p.major_id) END AS schema_name
FROM sys.database_permissions p
WHERE p.grantee_principal_id = @p
'@
$sqlUserBySid  = 'SELECT COUNT(*) AS c FROM sys.database_principals WHERE sid = @sid'
$sqlLoginBySid = 'SELECT COUNT(*) AS c FROM sys.server_principals WHERE sid = @sid'

# ------------------------------------------------------------------ inventory
function Get-InventoryPorts([string]$Ip, [string]$Inst) {
    $rows = @($script:Inventory | Where-Object { $_.ip -eq $Ip })
    if ($rows.Count -eq 0) { return ,@() }
    if ($Inst) { $m = @($rows | Where-Object { $_.inst -ieq $Inst -or $_.inst -like "*\$Inst" }) }
    else       { $m = @($rows | Where-Object { $_.inst -notlike '*\*' }) }
    if ($m.Count -eq 0) { $m = $rows }      # identity check after connect protects against a wrong pick
    $ports = New-Object System.Collections.Generic.List[string]
    foreach ($r in $m) {
        foreach ($p in ([string]$r.port -split '[,;/|\s]+')) {
            if ($p -match '^\d{1,5}$' -and -not $ports.Contains($p)) { $ports.Add($p) }
        }
    }
    return ,$ports.ToArray()
}

# ------------------------------------------------------------------ connect + verify instance
function Connect-Target([string]$ServerKey) {
    $ip, $inst = $ServerKey -split '\\', 2
    $ip = $ip.Trim(); if ($inst) { $inst = $inst.Trim() } else { $inst = '' }
    $ports = @(Get-InventoryPorts $ip $inst)
    $endpoints = New-Object System.Collections.Generic.List[string]
    foreach ($p in $ports) { $endpoints.Add("$ip,$p") }

    if ($endpoints.Count -eq 0) {
        Write-Log READ WARN "[$ServerKey] IP $ip has no usable port in inventory"
        if ($UseFallbackWhenNoInventory) {
            $endpoints.Add($ServerKey)
            Write-Log READ INFO "[$ServerKey] fallback enabled: trying '$ServerKey' directly"
        }
    } else {
        Write-Log READ INFO "[$ServerKey] inventory port(s): $($ports -join ', ')  expected instance: $(if ($inst) { $inst } else { 'DEFAULT' })"
    }

    foreach ($ep in $endpoints) {
        $c = New-Conn $ep 'master'
        try {
            Write-Log READ INFO "[$ServerKey] trying $ep ..."
            $c.Open()
            $id = @(Invoke-Query $c $sqlIdentity)[0]
            $actualInst = [string](Nz $id.inst '')
            $ok = if ($inst) { $actualInst -ieq $inst } else { $actualInst -eq '' }
            if (-not $ok) {
                Write-Log READ WARN "[$ServerKey] $ep is a DIFFERENT instance (@@SERVERNAME=$($id.sn), InstanceName='$actualInst') - port rejected"
                $c.Close(); continue
            }
            Write-Log READ OK "[$ServerKey] CONNECTED via $ep | @@SERVERNAME=$($id.sn) | Machine=$($id.mach) | Version=$($id.ver) | As=$($id.me)"
            return [pscustomobject]@{ Conn = $c; Endpoint = $ep; ServerName = [string]$id.sn }
        } catch {
            Write-Log READ WARN "[$ServerKey] $ep connect failed: $($_.Exception.Message)"
            if ($c.State -ne 'Closed') { $c.Close() }
        }
    }
    Write-Log READ ERROR "[$ServerKey] could not connect on any port - all logins for this server are SKIPPED"
    return $null
}

# ------------------------------------------------------------------ rollback script
function New-RollbackScript($Plan, $r, $SrvRoles, $SrvPerms, $DbUsers) {
    $sb = New-Object System.Text.StringBuilder
    $name = Q $r.name
    [void]$sb.AppendLine("-- ROLLBACK for login $($r.name)")
    [void]$sb.AppendLine("-- Target: $($Plan.Server)  (@@SERVERNAME=$($Plan.ServerName), endpoint $($Plan.Endpoint))")
    [void]$sb.AppendLine("-- Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')   SID: $($Plan.SidHex)")
    [void]$sb.AppendLine("-- Recreates the login with the SAME SID + password hash, then DB users, roles and permissions.")
    [void]$sb.AppendLine("USE [master];"); [void]$sb.AppendLine("GO")

    $opts = New-Object System.Collections.Generic.List[string]
    $hash = Nz $r.pwd_hash
    if ($hash) { $opts.Add("PASSWORD = $hash HASHED") }
    else { [void]$sb.AppendLine("-- WARNING: password hash not available, set password manually"); $opts.Add("PASSWORD = 'ChangeMe#12345'") }
    $opts.Add("SID = $($Plan.SidHex)")
    if (Nz $r.default_database_name) { $opts.Add("DEFAULT_DATABASE = $(Q $r.default_database_name)") }
    if (Nz $r.default_language_name) { $opts.Add("DEFAULT_LANGUAGE = $(Q $r.default_language_name)") }
    $opts.Add('CHECK_EXPIRATION = ' + $(if ($r.is_expiration_checked -eq $true) { 'ON' } else { 'OFF' }))
    $opts.Add('CHECK_POLICY = '     + $(if ($r.is_policy_checked -eq $true) { 'ON' } else { 'OFF' }))
    [void]$sb.AppendLine("CREATE LOGIN $name WITH " + ($opts -join ', ') + ';')
    if ($r.is_disabled -eq $true) { [void]$sb.AppendLine("ALTER LOGIN $name DISABLE;") }
    foreach ($x in $SrvRoles) { [void]$sb.AppendLine("ALTER SERVER ROLE $(Q $x.name) ADD MEMBER $name;") }
    foreach ($x in $SrvPerms) {
        $verb = if ($x.state_desc -eq 'DENY') { 'DENY' } else { 'GRANT' }
        $wgo  = if ($x.state_desc -eq 'GRANT_WITH_GRANT_OPTION') { ' WITH GRANT OPTION' } else { '' }
        [void]$sb.AppendLine("$verb $($x.permission_name) TO $name$wgo;")
    }
    [void]$sb.AppendLine('GO')

    $srvX = New-Object System.Collections.Generic.List[object]
    foreach ($tx in $Plan.Transfers) { if ($tx.Scope -eq 'SERVER') { $srvX.Add($tx) } }
    if ($srvX.Count -gt 0) {
        [void]$sb.AppendLine(''); [void]$sb.AppendLine("-- ownership that the drop script handed over - give it back to the recreated login")
        foreach ($x in $srvX) { [void]$sb.AppendLine("-- $($x.Desc)"); [void]$sb.AppendLine($x.RevertSql) }
        [void]$sb.AppendLine('GO')
    }

    foreach ($du in $DbUsers) {
        $u = Q $du.User
        [void]$sb.AppendLine(''); [void]$sb.AppendLine("USE $(Q $du.Db);"); [void]$sb.AppendLine('GO')
        $ds = if ($du.Schema) { " WITH DEFAULT_SCHEMA = $(Q $du.Schema)" } else { '' }
        [void]$sb.AppendLine("CREATE USER $u FOR LOGIN $name$ds;")
        foreach ($role in $du.Roles) { [void]$sb.AppendLine("ALTER ROLE $(Q $role) ADD MEMBER $u;") }
        foreach ($x in $Plan.Transfers) {
            if ($x.Scope -ne 'DB' -or $x.Db -ne $du.Db) { continue }
            [void]$sb.AppendLine("-- ownership handed over by the drop script: $($x.Desc)")
            [void]$sb.AppendLine($x.RevertSql)
        }
        foreach ($p in $du.Perms) {
            $verb = if ($p.state_desc -eq 'DENY') { 'DENY' } else { 'GRANT' }
            $wgo  = if ($p.state_desc -eq 'GRANT_WITH_GRANT_OPTION') { ' WITH GRANT OPTION' } else { '' }
            switch ([int]$p.class) {
                0 { [void]$sb.AppendLine("$verb $($p.permission_name) TO $u$wgo;") }
                1 {
                    $obj = (Q $p.obj_schema) + '.' + (Q $p.obj_name)
                    if (Nz $p.col_name) { [void]$sb.AppendLine("$verb $($p.permission_name) ON $obj ($(Q $p.col_name)) TO $u$wgo;") }
                    else                { [void]$sb.AppendLine("$verb $($p.permission_name) ON $obj TO $u$wgo;") }
                }
                3 { [void]$sb.AppendLine("$verb $($p.permission_name) ON SCHEMA::$(Q $p.schema_name) TO $u$wgo;") }
                default { [void]$sb.AppendLine("-- MANUAL: $($p.state_desc) $($p.permission_name) on $($p.class_desc) (major_id=$($p.major_id))") }
            }
        }
        [void]$sb.AppendLine('GO')
    }
    $sb.ToString()
}

# ------------------------------------------------------------------ analysis (read-only)
function New-Plan([string]$ServerKey, [string]$Login, [string]$ServerName = '', [string]$Endpoint = '') {
    [pscustomobject]@{
        Server = $ServerKey; ServerName = $ServerName; Endpoint = $Endpoint; Login = $Login
        ActualName = ''; Sid = $null; SidHex = ''; Status = 'PENDING'
        Blockers = (New-Object System.Collections.Generic.List[string])
        Notes    = (New-Object System.Collections.Generic.List[string])
        DbUsers  = (New-Object System.Collections.Generic.List[object])
        Transfers = (New-Object System.Collections.Generic.List[object])
        SkippedDbs = (New-Object System.Collections.Generic.List[string])
        Actions = ''; RollbackFile = ''
    }
}

function Get-Plan($Target, [string]$ServerKey, [string]$Login, [string]$Phase = 'ANALYSIS') {
    $Conn = $Target.Conn
    $plan = New-Plan $ServerKey $Login $Target.ServerName $Target.Endpoint
    $blockers = $plan.Blockers; $notes = $plan.Notes; $dbUsers = $plan.DbUsers
    $tag = "[$ServerKey][$Login][$Phase]"

    $Conn.ChangeDatabase('master')
    $rows = @(Invoke-Query $Conn $sqlLogin @{ '@n' = $Login })
    if ($rows.Count -eq 0) {
        $plan.Status = 'NOT_FOUND'
        Write-Log READ INFO "$tag login does not exist on this instance - nothing to do"
        return $plan
    }
    $r = $rows[0]
    $plan.ActualName = [string]$r.name
    $plan.Sid        = [byte[]]$r.sid
    $plan.SidHex     = Get-Hex $r.sid
    $sid = $plan.Sid
    Write-Log READ INFO ("$tag FOUND login [{0}] principal_id={1} type={2} disabled={3} SID={4} default_db={5} created={6} modified={7}" -f `
        $r.name, $r.principal_id, $r.type_desc, $r.is_disabled, $plan.SidHex, (Nz $r.default_database_name ''), $r.create_date, $r.modify_date)
    if ([string]$r.name -cne $Login) { Write-Log READ INFO "$tag note: server spells it [$($r.name)] (same login under server collation)" }

    # ---- identity blockers (return early, nothing else checked)
    if (-not [string]::Equals(([string]$r.name).TrimEnd(), $Login.TrimEnd(), [StringComparison]::OrdinalIgnoreCase)) { $blockers.Add("name mismatch: server has '$($r.name)'") }
    if (([string]$r.type).Trim() -ne 'S') { $blockers.Add("not a SQL login (type=$($r.type_desc)) - not handled by this script") }
    if ([int]$r.principal_id -eq 1 -or ([string]$r.name).StartsWith('##')) { $blockers.Add('protected system login (sa / ##...##)') }
    if ([string]$r.name -ieq $SqlUser) { $blockers.Add('this is the login the script itself uses') }
    if (@($AlwaysProtectedLogins | Where-Object { $_ -ieq [string]$r.name }).Count) { $blockers.Add('listed in $AlwaysProtectedLogins') }
    if ($TransferOwnershipTo -and [string]$r.name -ieq $TransferOwnershipTo) { $blockers.Add("this is the ownership-transfer login ($TransferOwnershipTo)") }
    if ($blockers.Count) {
        foreach ($b in $blockers) { Write-Log READ BLOCK "$tag BLOCKER: $b" }
        $plan.Status = 'BLOCKED'; Write-Log READ BLOCK "$tag RESULT = BLOCKED"
        return $plan
    }
    $lpid = [int]$r.principal_id

    # ---- server level
    $srvRoles  = @(Invoke-Query $Conn $sqlSrvRoles @{ '@p' = $lpid })
    $srvPerms  = @(Invoke-Query $Conn $sqlSrvPerms @{ '@p' = $lpid })
    $roleNames = @($srvRoles | ForEach-Object { [string]$_.name })
    if ($roleNames -contains 'sysadmin') { $blockers.Add('member of sysadmin') }
    if (@($srvPerms | Where-Object { $_.permission_name -eq 'CONTROL SERVER' -and $_.state_desc -like 'GRANT*' }).Count) { $blockers.Add('has CONTROL SERVER') }
    Write-Log READ INFO "$tag server roles: $(if ($roleNames.Count) { $roleNames -join ', ' } else { '(none)' }) | explicit server perms: $($srvPerms.Count)"

    $ses = @(Invoke-Query $Conn $sqlSessions @{ '@n' = $plan.ActualName })
    if ($ses.Count) {
        $sample = ($ses | Select-Object -First 3 | ForEach-Object { "spid $($_.session_id) $(Nz $_.host_name '?')/$(Nz $_.program_name '?')" }) -join '; '
        $blockers.Add("$($ses.Count) ACTIVE session(s) now: $sample")
    } else { Write-Log READ INFO "$tag active sessions: 0" }

    foreach ($o in @(Invoke-Query $Conn $sqlSrvOwns @{ '@p' = $lpid })) { $blockers.Add("$($o.k): $($o.n)") }

    # ---- ownership: hand over to $TransferOwnershipTo (SqlRadar) instead of blocking
    $xfers = $plan.Transfers
    $radar = $null
    if ($TransferOwnershipTo) { $radar = @(Invoke-Query $Conn $sqlRadar @{ '@n' = $TransferOwnershipTo }) | Select-Object -First 1 }
    $radarName  = if ($radar) { [string]$radar.name } else { '' }
    $noRadarWhy = if (-not $TransferOwnershipTo) { 'ownership transfer is switched off in CONFIG' }
                  elseif (-not $radar) { "transfer login [$TransferOwnershipTo] does not exist on this instance" }
                  else { '' }
    $ownedDbs = @{}

    $srvOwned = New-Object System.Collections.Generic.List[object]
    foreach ($o in @(Invoke-Query $Conn $sqlSrvXfer @{ '@p' = $lpid; '@sid' = $sid })) {
        $srvOwned.Add([pscustomobject]@{ Cls = [string]$o.cls; Nm = [string]$o.nm; Id = '' })
    }
    try {
        foreach ($j in @(Invoke-Query $Conn $sqlJobs @{ '@sid' = $sid })) {
            $srvOwned.Add([pscustomobject]@{ Cls = 'AGENT JOB'; Nm = [string]$j.name; Id = [string]$j.job_id })
        }
    } catch { $blockers.Add("cannot check SQL Agent jobs: $($_.Exception.Message)") }

    foreach ($o in $srvOwned) {
        $desc = "owns $($o.Cls.ToLower()): $($o.Nm)"
        if ($noRadarWhy) { $blockers.Add("$desc - $noRadarWhy"); continue }
        $en = Q $o.Nm; $to = Q $radarName; $back = Q $plan.ActualName
        $sql = $null; $rev = $null
        if ($o.Cls -eq 'DATABASE') {
            $dbi = @(Invoke-Query $Conn $sqlDbState @{ '@n' = $o.Nm })[0]
            if (@('master', 'model', 'msdb', 'tempdb') -contains $o.Nm) {
                $blockers.Add("$desc - owner of a system database cannot be changed")
            } elseif ($dbi.state_desc -ne 'ONLINE' -or [int](Nz $dbi.has_access 0) -ne 1 -or [string]$dbi.upd -ne 'READ_WRITE') {
                $blockers.Add("$desc - DB is $($dbi.state_desc)/$($dbi.upd), owner cannot be changed from here")
            } else {
                $clash = [int]@(Invoke-Query $Conn "SELECT COUNT(*) AS c FROM $en.sys.database_principals WHERE sid = @sid AND principal_id <> 1" @{ '@sid' = $radar.sid })[0].c
                if ($clash) { $blockers.Add("$desc - [$radarName] already has a user in this DB (ALTER AUTHORIZATION would fail)") }
                else {
                    $sql = "ALTER AUTHORIZATION ON DATABASE::$en TO $to;"
                    $rev = "ALTER AUTHORIZATION ON DATABASE::$en TO $back;"
                    $ownedDbs[$o.Nm] = 1
                }
            }
        } elseif ($o.Cls -eq 'AGENT JOB') {
            $sql = "EXEC msdb.dbo.sp_update_job @job_id = N'$($o.Id)', @owner_login_name = N'$($radarName.Replace("'", "''"))';"
            $rev = "EXEC msdb.dbo.sp_update_job @job_id = N'$($o.Id)', @owner_login_name = N'$($plan.ActualName.Replace("'", "''"))';"
            if (-not [int](Nz $radar.is_sa 0)) { $notes.Add("[$radarName] is not sysadmin - jobs owned by it may fail on CmdExec/PowerShell steps (job: $($o.Nm))") }
        } else {
            $sql = "ALTER AUTHORIZATION ON $($o.Cls)::$en TO $to;"
            $rev = "ALTER AUTHORIZATION ON $($o.Cls)::$en TO $back;"
        }
        if ($sql) { $xfers.Add((New-Xfer 'SERVER' 'master' "$($o.Cls.ToLower()) [$($o.Nm)]" $sql $rev)) }
    }

    # ---- database level: users matched by SID ONLY
    $scanned = 0
    foreach ($d in @(Invoke-Query $Conn $sqlDbList)) {
        $db = [string]$d.name
        if ($d.state_desc -ne 'ONLINE' -or [int](Nz $d.has_access 0) -ne 1) {
            $msg = "DB [$db] state=$($d.state_desc) access=$(Nz $d.has_access 0) - cannot be checked"
            if ($IgnoreInaccessibleDbs -or $IgnoreInaccessibleDbsDefault) { $plan.SkippedDbs.Add("$db (not accessible)"); $notes.Add($msg + ' - IGNORED'); Write-Log READ WARN "$tag $msg - IGNORED" }
            else { $blockers.Add($msg) }
            continue
        }
        try {
            try {
                $Conn.ChangeDatabase($db)
                $upd = [string]@(Invoke-Query $Conn $sqlUpd)[0].u
            } catch {
                $plan.SkippedDbs.Add("$db (not accessible)")
                $m = "[$db] cannot be opened - skipped: $($_.Exception.Message)"
                $notes.Add($m); Write-Log READ WARN "$tag $m"
                continue
            }
            if ($upd -ne 'READ_WRITE') {
                $plan.SkippedDbs.Add("$db ($upd)")
                $m = "[$db] is $upd - skipped"
                $notes.Add($m); Write-Log READ WARN "$tag $m"
                continue
            }
            $scanned++
            $u = @(Invoke-Query $Conn $sqlDbUser @{ '@sid' = $sid })
            if ($u.Count -eq 0) {
                foreach ($s in @(Invoke-Query $Conn $sqlSameName @{ '@n' = $plan.ActualName; '@sid' = $sid })) {
                    $m = "[$db] user [$($s.name)] has SAME NAME but DIFFERENT SID $(Get-Hex $s.sid) - not this login, NOT touched"
                    $notes.Add($m); Write-Log READ WARN "$tag $m"
                }
                continue
            }
            $du = $u[0]; $upid = [int]$du.principal_id
            if ($upid -le 4) {
                if ($upid -eq 1 -and $ownedDbs.ContainsKey($db)) {
                    $m = "[$db] login is the DB owner (dbo) - handled by the database ownership transfer, no DB user to drop"
                    $notes.Add($m); Write-Log READ INFO "$tag $m"
                } else { $blockers.Add("[$db] login maps to special user [$($du.name)] (dbo/guest/sys)") }
                continue
            }

            foreach ($o in @(Invoke-Query $Conn $sqlUserOwns @{ '@p' = $upid })) { $blockers.Add("[$db] user [$($du.name)] $($o.k): $($o.n)") }

            $own = @(Invoke-Query $Conn $sqlUserXfer @{ '@p' = $upid })
            if ($own.Count) {
                $target = $null; $whyNot = $noRadarWhy
                if (-not $noRadarWhy) {
                    $ru = @(Invoke-Query $Conn $sqlDbUser @{ '@sid' = $radar.sid })
                    if ($ru.Count) { $target = [string]$ru[0].name }
                    elseif ($CreateRadarUserIfMissing) {
                        $clashU = @(Invoke-Query $Conn $sqlSameName @{ '@n' = $radarName; '@sid' = $radar.sid })
                        if ($clashU.Count) { $whyNot = "a user named [$radarName] already exists in [$db] with a different SID" }
                        else {
                            $target = $radarName
                            $cu = "IF DATABASE_PRINCIPAL_ID(N'$($radarName.Replace("'", "''"))') IS NULL CREATE USER $(Q $radarName) FOR LOGIN $(Q $radarName);"
                            $xfers.Add((New-Xfer 'DB' $db "[$db] create user [$radarName] (no permissions) to receive ownership" $cu "-- user [$radarName] was created in [$db] by the drop script and is left in place"))
                        }
                    }
                    elseif ($FallbackToDboWhenNoRadarUser) { $target = 'dbo'; $notes.Add("[$db] [$radarName] has no user here - ownership goes to dbo"); Write-Log READ WARN "$tag [$db] [$radarName] has no user here - ownership will go to dbo" }
                    else { $whyNot = "[$radarName] has no user in [$db]" }
                }
                foreach ($x in $own) {
                    $ent  = if (Nz $x.sch) { (Q ([string]$x.sch)) + '.' + (Q ([string]$x.nm)) } else { Q ([string]$x.nm) }
                    $what = "$(([string]$x.cls).ToLower()) $ent"
                    if (-not $target) { $blockers.Add("[$db] user [$($du.name)] owns $what - $whyNot"); continue }
                    $sql = "ALTER AUTHORIZATION ON $($x.cls)::$ent TO $(Q $target);"
                    $rev = "ALTER AUTHORIZATION ON $($x.cls)::$ent TO $(Q ([string]$du.name));"
                    $xfers.Add((New-Xfer 'DB' $db "[$db] $what (was [$($du.name)])" $sql $rev))
                }
            }

            $roles = @(Invoke-Query $Conn $sqlDbRoles @{ '@p' = $upid } | ForEach-Object { [string]$_.name })
            $perms = @(Invoke-Query $Conn $sqlDbPerms @{ '@p' = $upid })
            $dbUsers.Add([pscustomobject]@{ Db = $db; User = [string]$du.name; Schema = (Nz $du.default_schema_name); Roles = $roles; Perms = $perms })
            Write-Log READ INFO ("$tag [{0}] USER FOUND (SID match): [{1}] type={2} default_schema={3} roles=[{4}] explicit_perms={5}" -f `
                $db, $du.name, $du.type_desc, (Nz $du.default_schema_name ''), ($roles -join ', '), $perms.Count)
        } catch { $blockers.Add("[$db] cannot inspect: $($_.Exception.Message)") }
    }
    $Conn.ChangeDatabase('master')

    # ---- rollback file (written in dry run too, so you can review it)
    $safe = ('{0}__{1}' -f $ServerKey, $plan.ActualName) -replace '[\\/:*?"<>|\s]', '_'
    $file = Join-Path $RollbackDir ($safe + '_ROLLBACK.sql')
    [IO.File]::WriteAllText($file, (New-RollbackScript $plan $r $srvRoles $srvPerms $dbUsers), $Utf8)
    $plan.RollbackFile = $file

    foreach ($x in $xfers) { Write-Log READ INFO "$tag OWNERSHIP TRANSFER planned -> [$radarName]: $($x.Desc) | $($x.Sql)" }
    $userText = if ($dbUsers.Count) { ($dbUsers | ForEach-Object { "$($_.Db):$($_.User)" }) -join ', ' } else { '(none - login only)' }
    Write-Log READ INFO "$tag scanned $scanned online DB(s) | DB users to drop: $userText"
    foreach ($b in $blockers) { Write-Log READ BLOCK "$tag BLOCKER: $b" }
    $plan.Status = if ($blockers.Count) { 'BLOCKED' } else { 'READY' }
    Write-Log READ $(if ($plan.Status -eq 'READY') { 'OK' } else { 'BLOCK' }) "$tag RESULT = $($plan.Status) | rollback: $file"
    return $plan
}

# ------------------------------------------------------------------ execution (one server)
function Invoke-DropOnServer([string]$ServerKey, $Plans) {
    Write-Log DROP INFO ('=' * 100)
    Write-Log DROP INFO "SERVER $ServerKey - logins READY: $(@($Plans).Count)"
    $t = Connect-Target $ServerKey
    if (-not $t) {
        foreach ($p in $Plans) { $p.Status = 'SKIPPED_NO_CONNECTION'; Write-Log DROP ERROR "[$ServerKey][$($p.Login)] SKIPPED - could not connect" }
        return
    }
    Write-Log DROP INFO "[$ServerKey] connected via $($t.Endpoint) (@@SERVERNAME=$($t.ServerName))"
    try {
        foreach ($p in $Plans) {
            $tag  = "[$ServerKey][$($p.Login)]"
            $done = New-Object System.Collections.Generic.List[string]
            try {
                $re = Get-Plan $t $ServerKey $p.Login 'RECHECK'
                if ($re.Status -ne 'READY') {
                    $p.Status = 'SKIPPED_RECHECK'; $p.Actions = "re-check status $($re.Status): " + (@($re.Blockers) -join ' | ')
                    Write-Log DROP WARN "$tag SKIPPED - $($p.Actions)"; continue
                }
                if ($re.SidHex -ne $p.SidHex) {
                    $p.Status = 'SKIPPED_SID_CHANGED'; $p.Actions = "SID was $($p.SidHex), now $($re.SidHex) (login recreated?)"
                    Write-Log DROP WARN "$tag SKIPPED - $($p.Actions)"; continue
                }
                $p.RollbackFile = $re.RollbackFile; $p.DbUsers = $re.DbUsers; $p.Transfers = $re.Transfers

                # 1) server-level ownership (database / job / endpoint / server role) -> transfer login
                foreach ($x in $re.Transfers) {
                    if ($x.Scope -ne 'SERVER') { continue }
                    $t.Conn.ChangeDatabase('master')
                    Write-Log DROP INFO "$tag executing: $($x.Sql)"
                    Invoke-NonQuery $t.Conn $x.Sql
                    $done.Add("ownership of $($x.Desc) transferred to [$TransferOwnershipTo]")
                    Write-Log DROP OK "$tag OWNERSHIP TRANSFERRED: $($x.Desc) -> [$TransferOwnershipTo]"
                }

                # 2) per database: db-level ownership -> transfer user, then DROP USER
                foreach ($du in $re.DbUsers) {
                    $t.Conn.ChangeDatabase($du.Db)
                    foreach ($x in $re.Transfers) {
                        if ($x.Scope -ne 'DB' -or $x.Db -ne $du.Db) { continue }
                        Write-Log DROP INFO "$tag [$($du.Db)] executing: $($x.Sql)"
                        Invoke-NonQuery $t.Conn $x.Sql
                        $done.Add("ownership transferred: $($x.Desc)")
                        Write-Log DROP OK "$tag [$($du.Db)] OWNERSHIP TRANSFERRED: $($x.Desc)"
                    }
                    $sql = 'DROP USER ' + (Q $du.User) + ';'
                    Write-Log DROP INFO "$tag [$($du.Db)] executing: $sql"
                    Invoke-NonQuery $t.Conn $sql
                    $left = [int]@(Invoke-Query $t.Conn $sqlUserBySid @{ '@sid' = $re.Sid })[0].c
                    if ($left -ne 0) { throw "user still present in [$($du.Db)] after DROP USER" }
                    $done.Add("dropped user [$($du.User)] in [$($du.Db)]")
                    Write-Log DROP OK "$tag [$($du.Db)] DROPPED USER [$($du.User)] - verified"
                }

                $t.Conn.ChangeDatabase('master')
                $sql = 'DROP LOGIN ' + (Q $re.ActualName) + ';'
                Write-Log DROP INFO "$tag executing: $sql"
                Invoke-NonQuery $t.Conn $sql
                $left = [int]@(Invoke-Query $t.Conn $sqlLoginBySid @{ '@sid' = $re.Sid })[0].c
                if ($left -ne 0) { throw 'login still present after DROP LOGIN' }
                $done.Add("dropped login [$($re.ActualName)]")
                $p.Status = 'DROPPED'; $p.Actions = $done -join '; '
                Write-Log DROP OK "$tag DROPPED LOGIN [$($re.ActualName)] SID=$($re.SidHex) - verified | rollback: $($p.RollbackFile)"
            } catch {
                $p.Status  = if ($done.Count) { 'PARTIAL_ERROR' } else { 'ERROR' }
                $p.Actions = (($done -join '; ') + ' | ERROR: ' + $_.Exception.Message).Trim(' |')
                Write-Log DROP ERROR "$tag $($p.Status): $($p.Actions) | rollback: $($p.RollbackFile)"
                try { $t.Conn.ChangeDatabase('master') } catch { }
            }
        }
    } finally { if ($t.Conn.State -ne 'Closed') { $t.Conn.Close() } }
}

function Export-Summary {
    $out = Join-Path $OutputDir 'Summary.csv'
    $script:Plans | Select-Object Server, ServerName, Endpoint, Login, ActualName, SidHex, Status,
        @{ n = 'DbUsers';  e = { (@($_.DbUsers) | ForEach-Object { "$($_.Db):$($_.User)" }) -join '; ' } },
        @{ n = 'OwnershipTransfers'; e = { (@($_.Transfers) | ForEach-Object { $_.Desc }) -join '; ' } },
        @{ n = 'Blockers'; e = { @($_.Blockers) -join ' | ' } },
        @{ n = 'SkippedDbs'; e = { @($_.SkippedDbs) -join '; ' } },
        @{ n = 'Notes';    e = { @($_.Notes) -join ' | ' } },
        Actions, RollbackFile |
        Export-Csv -Path $out -NoTypeInformation -Encoding UTF8
    $counts = ($script:Plans | Group-Object Status | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join '  '
    Write-Log READ INFO "SUMMARY: $counts"
    Write-Host "Summary : $((Resolve-Path $out).Path)" -ForegroundColor Cyan

    # logins that were ignored / failed, with the reason
    $ignored = New-Object System.Collections.Generic.List[object]
    foreach ($p in $script:Plans) {
        if (@('READY', 'DROPPED', 'NOT_FOUND') -contains $p.Status) { continue }
        $reason = @($p.Blockers) -join ' | '
        if ($p.Actions) { $reason = $p.Actions }
        $ignored.Add([pscustomobject]@{ Server = $p.Server; Login = $p.Login; Status = $p.Status; Reason = $reason })
    }
    if ($ignored.Count) {
        $ignored | Export-Csv -Path (Join-Path $OutputDir 'Ignored.csv') -NoTypeInformation -Encoding UTF8
        Write-Host "`n=================== IGNORED / NOT DROPPED ($($ignored.Count)) ===================" -ForegroundColor Yellow
        $ignored | Format-Table -AutoSize -Wrap | Out-String | Write-Host
    }
}

# ================================================================== MAIN
$mode = if ($Execute) { 'EXECUTE (confirmation required)' } else { 'DRY RUN - nothing will be changed' }
Write-Log READ INFO ('=' * 100)
Write-Log READ INFO "START | Mode: $mode | Run as: $SqlUser | Input: $InputFile | Inventory: $InventoryServer/$InventoryDb | Host: $env:COMPUTERNAME | OS user: $env:USERNAME"

# ---- read input: one login name per line
$loginSet = @{}                       # lower-case name -> name as typed (case-insensitive lookup)
$lineNo = 0; $dupes = 0
foreach ($line in (Get-Content -LiteralPath $InputFile)) {
    $lineNo++
    $lg = $line.Trim()
    if ([string]::IsNullOrWhiteSpace($lg) -or $lg.StartsWith('#')) { continue }
    if ($lg -match '^(login ?name|login|loginname)$') { continue }
    if ($loginSet.ContainsKey($lg)) { $dupes++; continue }
    $loginSet[$lg] = $lg
}
if ($loginSet.Count -eq 0) { throw "No login names found in $InputFile" }
Write-Log READ INFO "Input: $($loginSet.Count) unique login name(s) from $lineNo line(s) ($dupes duplicate(s) removed)"

# ---- load inventory = server list (Active MSSQL only)
try {
    $ic = New-Conn $InventoryServer $InventoryDb -WindowsAuth:$InventoryUseWindowsAuth
    $ic.Open()
    $script:Inventory = @(Invoke-Query $ic @"
SELECT LTRIM(RTRIM(InstanceIP)) AS ip,
       LTRIM(RTRIM(ISNULL(Instance_Port, ''))) AS port,
       LTRIM(RTRIM(ISNULL(Instance_Name, ''))) AS inst
FROM $InventoryTable
WHERE InstanceIP IS NOT NULL
  AND Status = 'Active'
  AND DBMS = 'MSSQL'
"@)
    $ic.Close()
    Write-Log READ OK "Inventory loaded: $($script:Inventory.Count) Active MSSQL row(s)"
} catch {
    Write-Log READ ERROR "Cannot read inventory $InventoryServer/$InventoryDb : $($_.Exception.Message)"
    throw
}

# one entry per instance: IP for a default instance, IP\INSTANCE for a named one (Instance_Name with a backslash)
$servers = New-Object System.Collections.Generic.List[string]
$seenSrv = @{}
foreach ($row in $script:Inventory) {
    $inst = ''
    if ([string]$row.inst -like '*\*') { $inst = (([string]$row.inst) -split '\\')[-1].Trim() }
    $key = if ($inst) { "$($row.ip)\$inst" } else { [string]$row.ip }
    if (-not $seenSrv.ContainsKey($key)) { $seenSrv[$key] = 1; $servers.Add($key) }
}
if ($servers.Count -eq 0) { throw "No Active MSSQL instances found in $InventoryTable" }
Write-Log READ INFO "Servers to scan: $($servers.Count) Active MSSQL instance(s)"

# ---- phase 1: analysis (read only) - loop through every server
$script:Plans = New-Object System.Collections.Generic.List[object]
foreach ($srv in $servers) {
    Write-Log READ INFO ('=' * 100)
    Write-Log READ INFO "SERVER $srv"
    $t = Connect-Target $srv
    if (-not $t) {
        $p = New-Plan $srv '(all listed logins)'; $p.Status = 'CONNECT_FAILED'
        $p.Blockers.Add('could not connect / instance not verified'); $script:Plans.Add($p)
        continue
    }
    try {
        # which of the listed logins exist here? (one query per server, spelling taken from the server)
        $names = @(Invoke-Query $t.Conn $sqlAllLogins | ForEach-Object { [string]$_.name })
        $hits  = @($names | Where-Object { $loginSet.ContainsKey($_.Trim()) } | Sort-Object)
        Write-Log READ INFO "[$srv] $($names.Count) principal(s) on server, $($hits.Count) match the drop list$(if ($hits.Count) { ': ' + ($hits -join ', ') })"
        foreach ($ln in $hits) {
            Write-Log READ INFO ('-' * 60)
            try { $p = Get-Plan $t $srv $ln 'ANALYSIS' }
            catch {
                $p = New-Plan $srv $ln $t.ServerName $t.Endpoint
                $p.Status = 'ERROR'; $p.Blockers.Add($_.Exception.Message)
                Write-Log READ ERROR "[$srv][$ln] analysis failed: $($_.Exception.Message)"
            }
            $script:Plans.Add($p)
        }
    } catch {
        $p = New-Plan $srv '(all listed logins)' $t.ServerName $t.Endpoint
        $p.Status = 'ERROR'; $p.Blockers.Add($_.Exception.Message)
        $script:Plans.Add($p)
        Write-Log READ ERROR "[$srv] could not list logins: $($_.Exception.Message)"
    } finally { if ($t.Conn.State -ne 'Closed') { $t.Conn.Close() } }
}

Write-Host "`n=================== PLAN ===================" -ForegroundColor Cyan
$script:Plans | Select-Object Server, Login, Status,
    @{ n = 'DB users to drop'; e = { (@($_.DbUsers) | ForEach-Object { "$($_.Db):$($_.User)" }) -join ', ' } },
    @{ n = "Ownership -> $TransferOwnershipTo"; e = { (@($_.Transfers) | ForEach-Object { $_.Desc }) -join ' | ' } },
    @{ n = 'Blockers'; e = { @($_.Blockers) -join ' | ' } } |
    Format-Table -AutoSize -Wrap

$ready = @($script:Plans | Where-Object { $_.Status -eq 'READY' })

if (-not $Execute) {
    Export-Summary
    Write-Log READ OK "DRY RUN complete - nothing was changed. READY=$($ready.Count). Review logs + Rollback folder, then re-run with -Execute."
    return
}
if ($ready.Count -eq 0) { Export-Summary; Write-Log READ WARN 'Nothing is READY to drop. Exiting.'; return }

Write-Host "`n$($ready.Count) login(s) will be dropped (with their DB users) on these servers:" -ForegroundColor Yellow
$ready | Group-Object Server | ForEach-Object { Write-Host ("  {0,-28} {1}" -f $_.Name, (($_.Group | ForEach-Object { $_.Login }) -join ', ')) -ForegroundColor Yellow }
# list the ownership transfers (plain loops - no Where-Object, Windows PowerShell 5.1 chokes on it here)
$xLines = New-Object System.Collections.Generic.List[string]
foreach ($w in $ready) {
    foreach ($x in $w.Transfers) { $xLines.Add(("  {0,-28} {1,-20} {2}" -f $w.Server, $w.Login, $x.Desc)) }
}
if ($xLines.Count -gt 0) {
    Write-Host "`nOwnership will FIRST be transferred to [$TransferOwnershipTo]:" -ForegroundColor Yellow
    foreach ($xl in $xLines) { Write-Host $xl -ForegroundColor Yellow }
}
$ans = Read-Host "`nType DROP (capital letters) to continue"
if ($ans -cne 'DROP') {
    Write-Log DROP WARN "Confirmation not given ('$ans') - aborted, nothing changed."
    Export-Summary; return
}
Write-Log DROP INFO "Confirmation received by OS user $env:USERNAME on $env:COMPUTERNAME - starting drop of $($ready.Count) login(s)"

# ---- phase 2: execute
foreach ($g in @($ready | Group-Object Server)) { Invoke-DropOnServer $g.Name $g.Group }

Export-Summary
Write-Log DROP OK "Done. Logs + rollback scripts are in $((Resolve-Path $OutputDir).Path)"
