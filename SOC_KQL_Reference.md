# SOC KQL Query Reference

Useful Kusto queries for operating the Microsoft Native SOC. Run these in
**Microsoft Sentinel → Logs** or **Log Analytics workspaces → `Sentinel-LAW` → Logs**.

> Note: run KQL in the **Log Analytics / Sentinel Logs** blade, not Defender
> Advanced Hunting. Advanced Hunting only resolves workspace tables once the
> SIEM-Workspaces link is fully active, and some workspace tables (`Perf`,
> `Heartbeat`, raw `Syslog`) are most reliably queried in the Logs blade.

---

## 1. Health & ingestion (run these first, daily)

### What's actually flowing right now (every table, last hour)
```kql
union withsource=T *
| where TimeGenerated > ago(1h)
| summarize Rows=count() by T
| sort by Rows desc
```

### Ingestion volume by table (cost signal, last 24h)
```kql
Usage
| where TimeGenerated > ago(24h)
| summarize GB=round(sum(Quantity)/1000, 3) by DataType
| sort by GB desc
```

### Collector agent heartbeat (is AMA alive?)
```kql
Heartbeat
| where TimeGenerated > ago(1h)
| summarize LastSeen=max(TimeGenerated) by Computer, Version
```

### Connector freshness — last time each key table received data
```kql
union isfuzzy=true
  (SigninLogs | summarize Last=max(TimeGenerated) | extend Tbl="SigninLogs"),
  (OfficeActivity | summarize Last=max(TimeGenerated) | extend Tbl="OfficeActivity"),
  (DeviceInfo | summarize Last=max(TimeGenerated) | extend Tbl="DeviceInfo"),
  (AzureActivity | summarize Last=max(TimeGenerated) | extend Tbl="AzureActivity"),
  (Syslog | summarize Last=max(TimeGenerated) | extend Tbl="Syslog"),
  (SecurityAlert | summarize Last=max(TimeGenerated) | extend Tbl="SecurityAlert")
| project Tbl, Last
| sort by Last asc
```

---

## 2. Network / Syslog (Track B — Meraki / Cisco / Versa)

### New devices forwarding syslog (anything that ISN'T the collector itself)
```kql
Syslog
| where TimeGenerated > ago(30m)
| where Computer != "SOH-LogCollector-VM0"
| summarize count() by HostName, Computer, Facility
| sort by count_ desc
```

### Confirm what source IP the collector actually sees (NAT check)
```kql
Syslog
| where TimeGenerated > ago(1h)
| where Computer != "SOH-LogCollector-VM0"
| summarize count() by HostName
| sort by count_ desc
```

### Syslog volume by facility & severity (DCR scope / cost tuning)
```kql
Syslog
| where TimeGenerated > ago(24h)
| summarize count() by Facility, SeverityLevel
| sort by count_ desc
```

### Firewall / VPN / admin events of interest (tune ProcessName as data arrives)
```kql
Syslog
| where TimeGenerated > ago(24h)
| where SyslogMessage has_any ("vpn", "login", "admin", "config", "denied", "blocked")
| project TimeGenerated, HostName, Facility, SeverityLevel, SyslogMessage
| sort by TimeGenerated desc
```

---

## 3. Identity (Entra ID — highest-value for this environment)

### Failed sign-ins grouped by reason (password spray / lockout signal)
```kql
SigninLogs
| where TimeGenerated > ago(24h)
| where ResultType != 0
| summarize Failures=count() by ResultType, ResultDescription, UserPrincipalName
| sort by Failures desc
```

### Possible password spray — many users, same source IP, all failing
```kql
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType != 0
| summarize Users=dcount(UserPrincipalName), Attempts=count() by IPAddress
| where Users >= 5
| sort by Users desc
```

### Sign-ins from unexpected countries
```kql
SigninLogs
| where TimeGenerated > ago(24h)
| where ResultType == 0
| summarize count() by Country=tostring(LocationDetails.countryOrRegion), UserPrincipalName
| sort by count_ desc
```

### Successful sign-in right after repeated failures (brute-force success)
```kql
SigninLogs
| where TimeGenerated > ago(24h)
| summarize Fails=countif(ResultType != 0), Success=countif(ResultType == 0) by UserPrincipalName, IPAddress
| where Fails >= 5 and Success >= 1
| sort by Fails desc
```

### Privileged / directory changes (Audit log)
```kql
AuditLogs
| where TimeGenerated > ago(24h)
| where OperationName has_any ("Add member to role", "Update application", "Consent", "Add app role assignment")
| project TimeGenerated, OperationName, InitiatedBy, TargetResources
| sort by TimeGenerated desc
```

---

## 4. Endpoint (Defender for Endpoint device tables)

### Devices reporting in (inventory sanity check)
```kql
DeviceInfo
| where TimeGenerated > ago(24h)
| summarize arg_max(TimeGenerated, OSPlatform, PublicIP) by DeviceName
| sort by DeviceName asc
```

### Outbound network connections to rare destinations
```kql
DeviceNetworkEvents
| where TimeGenerated > ago(24h)
| where RemoteUrl != ""
| summarize Devices=dcount(DeviceName), Hits=count() by RemoteUrl
| where Devices <= 2
| sort by Hits desc
```

### Suspicious process launches (tune as needed)
```kql
DeviceProcessEvents
| where TimeGenerated > ago(24h)
| where FileName in~ ("powershell.exe","cmd.exe","wscript.exe","mshta.exe","rundll32.exe")
| where ProcessCommandLine has_any ("-enc","-w hidden","downloadstring","bypass")
| project TimeGenerated, DeviceName, FileName, ProcessCommandLine, AccountName
| sort by TimeGenerated desc
```

---

## 5. Microsoft 365 (collaboration layer)

### New inbox forwarding rules (classic BEC indicator)
```kql
OfficeActivity
| where TimeGenerated > ago(24h)
| where Operation in~ ("New-InboxRule","Set-InboxRule","Set-Mailbox")
| project TimeGenerated, UserId, Operation, Parameters
| sort by TimeGenerated desc
```

### Mass file access / download (SharePoint / OneDrive)
```kql
OfficeActivity
| where TimeGenerated > ago(24h)
| where OfficeWorkload in ("SharePoint","OneDrive")
| where Operation in~ ("FileDownloaded","FileAccessed")
| summarize Files=count() by UserId, ClientIP
| where Files > 200
| sort by Files desc
```

---

## 6. Incidents & alerts (triage)

### Open incidents by severity
```kql
SecurityIncident
| where TimeGenerated > ago(7d)
| summarize arg_max(TimeGenerated, Status, Severity, Title) by IncidentNumber
| where Status != "Closed"
| sort by Severity asc
```

### Alerts by product (which connector is generating detections)
```kql
SecurityAlert
| where TimeGenerated > ago(7d)
| summarize count() by ProductName, AlertSeverity
| sort by count_ desc
```

---

## Saving these

In the Logs editor, click **Save → Save as query** to store any of these as a
named query (scope: workspace) so the whole team can reuse them. Consider a
shared "SOC" query pack for the daily-review set in Section 1.
