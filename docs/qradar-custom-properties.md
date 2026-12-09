# QRadar custom properties used in these hunts

AQL can only filter on a field once QRadar has parsed it into a property. Default properties such as `username`, `sourceip`, `destinationip`, `starttime`, `qid`, `logsourceid`, `category`, `sourcebytes` and `destinationbytes` exist everywhere. The properties in double quotes below are **custom event properties**. Their names come from your DSMs and content extensions (for example IBM's Microsoft Windows and Sysmon content packs), so **they can differ in your deployment**.

Before running a hunt, check *Admin → Custom Event Properties* and either:

- rename the property in the query to match yours, or
- create the property with a regex on the Windows payload (the "Source field" column below gives the Windows event field to extract).

| Property used in queries | Holds | Source field (Windows / Sysmon) | Used by |
| --- | --- | --- | --- |
| `"EventID"` | Windows event ID | `EventID` | most hunts |
| `"Process Name"` | Image of the new or accessing process | 4688 `NewProcessName` / Sysmon `Image` | TH-001 to 004, 006, 009, 013, 021 |
| `"Process CommandLine"` | Full command line | 4688 `CommandLine` / Sysmon `CommandLine` | TH-001 to 004, 006, 009, 013, 016, 017, 021 |
| `"Parent Process Name"` | Parent image | 4688 `ParentProcessName` / Sysmon `ParentImage` | TH-001, TH-002 |
| `"Target Process Name"` | Process being accessed | Sysmon 10 `TargetImage` | TH-009 |
| `"Granted Access"` | Access mask requested | Sysmon 10 `GrantedAccess` | TH-009 |
| `"Registry Key"` | Registry path written | Sysmon 13 `TargetObject` | TH-007 |
| `"Registry Value Data"` | Data written | Sysmon 13 `Details` | TH-007 |
| `"Service Name"` | Service or SPN name | 7045 / 4697 `ServiceName`, 4769 `ServiceName` | TH-005, TH-011, TH-014 |
| `"Service File Name"` | Service binary path | 7045 `ImagePath` / 4697 `ServiceFileName` | TH-005, TH-014 |
| `"Task Name"` | Scheduled task name | 4698 `TaskName` | TH-006 |
| `"Group Name"` | Security group changed | 4728 / 4732 / 4756 `TargetUserName` | TH-008 |
| `"Member Name"` | Account added | 4728 / 4732 / 4756 `MemberName` | TH-008 |
| `"Ticket Encryption Type"` | Kerberos ticket encryption | 4769 `TicketEncryptionType` | TH-011 |
| `"Logon Type"` | Windows logon type | 4624 `LogonType` | TH-015 |
| `"DNS Query"` | Queried name | DNS server logs / Sysmon 22 `QueryName` | TH-019 |

## Prerequisites in Windows logging

- **Process creation with command line:** enable *Audit Process Creation* and *Include command line in process creation events* (GPO), or deploy Sysmon.
- **Sysmon:** events 1, 10, 13 and 22 are used here. A well-maintained Sysmon config (for example SwiftOnSecurity's or Olaf Hartong's sysmon-modular) keeps the volume manageable.
- **Domain controllers:** forward Security events 4624, 4625, 4728, 4732, 4756, 4769 and 4771.

## Payload fallback

If a property doesn't exist yet, you can still hunt against the raw payload. This is slower, so keep the time window short:

```sql
SELECT DATEFORMAT(starttime, 'yyyy-MM-dd HH:mm:ss') AS event_time, LOGSOURCENAME(logsourceid), UTF8(payload)
FROM events
WHERE "EventID" = '4688' AND UTF8(payload) ILIKE '%-EncodedCommand%'
LAST 2 HOURS
```
