# SOC Investigation Report: RDP Compromise Incident

 **Report ID**  INC-2025-09-16-001
 
 **Analyst**  Danielle Morris 
 
 **Date**  October 6, 2025 
 
 **Incident Date**  September 16, 2025 

---

## 1. Findings

### Key Indicators of Compromise (IOCs):

* **Attack Source IP:** `159.26.106.84`
* **Compromised Account:** `slflare`
* **Malicious File:** `msupdate.exe`
* **Persistence Mechanism:** Scheduled Task named `MicrosoftUpdateSync`
* **C2 Server:** `185.92.220.87`
* **Exfiltration Destination:** `185.92.220.87:8081`
* **Data Staging File:** `backup_sync.zip`

### KQL Queries Used: 

#### **Queries 1 and 2 - Initial Access Detection: (Brute Force/Password Spray)**

```kql
DeviceLogon Events
| where DeviceName contains "flare"
| where ActionType == "LogonFailed" and isnotempty(RemoteIP)
| summarize FailedAttempts = count() by RemoteIP, DeviceName
| sort by FailedAttempts desc
```

```kql
DeviceLogonEvents
| where DeviceName contains "flare"
| where ActionType == "LogonSuccess" and isnotempty(RemoteIP)
| where DeviceId == "401039d292f73a34a435e685c7090049cb7ce6d5"
| sort by Timestamp asc
| project Timestamp, DeviceName, RemoteIP, RemoteDeviceName, ActionType, DeviceId
| limit 5

```

**Results:** Identified multiple failed logon attempts originating from several high-confidence malicious IPs, followed by a successful RDP login from **159.26.106.84** using the `slflare` account.

**Attachments:**

*Initial Access Detection Results*

<img width="494" height="310" alt="image" src="https://github.com/user-attachments/assets/d351bcf5-ba9b-4892-b909-2a527c2fe203" />

---

*Successful Logon Event*

<img width="623" height="124" alt="image" src="https://github.com/user-attachments/assets/769a8999-f929-4932-99db-984c5d4f1c5e" />

---

#### **Queries 3 and 4 - Malicious Execution: (Binary Execution & Reconnaissance)**

```kql
DeviceProcessEvents
| where AccountName == 'slflare'
| where FileName in ('curl.exe', 'net.exe', 'net1.exe', 'sc.exe', ‘cmd.exe’, 'powershell.exe', 'rdpclip.exe')
| sort by Timestamp asc
| project Timestamp, FileName, AccountName, ProcessCommandLine
```

```kql
DeviceProcessEvents
| where AccountName == 'slflare'
| where ProcessCommandLine contains "powershell"
| project Timestamp, DeviceName, FileName, ProcessCommandLine
| sort by Timestamp asc

```

**Results:** Post-compromise, the attacker ran numerous reconnaissance commands (`systeminfo`, `whoami`, `ipconfig`) via `cmd.exe`. They then executed the malicious binary **`msupdate.exe`** from an unusual public directory.

**Attachments:**

*Malicious Binary Execution*

<img width="624" height="184" alt="image" src="https://github.com/user-attachments/assets/a3f3a82a-e88b-40ff-ac2e-7de566125897" />

---
*Reconnaissance Commands*

<img width="623" height="176" alt="image" src="https://github.com/user-attachments/assets/a1c36c5f-985a-42b6-9942-2caf265f6dd8" />

---

#### **Query 5 - Persistence Detection: (Scheduled Task Creation)**

```kql
Device Events
| where DeviceName contains "flare"
| where ActionType == "ScheduledTaskCreated"
| sort by Timestamp desc
| project Timestamp, DeviceName, ActionType, AccountName, Additional Fields
```

**Results:** The attacker created a scheduled task named **`MicrosoftUpdateSync`** configured to run a malicious PowerShell script (`mscloudsync.ps1`) for persistence across reboots.

**Attachments:**

*Scheduled Task Creation Event*

<img width="1159" height="132" alt="image" src="https://github.com/user-attachments/assets/114d7905-8262-47ea-b17a-35cfee06dd24" />

---
<img width="1264" height="222" alt="image" src="https://github.com/user-attachments/assets/98495b8d-ff92-43b1-a37c-e69a5481c65e" />

---

#### **Query 6 - Defense Evasion: (Windows Defender Exclusion)**

```kql
Device RegistryEvents
| where DeviceName contains "flare"
| where ActionType == "RegistryValueSet"
| where RegistryKey has_any ( "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths", "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Exclusions\\Paths" )
| sort by Timestamp desc
| project Timestamp, DeviceName, Initiating ProcessFileName, Initiating ProcessCommandLine, RegistryKey, RegistryValueName, RegistryValueData
```

**Results:** The attacker immediately modified Windows Defender settings to exclude the folder **`C:\Windows\Temp`** from scans, demonstrating the **Impair Defenses** technique (MITRE T1562.001).

**Attachments:**

*Defender Registry Event*

<img width="605" height="187" alt="image" src="https://github.com/user-attachments/assets/d33d470c-1402-4301-9b0c-6a1cc1f035fe" />

---

#### **Query 7 - Data Exfiltration: (Network Communication)**

```kql
DeviceProcessEvents
| where DeviceName contains "flare"
| where FileName =~ "powershell.exe"
| where ProcessCommandLine contains "Invoke-WebRequest"
| project Timestamp, ProcessCommandLine, InitiatingProcessFileName
| sort by Timestamp asc
```
**Results:** Identified a PowerShell command using `Invoke-WebRequest` to upload the staged archive **`backup_sync.zip`** to the exfiltration server `http://185.92.220.87:8081/api/upload`.

**Attachments:**

*Exfiltration Command Line*
<img width="1249" height="132" alt="image" src="https://github.com/user-attachments/assets/e4851901-0e42-4e63-a15b-8e603f7616fd" />

---

## 2. Investigation Summary 

### What Happened:
The compromise began with an RDP password-spraying or brute-force attack against the device `slflarewinsysmo`. After a series of failed logins, the attacker successfully accessed the system using the valid credentials for the `slflare` account from the IP **159.26.106.84**. Once inside, the attacker conducted reconnaissance, executed a malicious binary named **`msupdate.exe`**, established persistence via a Scheduled Task named **`MicrosoftUpdateSync`**, and disabled defenses by creating a Defender exclusion for **`C:\Windows\Temp`**. Finally, the attacker staged and exfiltrated a zipped file (`backup_sync.zip`) to the remote server **185.92.220.87:8081**.

### Attack Timeline:

| Event | Timestamp (UTC) |
| :--- | :--- |
| **Started** (First Successful Login) | 2025-09-16T18:40:57.3785102Z |
| **Last Observed Activity** (Attacker Cleanup) | 2025-09-20T23:54:21.4939403Z |
| **Duration** | Approximately 4 days, 5 hours. |
| **Impact Level** | **High** (Successful account compromise, data exfiltration, and persistence established) |

---

## 3. Who, What, When, Where, Why, How 

### Who

| Question | Detail |
| :--- | :--- |
| **Attacker** | **159.26.106.84** (Initial Access IP) and **185.92.220.87** (C2/Exfil Server) |
| **Victim Account** | **slflare** |
| **Affected System** | **slflarewinsysmo** (Hostname), **10.0.0.15** (Local Endpoint IP) |

### What

| Question | Detail |
| :--- | :--- |
| **Attack Type** | **RDP Compromise** (Password Spray/Brute Force) |
| **Malicious Activities** | Initial Access, Credential Access (Successful Logon), Reconnaissance, Defense Evasion, Persistence, Data Collection, and Exfiltration |

### When

| Question | Detail |
| :--- | :--- |
| **First Malicious Activity** | **2025-09-16T18:35:09Z** (First RDP Failed Logon attempt from malicious IP) |
| **Last Observed Activity** | **2025-09-20T23:54:21Z** (Attacker deletes persistence service) |
| **Is it still active?** | **No** (Last activity observed was the attacker covering tracks) |

### Where

| Question | Detail |
| :--- | :--- |
| **Affected Directories/Files** | **`C:\Users\Public`** (msupdate.exe execution path), **`C:\ProgramData\Microsoft\Windows\Update`** (persistence script path), **`C:\Windows\Temp`** (Defender exclusion path) |

### How

| Question | Detail |
| :--- | :--- |
| **Initial Access Method** | **RDP Brute Force/Password Spray** (MITRE T1110.001) |
| **Tools/Techniques Used** | `cmd.exe`, `powershell.exe`, `net.exe`, `sc.exe`, `curl.exe`, Scheduled Task Creation (MITRE T1053.005), Impair Defenses (MITRE T1562.001) |
| **Persistence Method** | **Scheduled Task** (`MicrosoftUpdateSync`) |
| **Data Collection Method** | **Data Staging** (`backup_sync.zip` file creation) |
| **Communication Method** | **HTTP/S Outbound** (for C2 and data exfiltration via `Invoke-WebRequest`) |
---
## 4. Recommendations

### Immediate Actions Needed:

1.  **Isolate Affected System:** Immediately quarantine the device **`slflarewinsysmo`** to prevent further spread or communication.
2.  **Reset Compromised Credentials:** Force a password reset for the **`slflare`** user account and implement Multi-Factor Authentication (MFA).
3.  **Remediate Persistence:** Delete the scheduled task **`\MicrosoftUpdateSync`** and remove the malicious files **`msupdate.exe`** and **`mscloudsync.ps1`**.

### Short-term Improvements (1-30 days):

1.  **Block IOCs:** Implement blocks on all observed external IOCs at the firewall/perimeter: **159.26.106.84** and **185.92.220.87:8081**.
2.  **Remove Defense Exclusion:** Remove the Defender exclusion for **`C:\Windows\Temp`** immediately.
3.  **Harden RDP:** Ensure all RDP access is restricted to a VPN/Bastion Host and is not publicly exposed.

### Long-term Security Enhancements:

1.  **Review Brute Force Thresholds:** Implement strict lockout policies and monitor for low-and-slow RDP brute-force attempts.
2.  **Application Whitelisting:** Implement an application control policy to prevent the execution of files like `msupdate.exe` from user-writable directories (e.g., Public, Temp).
3.  **User Behavioral Analytics:** Deploy monitoring to detect unusual command execution (`systeminfo`, `netstat`, etc.) following a successful login, as this is a strong indicator of post-exploitation reconnaissance.

### Detection Improvements:

#### Monitoring Gaps Identified:

* Lack of alert on the critical sequence: **Multiple Failed Logins** followed immediately by a **Successful RDP Login from a new external IP**.
* Missing alert for creation of scheduled tasks using suspicious, non-standard Windows paths (e.g., user-writable folders).
* No high-fidelity alert for the modification of **Windows Defender exclusion keys** in the registry.

#### Recommended Alerts:

* **High-Priority Alert:** Monitor for `RegistryValueSet` events specifically targeting the key path related to **Windows Defender Exclusion Paths**.
* **Medium-Priority Alert:** Alert on `ScheduledTaskCreated` where the command line contains common scripting extensions (`.ps1`, `.vbs`) and is executed from a user-writable path (`\Users\Public`, `\AppData`).
* **Medium-Priority Alert:** Alert on the first-time execution of reconnaissance commands (`whoami`, `systeminfo`, `ipconfig`, `netstat`) within 5 minutes of a successful remote logon by a standard user.

#### Query Improvements:

* Refine **Query 1** to include `RemoteIP` geo-location information to score the risk associated with RDP logons.
* Refine **Query 7** to monitor `DeviceNetworkEvents` for outbound connections to rare IP/Port combinations, especially on non-standard ports (like **8081**), following the creation of a large archive file.

---

**Report Status:** Complete

**Next Review:** 2025-11-06 (30 days from now)

**Distribution:** Cyber Range
