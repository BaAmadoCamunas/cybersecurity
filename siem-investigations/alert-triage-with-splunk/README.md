# Alert Triage With Splunk

# 1. Scenario Overview

This investigation documents the analysis of three security alerts using Splunk in a simulated Security Operations Centre (SOC) environment.

The objective was to investigate suspicious activity across Linux and Windows systems, as well as a vulnerable web server, identify indicators of compromise (IOCs), reconstruct relevant attack activity and determine whether each alert represented a genuine security incident.

The investigation covered three scenarios:

1. **Initial Access Alert:** Linux brute-force activity, successful authentication, privilege escalation and account creation.
2. **Persistence Alert:** suspicious Windows scheduled task creation, process investigation, group enumeration and source workstation identification.
3. **Web Shell Alert:** web server reconnaissance, brute-force activity against WordPress and subsequent interaction with a suspected web shell.

All investigations were conducted using Splunk and the log data provided by the TryHackMe lab.

---

# 2. Objectives

- Investigate and validate security alerts using SIEM data.
- Identify suspicious authentication patterns and brute-force activity.
- Investigate privilege escalation and persistence mechanisms.
- Analyse Windows process creation and scheduled task events.
- Identify suspicious web requests and potential web shell activity.
- Extract and correlate relevant IOCs.
- Classify alerts and determine appropriate escalation actions.
- Develop evidence-based incident findings and mitigation recommendations.

---

# 3. Evidence Analysis

## 3.1. Scenario 1: Initial Access Alert

### 3.1.1. Alert Details

| Field | Value |
|---|---|
| Alert Name | Brute Force Activity Detection |
| Alert Time | 17/09/2025 09:00:21 AM |
| Target Host | `tryhackme-2404` |
| Source IP | `10.10.242.248` |
| Index | `linux-alert` |
| Sourcetype | `linux_secure` |
| Classification | True Positive |

---

### 3.1.2. Initial Assessment

The alert indicated possible brute-force activity against a Linux host.

The source IP address, `10.10.242.248`, belongs to a private IP address range. This means the activity originated from an address within a private network context, although the available logs alone do not establish whether the source was an internal compromised system or another type of network asset.

The investigation initially focused on authentication events to identify failed login attempts, affected accounts and any successful authentication.

---

### 3.1.3. Authentication Analysis

The initial search examined authentication events associated with the suspicious source IP.

    index="linux-alert" sourcetype="linux_secure" 10.10.242.248

The search results contained numerous failed authentication attempts involving several usernames. Further analysis grouped the events by username to identify accounts receiving unusually high numbers of authentication attempts. The account `john.smith` stood out, with a significantly higher number of attempts than the other accounts.

---

#### 3.1.3.1. Brute-Force Activity

A more focused search was performed to examine authentication failures associated with `john.smith`.

    index="linux-alert" sourcetype="linux_secure" 10.10.242.248
    | rex field=_raw "^\d{4}-\d{2}-\d{2}T[^\s]+\s+(?<log_hostname>\S+)"
    | rex field=_raw "sshd\\[\d+\\]\:\s\*(?<action>Failed)\s+\S+\s+for(?: invalid user)? (?<username>\S+) from (?<src_ip>\d{1,3}(?:\\.\d{1,3}){3})"
    | eval process="sshd"
    | stats count values(src_ip) as src_ip values(log_hostname) as hostname values(process) as process by username

The investigation identified:

- **Target account:** `john.smith`
- **Failed login attempts:** 500
- **Source IP:** `10.10.242.248`
- **Authentication service:** SSH (`sshd`)

![Brute-force attempts](images/alert-triage-brute-force-attempts.png)

---

#### 3.1.3.2. Attack Duration

The earliest and latest authentication events associated with `john.smith` were compared to establish the duration of the activity.

    index="linux-alert" sourcetype="linux_secure" 10.10.242.248 "john.smith"
    | rex field=_raw "^\d{4}-\d{2}-\d{2}T[^\s]+\s+(?<log_hostname>\S+)"
    | rex field=_raw "sshd\\[\d+\\]\:\s\*(?<action>Failed)\s+\S+\s+for(?: invalid user)? (?<username>\S+) from (?<src_ip>\d{1,3}(?:\\.\d{1,3}){3})"
    | search username="john.smith"
    | eval process="sshd"
    | stats count earliest(_time) as inicio latest(_time) as fin values(src_ip) as src_ip values(log_hostname) as hostname values(process) as process by username
    | eval duracion_minutos = round((fin - inicio) / 60, 2)
    | eval inicio = strftime(inicio, "%Y-%m-%d %H:%M:%S"), fin = strftime(fin, "%Y-%m-%d %H:%M:%S")

The observed brute-force activity lasted approximately **5 minutes**.

![Brute-force duration](images/alert-triage-brute-force-duration.png)

--

### 3.1.4. Privilege Escalation Investigation

After identifying the authentication activity, the investigation examined events associated with `john.smith` that could indicate privilege escalation.

    index="linux-alert" sourcetype="linux_secure" "john.smith" ("sudo" OR "su:" OR "session opened")
    | table _time host _raw
    | sort _time

The logs revealed activity associated with the `root` account, indicating that the attacker was able to obtain elevated privileges.

The available evidence establishes the presence of activity involving `root`, although the precise privilege escalation mechanism cannot be determined from the recorded findings alone.

![Privilege escalation](images/alert-triage-privilege-escalation.png)

---

### 3.1.5. Persistence Investigation

The investigation then focused on identifying whether a new local account had been created to maintain access to the compromised system.

    index="linux-alert" sourcetype="linux_secure" ("useradd" OR "adduser" OR "new user")
    | table _time host _raw
    | sort _time

The results identified a newly created account:

- **Account:** `system-utm`

The account creation is consistent with a potential persistence mechanism, allowing continued access independently of the original compromised account.

![Persistence account](images/alert-triage-persistence-user.png)

--- 

### 3.1.6. Scenario Findings

The investigation established the following sequence of activity:

1. A source at `10.10.242.248` generated a high volume of SSH authentication failures.
2. A total of 500 failed login attempts were associated with `john.smith`.
3. The brute-force activity lasted approximately five minutes.
4. Authentication activity was also observed involving the `john.smith` account, indicating that access was obtained.
5. Subsequent logs showed activity involving the `root` account.
6. A new local account named `system-utm` was created, indicating potential persistence.

**Assessment:** True Positive.

The combination of extensive authentication failures, successful access, activity involving elevated privileges and creation of a new account strongly indicates a security compromise.

**Escalation:** The alert should be escalated to an L2 SOC analyst and the Incident Response team for further investigation and containment.

---

## 3.2. Scenario 2: Persistence Alert

### 3.2.1. Alert Details

| Field | Value |
|---|---|
| Alert Name | Potential Task Scheduler Persistence Identified |
| Alert Time | 30/08/2025 10:06:07 AM |
| Host | `WIN-H015` |
| User | `oliver.thompson` |
| Task Name | `AssessmentTaskOne` |
| Index | `win-alert` |
| Classification | True Positive |

---

### 3.2.2. Initial Assessment

The alert indicated that a potentially suspicious scheduled task had been created on a Windows system. Before examining the SIEM data, the host and user context were considered. The hostname `WIN-H015` suggested that the affected system was a Windows workstation rather than a dedicated server.

The identity information provided by the lab identified `oliver.thompson` as a System Engineer. Although scheduled task creation can be legitimate administrative activity, the task's behaviour needed to be examined to determine whether it was consistent with the user's expected responsibilities.

---

### 3.2.3. Scheduled Task Creation Analysis

Windows Security Event ID `4698` records scheduled task creation. The initial search identified events associated with the task name `AssessmentTaskOne`.

    index="win-alert" EventCode=4698 AssessmentTaskOne
    | table _time EventCode user_name host Task_Name Message

The search returned a single event associated with the suspicious task. The event's `Message` field was examined to identify the task's trigger configuration, execution command and security principal.

---

#### 3.2.3.1. Task Configuration and Execution

The task configuration revealed several suspicious characteristics:

- The task was configured to execute daily at the same time.
- The task was created on a user workstation.
- The execution involved `certutil` to download a remote executable.
- The downloaded file was saved in the Temp directory under the name `DataCollector.exe`.
- The original remote filename was `rv.exe`.
- A PowerShell `Start-Process` command was used to launch the downloaded executable.
- The activity was configured to run under the `oliver.thompson` account.

The use of `certutil` to retrieve an executable, followed by its execution through PowerShell, is highly suspicious in this context. The recurring schedule also indicates an attempt to maintain execution over time.

---

#### 3.2.3.2. Task Creation Process Investigation

The next step was to identify the process responsible for creating the malicious scheduled task. Windows process creation events were examined using Event ID `1`.

    index="win-alert" EventCode=1 *AssessmentTaskOne*
    | table _time ComputerName CommandLine ProcessId ParentProcessId ParentImage ParentName

The investigation identified:

- **Process ID:** `5816`
- **Parent process:** `cmd.exe`

The parent process information provides additional context about how the task creation command was initiated.

![Task creation process](images/alert-triage-task-creation-process.png)

---

### 3.2.4. Discovery Activity

The investigation then examined Windows Security Event ID `4799`, which records enumeration of a security-enabled local group.

    index="win-alert" EventCode=4799 user_name="oliver.thompson"
    | table _time ComputerName user_name Group_Name

The results showed that the attacker enumerated the local group:

- **Group:** `Administrators`

This activity is consistent with discovery of local privileges and group membership information.

![Administrators group enumeration](images/alert-triage-admin-group-enumeration.png)

---

### 3.2.5. Source Workstation Identification

To identify the workstation from which the threat actor accessed `WIN-H015`, Windows authentication events were examined. The investigation focused on Event IDs `4624` and `4625`, representing successful and failed logon events respectively.

    index="win-alert" ComputerName=WIN-H015 EventCode=4624 OR EventCode=4625
    | table _time ComputerName Account_Name Logon_Type Source_Network_Address Workstation_Name

The investigation identified the originating workstation as:

- **Source workstation:** `DEV-QA-SERVER`

This provides an additional lead for investigating the origin of the compromise and possible lateral movement.

![Source workstation](images/alert-triage-source-workstation.png)

---

### 3.2.6. Scenario Findings

The investigation established the following:

1. A scheduled task named `AssessmentTaskOne` was created on `WIN-H015`.
2. The task was associated with the `oliver.thompson` account.
3. The task was configured to execute repeatedly.
4. The task used `certutil` to download `rv.exe` from the `tryhotme` domain.
5. The downloaded executable was saved as `DataCollector.exe` in the Temp directory.
6. PowerShell `Start-Process` was used to launch the executable.
7. The process responsible for task creation had PID `5816`, with `cmd.exe` identified as its parent.
8. The attacker enumerated the local `Administrators` group.
9. Authentication logs identified `DEV-QA-SERVER` as the source workstation.

The combination of recurring scheduled execution, remote executable retrieval and subsequent process launch is consistent with an attempt to establish persistence on the compromised workstation. The source workstation and the compromised user account should be investigated further to determine the initial access vector.

**Assessment:** True Positive.

**Escalation:** The alert should be escalated to an L2 SOC analyst and the Incident Response team.

---

## 3.3. Scenario 3: Web Shell Alert

### 3.3.1. Alert Details

| Field | Value |
|---|---|
| Alert Name | Potential Web Shell Upload Detected |
| Alert Time | 14/09/2025 09:31:51 AM |
| Resource | `http://web.trywinme.thm` |
| Suspicious IP | `171.251.232.40` |
| Index | `web-alert` |
| Classification | True Positive |

---

### 3.3.2. Initial Assessment

The alert indicated suspicious activity targeting an organisational web server. The source IP address `171.251.232.40` was identified as suspicious and was checked using AbuseIPDB.

The lab's threat intelligence lookup indicated that the address had been reported as malicious more than 3,000 times. This reputation information provided additional context for the investigation, although IP reputation alone is not sufficient to establish malicious activity. The web server logs were therefore examined to identify the actions performed by the source.

---

### 3.3.3. Brute-Force Activity Analysis

The initial search examined requests originating from the suspicious IP address.

    index=web-alert 171.251.232.40
    | table _time clientip useragent uri_path method status
    | sort + _time

The results showed a large number of requests associated with the source IP.

The User-Agent field contained:

- `Mozilla/5.0 (Hydra)`

Hydra is commonly used for automated login attempts and password brute-force activity. The requests targeted the WordPress login endpoint:

- `wp-login.php`

This behaviour was consistent with an attempt to gain unauthorised access to the WordPress administration interface.

---

#### 3.3.3.1. Brute-Force Timeline

A focused search was used to identify the first observed request associated with Hydra.

    index=web-alert 171.251.232.40 "wp-login.php"
    | search useragent="Mozilla/5.0 (Hydra)"
    | sort + _time
    | table _time clientip uri_path method status useragent

The first observed brute-force request occurred at:

- **2025-09-14 21:20:27**

![Hydra brute-force timeline](images/alert-triage-hydra-brute-force-timeline.png)

---

### 3.3.4. Web Shell Activity Investigation

Although the Hydra activity indicated an attempt to compromise the WordPress login, the alert specifically concerned a potential web shell. To investigate this, the Hydra User-Agent was excluded from the search results.

    index=web-alert 171.251.232.40 useragent!="Mozilla/5.0 (Hydra)"
    | table _time clientip useragent uri_path referer referer_domain method status

The results revealed a suspicious POST request to:

- `admin-ajax.php`

The request contained a referer pointing to:

- `theme-editor.php?file=b374k.php`

The reference to `b374k.php` was particularly suspicious because it suggested interaction with a PHP file through the WordPress theme editor. The presence of this filename warranted further investigation.

---

### 3.3.5. Web Shell Interaction Analysis

A focused search was performed to identify all activity associated with `b374k.php`.

    index=web-alert 171.251.232.40 b374k.php
    | table _time clientip useragent uri_path referer referer_domain method status
    | sort + _time

The results showed that the suspicious source successfully accessed the suspected web shell file. Four successful POST requests were observed, indicating interaction with the file. The logs established that the file was being accessed and used, but did not reveal how it was initially uploaded to the server.

---

#### 3.3.5.1. Web Shell User-Agent

The User-Agent associated with the web shell interaction was identified as:

    Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36

![Web shell user agent](images/alert-triage-web-shell-user-agent.png)

---

#### 3.3.5.2. POST Request Analysis

The number of requests made through the suspected web shell was examined using the following search.

    index=web-alert 171.251.232.40 b374k.php
    | table _time method uri_path status
    | sort + _time

Four POST requests were identified.

![Web shell POST requests](images/alert-triage-web-shell-post-requests.png)

---

### 3.3.6. Web Shell Identification

Additional research was conducted on the filename `b374k.php`. The research identified `b374k` as a known PHP web shell, providing further support for the suspicion that the file was being used to interact with the compromised web server. The combination of the suspicious filename, unusual WordPress request context, and repeated successful POST requests strongly supported the web shell hypothesis.

---

### 3.3.7. Scenario Findings

The investigation established the following sequence:

1. The source IP `171.251.232.40` generated a large number of requests against the web server.
2. Requests using the Hydra User-Agent targeted `wp-login.php`, indicating brute-force activity.
3. The first observed Hydra request occurred at `2025-09-14 21:20:27`.
4. Additional activity revealed a POST request to `admin-ajax.php` with a referer containing `theme-editor.php?file=b374k.php`.
5. Further investigation identified access to the suspected web shell `b374k.php`.
6. Four successful POST requests were observed through the suspected web shell.
7. The User-Agent used during web shell interaction identified a Chrome 138 browser on Windows.

The logs confirmed suspicious web shell interaction but did not establish the original upload mechanism or the specific commands executed through the shell. The available evidence also does not conclusively establish whether the preceding Hydra brute-force activity resulted in successful WordPress authentication.

**Assessment:** True Positive.

**Escalation:** The incident should be escalated to SOC L2 and the Incident Response team for further investigation, containment, and remediation.

---

# 4. Indicators of Compromise (IOCs)

The following indicators were identified during the investigation.

| Scenario | Indicator | Value | Context |
|---|---|---|---|
| Initial Access | Source IP | `10.10.242.248` | SSH brute-force activity |
| Initial Access | Target Host | `tryhackme-2404` | Linux host |
| Initial Access | Target Account | `john.smith` | 500 failed authentication attempts |
| Initial Access | Created Account | `system-utm` | Potential persistence |
| Persistence | Target Host | `WIN-H015` | Windows workstation |
| Persistence | User Account | `oliver.thompson` | Scheduled task principal |
| Persistence | Scheduled Task | `AssessmentTaskOne` | Suspicious recurring task |
| Persistence | Process ID | `5816` | Process responsible for task creation |
| Persistence | Parent Process | `cmd.exe` | Parent of task creation process |
| Persistence | Remote Domain | `tryhotme` | Associated with executable retrieval |
| Persistence | Downloaded File | `rv.exe` | Original remote executable filename |
| Persistence | Saved File | `DataCollector.exe` | Executable saved in Temp |
| Persistence | Source Workstation | `DEV-QA-SERVER` | Originating workstation identified in authentication logs |
| Web Shell | Source IP | `171.251.232.40` | Brute-force and web shell activity |
| Web Shell | Target Resource | `web.trywinme.thm` | Affected web server |
| Web Shell | Login Endpoint | `wp-login.php` | Hydra brute-force target |
| Web Shell | Suspicious File | `b374k.php` | Identified PHP web shell |
| Web Shell | Request Endpoint | `admin-ajax.php` | Associated with suspicious POST request |
| Web Shell | User-Agent | `Mozilla/5.0 (Hydra)` | Automated login attempts |

---

# 5. MITRE ATT&CK Mapping

The observed activity can be associated with the following MITRE ATT&CK techniques.

| Technique ID | Technique | Scenario | Evidence |
|---|---|---|---|
| T1110 | Brute Force | Initial Access / Web Shell | Repeated SSH and WordPress login attempts |
| T1078 | Valid Accounts | Initial Access | Successful authentication involving `john.smith` |
| T1136.001 | Create Account: Local Account | Initial Access | Creation of `system-utm` |
| T1548.003 | Sudo and Sudo Caching | Initial Access | Activity involving the `root` account; exact mechanism not established |
| T1053.005 | Scheduled Task | Persistence | Recurring Windows scheduled task |
| T1059.001 | PowerShell | Persistence | PowerShell `Start-Process` execution |
| T1105 | Ingress Tool Transfer | Persistence | Remote executable retrieval using `certutil` |
| T1069.001 | Permission Groups Discovery: Local Groups | Persistence | Enumeration of the local `Administrators` group |
| T1505.003 | Server Software Component: Web Shell | Web Shell | Interaction with the suspected `b374k.php` web shell |

Technique mapping is based on the observed behaviour and available evidence. Where the precise mechanism could not be established, the mapping should be treated as a potential association rather than definitive proof of every technique's execution.

---

# 6. Overall Findings and Incident Assessment

All three alerts were classified as **True Positives** based on the evidence identified during the investigation.

| Scenario | Primary Finding | Classification | Recommended Escalation |
|---|---|---|---|
| Initial Access Alert | SSH brute force, successful access, root activity and account creation | True Positive | SOC L2 / Incident Response |
| Persistence Alert | Malicious scheduled task, remote executable retrieval and suspicious process execution | True Positive | SOC L2 / Incident Response |
| Web Shell Alert | Hydra brute-force activity and interaction with a suspected PHP web shell | True Positive | SOC L2 / Incident Response |

The investigations demonstrate how seemingly separate events can reveal a broader compromise when authentication logs, process events, scheduled task records and web server logs are correlated. The available evidence supports escalation of all three incidents for deeper investigation.

---

# 7. Mitigation and Recommendations

## 7.1. Linux Environment

- Isolate the affected host if compromise is confirmed.
- Review SSH authentication logs for additional suspicious access.
- Investigate the `john.smith` and `system-utm` accounts.
- Validate the legitimacy of newly created local accounts.
- Review `sudo`, `su`, and session activity to establish the exact privilege escalation mechanism.
- Rotate credentials associated with potentially compromised accounts.
- Restrict SSH access to authorised systems and users.
- Implement appropriate account lockout, rate limiting, and authentication monitoring.
- Review persistence mechanisms, scheduled jobs, and other system modifications.

---

## 7.2. Windows Environment

- Isolate `WIN-H015` if compromise is confirmed.
- Investigate the `AssessmentTaskOne` scheduled task and remove it after preserving relevant evidence.
- Analyse the downloaded executable `DataCollector.exe` in a controlled environment.
- Investigate the original download source and associated domain.
- Review PowerShell, process creation and Windows Security logs for additional suspicious activity.
- Investigate `DEV-QA-SERVER` to determine whether it was compromised or used as an access point.
- Review the `oliver.thompson` account for suspicious authentication and administrative activity.
- Audit local group membership and investigate unexpected privilege changes.
- Search the environment for additional scheduled tasks or related downloaded files.

---

## 7.3. Web Server Environment

- Restrict access to the affected web server while preserving forensic evidence.
- Investigate and safely remove the suspected `b374k.php` web shell after evidence collection.
- Review WordPress authentication logs and determine whether any account was successfully compromised.
- Investigate the original web shell upload mechanism.
- Analyse web server logs for commands or actions performed through the shell.
- Review WordPress plugins, themes, file permissions, and administrative accounts.
- Patch vulnerable components and remove unnecessary or outdated plugins.
- Block or monitor confirmed malicious source infrastructure where appropriate.
- Rotate potentially compromised WordPress and server credentials.
- Review the server for additional unauthorised PHP files or persistence mechanisms.

---

# 8. Lessons Learned

This investigation demonstrated several important SOC analysis practices:

- **Alert context matters:** hostnames, user roles, timestamps and asset information help establish whether activity is expected.
- **Authentication analysis is essential:** high volumes of failed logins can reveal brute-force activity, while successful authentication may indicate that an attack progressed.
- **Correlating events reveals attack progression:** authentication, privilege escalation and account creation events can provide a clearer picture of a Linux compromise.
- **Process investigation provides execution context:** Windows process creation events can identify the process responsible for suspicious activity and its parent process.
- **Persistence requires behavioural analysis:** scheduled tasks should be assessed based on their triggers, execution commands and security principals.
- **Web logs contain valuable evidence:** User-Agent strings, HTTP methods, referer values and requested paths can reveal suspicious activity and potential web shell interaction.
- **Threat intelligence enriches investigations:** external reputation information and research can provide useful context for suspicious IP addresses, domains and filenames.
- **Evidence-based reporting is critical:** findings should distinguish confirmed observations from assumptions and unresolved questions.
- **Escalation is part of the SOC workflow:** L1 analysts should identify suspicious activity, preserve evidence, document findings and escalate incidents requiring deeper investigation.

---

# Tools Used

- **Splunk**
- **Windows Security Logs**
- **Linux Authentication Logs** 
- **Web Server Logs**
- **AbuseIPDB**
- **MITRE ATT&CK**

---

# 9. Disclaimer

This analysis was performed in a controlled laboratory environment provided by TryHackMe for educational purposes only.
