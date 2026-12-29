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

