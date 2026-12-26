# Invite Only

# 1. Overview

This investigation is based on the **Invite Only** room from TryHackMe. In this scenario, a SOC analyst working for TrySecureMe, a Managed Server Provider, is tasked with investigating suspicious indicators escalated by a Level 1 analyst.

The investigation starts with two flagged indicators:

- **Flagged IP:** `101[.]99[.]76[.]120`
- **Flagged SHA256:** `5d0509f68a9b7c415a726be75a078180e3f02e59866f193b0a99eee8e39c874f`

The objective is to investigate these indicators using the VirusTotal Offline application provided in the virtual machine, identify related files and execution relationships and research the associated threat intelligence to understand the attack techniques and tools involved.


---

# 2. Objectives

- Analyse the flagged SHA256 hash and identify the associated file.
- Investigate the file's execution parents and dropped files.
- Examine related files to identify additional malicious artefacts.
- Investigate the flagged IP address and determine the associated malware family.
- Locate the original threat intelligence report.
- Identify the tools, techniques and platforms involved in the attack.

---

# 3. Evidence Analysis

## 3.1. Initial Hash Investigation

The investigation began by submitting the SHA256 hash provided in the scenario to the **VirusTotal Offline** application. The returned report provided information about the associated file, identifying it as:

- **Filename:** `syshelpers.exe`
- **File type:** `Win32 EXE`
- **SHA256:** `5d0509f68a9b7c415a726be75a078180e3f02e59866f193b0a99eee8e39c874f`

This established the initial file identity and provided a starting point for investigating its execution relationships.

![Initial hash overview](images/invite-only-hash-overview.png)

---

## 3.2. Execution Parents Analysis

The **Execution Parents** section of the initial report was examined to identify the files associated with the execution of the flagged sample. The execution parents were listed in the following chronological order:

1. `361GJX7J`
2. `installer.exe`

The associated hashes were noted for further investigation.

![Execution parents](images/invite-only-execution-parents.png)

---

## 3.3. Initial Dropped Files Investigation

The **Dropped Files** section of the original `syshelpers.exe` report was then examined. The following file was identified:

- `AClient.exe`

This file was recorded as an artefact dropped by the investigated sample, providing another element for further analysis.

![Initial dropped files](images/invite-only-initial-dropped-files.png)

---

## 3.4. Installer.exe Dropped Files Analysis

To investigate the execution chain further, the hash associated with `installer.exe` was searched in VirusTotal Offline. The **Dropped Files** section of its report revealed four malicious files, listed in the following order:

1. `searchHost.exe`
2. `syshelpers.exe`
3. `nat1.vbs`
4. `runsys.vbs`

The presence of multiple executable and VBScript files indicates a multi-file malware delivery process. These relationships expanded the investigation beyond the initial flagged hash.

![Installer dropped files](images/invite-only-installer-dropped-files.png)

---

## 3.5. Flagged IP Investigation

The next stage focused on the flagged IP address:

`101[.]99[.]76[.]120`

The IP address was searched in VirusTotal Offline, and the **Comments** section was reviewed. A comment posted by an anonymous user provided two relevant pieces of information:

- The malware family associated with the investigated files was **AsyncRAT**.
- A URL pointing to an external threat intelligence report containing additional information about the campaign.

This comment provided a pivot from the technical indicators to the broader threat intelligence investigation.

![VirusTotal comment](images/invite-only-virustotal-comment.png)

---

## 3.6. Original Threat Intelligence Report

The URL found in the VirusTotal Offline comment led to the original threat intelligence report:

**From Trust to Threat: Hijacked Discord Invites Used for Multi-Stage Malware Delivery**

The report provided additional context about the attack and enabled the identification of the tools and techniques used by the attackers.

![Original threat intelligence report](images/invite-only-original-report.png)

---

## 3.7. Attack Techniques and Tools

The original report was reviewed to identify relevant details about the attack.

**Cookie theft tool: ChromeKatz**

The attackers used **ChromeKatz** to steal cookies from the Google Chrome browser.

**Phishing technique: ClickFix**

The attack involved the **ClickFix** phishing technique, which uses deceptive instructions to persuade victims to perform actions that can lead to malicious code execution.

**Redirection platform: Discord**

The attackers used **Discord** as a platform to redirect users to malicious servers through hijacked invitation links.

These findings connected the investigated indicators with the broader attack campaign.

![Attack techniques and tools](images/invite-only-attack-details.png)

---

# 4. Indicators of Compromise (IOCs)

The following indicators and artefacts were identified during the investigation.

| Indicator | Value | Context |
|---|---|---|
| IP Address | `101[.]99[.]76[.]120` | Flagged IP provided in the scenario |
| SHA256 | `5d0509f68a9b7c415a726be75a078180e3f02e59866f193b0a99eee8e39c874f` | Hash of the initial suspicious file |
| Filename | `syshelpers.exe` | File associated with the flagged SHA256 |
| File Type | `Win32 EXE` | Identified file type |
| Execution Parent | `361GJX7J` | First execution parent listed |
| Execution Parent | `installer.exe` | Second execution parent listed |
| Dropped File | `Aclient.exe` | File identified in the initial report |
| Dropped File | `searchhost.exe` | File identified in installer.exe report |
| Dropped File | `syshelpers.exe` | File identified in installer.exe report |
| Dropped File | `nat.vbs` | File identified in installer.exe report |
| Dropped File | `runsys.vbs` | File identified in installer.exe report |
| Malware Family | `AsyncRAT` | Family associated with the investigated files |
| Tool | `ChromeKatz` | Tool used for Chrome cookie theft |
| Technique | `ClickFix` | Phishing technique identified in the report |
| Platform | `Discord` | Platform used for redirection |

---

# 5. Findings

The investigation led to the following conclusions:

- **Initial File Identification:** the flagged SHA256 hash was associated with `syshelpers.exe`, identified as a Win32 executable.

- **Execution Relationships:** the execution parent information identified `361GJX7J` and `installer.exe`, providing additional artefacts for investigation.

- **Dropped Files:** the investigation identified `Aclient.exe` and four additional malicious files associated with `installer.exe`: `searchhost.exe`, `syshelpers.exe`, `nat.vbs` and `runsys.vbs`.

- **Malware Attribution:** information found in the VirusTotal Offline comments linked the investigated files to the AsyncRAT malware family.

- **Threat Intelligence Correlation:** the external report connected the investigated indicators to a campaign involving hijacked Discord invitations and multi-stage malware delivery.

- **Attack Techniques and Tools:** the report identified ChromeKatz as the tool used for Chrome cookie theft, ClickFix as the phishing technique and Discord as the redirection platform.

--- 

# 6. Mitigation Recommendations

Based on the findings, the following defensive measures are recommended:

- **Endpoint Detection and Response:** deploy and maintain EDR solutions to detect suspicious executable activity, script execution and potentially malicious file creation.
- **File and Hash Monitoring:** monitor suspicious files and correlate their hashes against available threat intelligence sources.
- **Execution Monitoring:** investigate unusual parent-child process relationships and unexpected executable or script activity.
- **Script Execution Controls:** apply appropriate restrictions and monitoring for potentially abused scripting technologies.
- **Browser Security:** monitor suspicious browser activity and investigate potential attempts to steal browser session cookies.
- **Credential and Session Protection:** implement measures to protect browser sessions and invalidate potentially compromised sessions when necessary.
- **Phishing Awareness:** educate users about deceptive instructions and social engineering techniques such as ClickFix.
- **External Platform Monitoring:** monitor suspicious links and redirections distributed through collaboration and communication platforms.
- **Threat Intelligence Integration:** enrich security alerts with external threat intelligence to improve indicator correlation and incident investigation.

---

# 7. Lessons Learned

This investigation demonstrates the importance of correlating multiple indicators during a SOC investigation rather than analysing each artefact in isolation. Starting with a single SHA256 hash made it possible to identify the associated executable and follow its execution relationships. Investigating the related files and the flagged IP address provided additional context and helped establish a connection with the AsyncRAT malware family.

The investigation also highlights the value of threat intelligence sources. A comment in VirusTotal Offline provided a reference to the original report, allowing the technical findings to be connected with the broader attack campaign.

Finally, reviewing the original report helped identify the tools, phishing techniques and platforms involved, demonstrating how technical indicator analysis and external threat intelligence complement each other during incident investigation.

---

# 8. Tools Used

- **VirusTotal Offline**
- **Google**
- **Web Browser**

---

# 9. Disclaimer

This analysis was performed in a controlled laboratory environment provided by TryHackMe for educational purposes only.

