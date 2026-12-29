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



