# 📰 Module 4: A Scandal in Valdoria: A Political Mystery

![Questions: 80 of 80](https://img.shields.io/badge/Questions-80%20of%2080-success?style=for-the-badge) ![Points: 2,430](https://img.shields.io/badge/Points-2%2C430-0d6efd?style=for-the-badge) ![Completed: 29 Nov 2026](https://img.shields.io/badge/Completed-29%20Nov%202026-555?style=for-the-badge)

[Back to the Security Analyst I index](README.md)


**Result:** 80 of 80 questions across four sections, 2,430 points, finished 29 Nov 2026. This was the biggest case so far and the first one where I followed an attacker on the computers themselves, not just in email and web logs.

**Learning goals set by KC7:** basic KQL (where, take, distinct), filtering down to what matters, using time windows around a suspicious event, linking events into a full attack timeline, and reading the PowerShell scripts and commands attackers run.

### 🎬 Scenario

On the eve of an election, The Valdorian Times printed an article accusing the leading candidate, Luffy, of corruption. The editor, Nene Leaks, never approved it. I was hired as the incident responder to find out how the fake article got published: a hack, an insider, or something else.

### 🗂️ Log sources used

| Table | How I used it |
| --- | --- |
| Employees | Names, roles, email addresses, IPs, usernames and computer names |
| Email | Found the phishing emails and the email that delivered the fake article |
| OutboundNetworkEvents | Proved who clicked which link and where files were downloaded from |
| PassiveDns | Checked which IPs the attacker's domains pointed to |
| FileCreationEvents | Found the downloaded files, their hashes and the dropped script |
| ProcessEvents | Read every command the attacker ran on the infected computers |
| AuthenticationEvents | Practised counting login attempts in the KQL 101 section |

### 🔍 Section 1: KQL 101

Twelve warm up questions to learn the data: counting employees (100), finding the Editorial Director (Nene Leaks), counting emails, distinct senders and websites, and my first let statements.

```
let mary_ips =
Employees
| where name has "Mary"
| distinct ip_addr;
OutboundNetworkEvents
| where src_ip in (mary_ips)
| distinct url
| count
```

### 🔍 Section 2: Who sent the article?

The printer, Clark Kent, said he printed what was emailed to him, and that the final draft came from the Editorial Intern, Ronnie McLovin (hired 2 Jan 2024). The email log confirmed it: on 31 Jan 2024 Ronnie's account sent Clark an email titled "URGENT: Final OpEd Draft Edits" with OpEdFinal\_to\_print.docx attached. Ronnie insisted she never sent it, so the case needed more digging rather than blaming the intern.

### 🔍 Section 3: Plenty of Phish (the first victim)

**Step 1. The phishing email.** Senior Editor Sonia Gose reported a suspicious job offer from newspaper\_jobs[@]gmail[.]com, received 5 Jan 2024 at 09:42:05. The email filter marked it CLEAN. It linked to a Word document on promotionrecruit[.]com.

**Step 2. Did she click?**

```
OutboundNetworkEvents
| where src_ip == "10.10.0.3"
| where url has "promotionrecruit.com"
```

She clicked at 10:23:17, and the document landed on her computer (UL0M-MACHINE) at 10:24:04.

**Step 3. What the document dropped.**

```
FileCreationEvents
| where hostname == "UL0M-MACHINE"
| where timestamp >= datetime(2024-01-05 10:24:04)
| where filename endswith ".ps1"
| sort by timestamp asc
```

28 seconds later a PowerShell script, C:\\ProgramData\\hacktivist\_manifesto.ps1, appeared. The script taunts "lol ur bout 2 get pwnd" and its job is to run plink, a tool that opens a hidden tunnel back to the attacker.

**Step 4. How it stays on the machine.** The script set up a scheduled task to rerun itself every 5 hours, switching off PowerShell's safety check:

```
schtasks /create /sc hourly /mo 5 /tn "Hacktivist Manifesto" /tr "powershell.exe -ExecutionPolicy Bypass -File C:\ProgramData\hacktivist_manifesto.ps1"
```

**Step 5. The tunnel and the hands on keyboard.**

```
ProcessEvents
| where hostname == "UL0M-MACHINE"
| where process_commandline has "plink"
| project timestamp, parent_process_name, process_commandline
| sort by timestamp asc

ProcessEvents
| where hostname == "UL0M-MACHINE"
| where process_commandline has_any ("whoami", "ipconfig", "systeminfo", "hostname", "net user", "net group", "net localgroup", "netstat", "tasklist", "nltest", "arp", "quser", "query user")
| project timestamp, process_commandline
| sort by timestamp asc
```

On 6 Jan at 02:39, plink connected to 136.130.190[.]181 with the username $had0w, forwarding Remote Desktop (port 3389) so the attacker could control the computer. Later that morning the attacker ran five discovery commands (whoami, ipconfig, arp -a, tasklist /svc, net view) to learn about the machine and the network. Nothing else happened on Sonia's computer, which suggested she was a stepping stone, not the real target.

### 🔍 Section 4: A scandal (the real target)

**Step 6. A second phishing wave.** A second Gmail sender, valdorias\_best\_recruiter[@]gmail[.]com, sent 18 emails to staff. Ronnie received one on 10 Jan 2024 at 08:48:16 ("Breaking News: We're Hiring! Apply Now for Reporter Roles") linking to promotionrecruit[.]org.

```
let ronnie_ip = toscalar(
Employees
| where email_addr == "ronnie_mclovin@valdoriantimes.news"
| project ip_addr
);
OutboundNetworkEvents
| where src_ip == ronnie_ip
| where url has "promotionrecruit.org"
| project timestamp, src_ip, url
```

**Step 7. The same playbook on Ronnie's computer (A37A-DESKTOP).** She clicked at 08:55:07, the document landed at 08:55:17, the PowerShell script was dropped at 08:55:51, plink connected to 168.57.191[.]100 with the same username ($had0w) and the same password, and five discovery commands followed that morning.

```
ProcessEvents
| where hostname == "A37A-DESKTOP"
| where process_commandline has "plink"
| extend ips = extract_all(@"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", process_commandline)
| project timestamp, ips, process_commandline
| sort by timestamp asc
```

**Step 8. Data theft.** The attacker used 7zip to pack Ronnie's files into password protected archives (DankMemes.7z, MyStolenDataFromDocuments.7z and MyStolenDataFromDesktop.7z), using the same password as the plink tunnel, then uploaded them with curl to a portal on hirejob[.]com. Ronnie's dark web monitoring service later flagged hirerecruit[.]com. Checking ProcessEvents across every computer showed no other machine uploaded data to hirejob[.]com.

```
ProcessEvents
| where hostname == "A37A-DESKTOP"
| where process_commandline has "7z"
| project timestamp, process_commandline
| sort by timestamp asc
```

**Step 9. Planting the fake article.** On 31 Jan at 09:47:51, a file called fakestory.docx was downloaded to Ronnie's computer. At 10:26:20 the attacker renamed and moved it to C:\\Users\\romclovin\\Documents\\OpEdFinal\_to\_print.docx. At 11:11:12, 44 minutes later, it was emailed from Ronnie's account to Clark Kent with the "URGENT: Final OpEd Draft Edits" subject. Clark printed it.

```
ProcessEvents
| where hostname == "A37A-DESKTOP"
| where process_commandline has "fakestory"
| project timestamp, parent_process_name, process_commandline
| sort by timestamp asc

print minutes = datetime_diff('minute', datetime(2024-01-31 11:11:12), datetime(2024-01-31 10:26:20))
```

**Conclusion.** It was not the intern. An outside attacker phished two staff members with fake job offers, took remote control of the intern's computer, stole her files, and used her own email account to send the fake article to the printer.

### 🗺️ Attack chain at a glance

```mermaid
flowchart LR
    subgraph W1["Wave 1, 5 Jan 2024"]
      A["🎣 Fake job offer<br/>to Sonia Gose"] --> B["📄 Document drops<br/>hacktivist_manifesto.ps1"]
      B --> C["⏰ Scheduled task<br/>every 5 hours"]
      C --> D["🔌 plink tunnel<br/>and discovery"]
    end
    subgraph W2["Wave 2, 10 Jan 2024"]
      E["🎣 Second job offer<br/>to Ronnie McLovin"] --> F["📄 Script lands<br/>plink tunnel"]
      F --> G["📦 Files zipped with 7zip<br/>sent to hirejob[.]com"]
    end
    D -.-> E
    G --> H["📝 fakestory.docx planted<br/>renamed OpEdFinal_to_print"]
    H --> I["🖨️ Fake article emailed<br/>to the printer, 31 Jan"]
    classDef bad fill:#fde2e1,stroke:#dc3545,color:#000;
    class I bad;
```

### ⏱️ Attack timeline

| When (UTC) | What happened | Evidence |
| --- | --- | --- |
| 5 Jan 2024 09:42 | Fake job offer from newspaper\_jobs[@]gmail[.]com reaches Sonia Gose | Email |
| 5 Jan 10:23 to 10:24 | Sonia clicks, the document downloads and drops hacktivist\_manifesto.ps1 | OutboundNetworkEvents, FileCreationEvents |
| 5 Jan | Scheduled task set to rerun the script every 5 hours | ProcessEvents |
| 6 Jan 02:39 | plink tunnel to 136.130.190[.]181, then five discovery commands | ProcessEvents |
| 10 Jan 08:48 | Second wave from valdorias\_best\_recruiter[@]gmail[.]com reaches Ronnie McLovin | Email |
| 10 Jan 08:55 | Ronnie clicks, document and script land, plink to 168.57.191[.]100 | OutboundNetworkEvents, FileCreationEvents, ProcessEvents |
| Before 31 Jan | Ronnie's files packed with 7zip and uploaded to hirejob[.]com | ProcessEvents |
| 31 Jan 09:47 | fakestory.docx downloaded to Ronnie's computer | FileCreationEvents |
| 31 Jan 10:26 | File renamed to OpEdFinal\_to\_print.docx | ProcessEvents |
| 31 Jan 11:11 | Fake article emailed from Ronnie's account to the printer | Email |

### 🚩 Indicators of compromise

| Type | Value |
| --- | --- |
| Phishing senders | newspaper\_jobs[@]gmail[.]com, valdorias\_best\_recruiter[@]gmail[.]com |
| Phishing domains | promotionrecruit[.]com, promotionrecruit[.]org |
| Exfiltration domain | hirejob[.]com |
| Domain in dark web alert | hirerecruit[.]com |
| Tunnel IPs | 136.130.190[.]181, 168.57.191[.]100 |
| Tunnel username | $had0w |
| Dropped script | C:\\ProgramData\\hacktivist\_manifesto.ps1 |
| Scheduled task | Hacktivist Manifesto |
| Planted files | fakestory.docx, renamed OpEdFinal\_to\_print.docx |
| Stolen archives | DankMemes.7z, MyStolenDataFromDocuments.7z, MyStolenDataFromDesktop.7z |

### 🎯 MITRE ATT&CK mapping

| Tactic | Technique | What the attacker did |
| --- | --- | --- |
| Initial Access | T1566.002 Phishing: Spearphishing Link | Fake job offers linking to Word documents |
| Execution | T1204.002 User Execution: Malicious File | Staff opened the downloaded documents |
| Execution | T1059.001 Command and Scripting Interpreter: PowerShell | hacktivist\_manifesto.ps1 ran with ExecutionPolicy Bypass |
| Persistence | T1053.005 Scheduled Task/Job: Scheduled Task | Task reran the script every 5 hours |
| Command and Control | T1572 Protocol Tunneling | plink tunnel back to attacker IPs |
| Lateral Movement | T1021.001 Remote Services: Remote Desktop Protocol | Port 3389 forwarded through the tunnel |
| Discovery | T1033, T1016, T1057, T1135 | whoami, ipconfig and arp, tasklist, net view |
| Collection | T1560.001 Archive Collected Data: Archive via Utility | Password protected 7zip archives |
| Exfiltration | T1048 Exfiltration Over Alternative Protocol | curl upload to the hirejob[.]com portal |
| Defense Evasion | T1036 Masquerading | fakestory.docx renamed to look like the real draft |
| Defense Evasion | T1078 Valid Accounts | Sent the fake article from Ronnie's real mailbox |

### 🛡️ Why the attack worked and what I would recommend

| Weakness | Recommendation |
| --- | --- |
| Fake job offers from free Gmail accounts were marked CLEAN | Flag external emails offering jobs or documents from free mail providers, and train staff on recruitment lures |
| A Word document could launch PowerShell with the safety check switched off | Block Office from starting PowerShell and alert on ExecutionPolicy Bypass |
| A new scheduled task running PowerShell raised no alarm | Alert on any new scheduled task that runs a script |
| plink could tunnel out to the internet | Block plink and outbound SSH from staff computers, allow only approved remote tools |
| The printer trusted any email from a colleague | Require a second approval from the editor before anything goes to print |
| Large 7zip archives were uploaded with curl | Alert on archive tools followed by uploads to new domains |

### 📚 What I learned

- **The obvious suspect was innocent.** The email came from the intern's account, but the logs showed someone else was driving her computer.
- **One victim leads to the next.** Sonia's computer was a dead end, but the same tools, username and password on Ronnie's computer tied both attacks to one actor.
- **Time windows find the story.** Filtering ProcessEvents to the minutes after a download showed every step the attacker took.
- **Reused attacker secrets are gifts.** The same password for the tunnel and the archives confirmed it was the same person.

---

[Back to the Security Analyst I index](README.md)
