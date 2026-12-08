# 🏥 Module 7: Jojo's Hospital: A Ransomware Investigation

![Questions: 61 of 61](https://img.shields.io/badge/Questions-61%20of%2061-success?style=for-the-badge) ![Points: 610](https://img.shields.io/badge/Points-610-dc3545?style=for-the-badge) ![Completed: 1 Dec 2026](https://img.shields.io/badge/Completed-1%20Dec%202026-555?style=for-the-badge)

[Back to the Security Analyst I index](README.md)


**Result:** 61 of 61 questions, 610 points, finished 1 Dec 2026. This completed the KC7 Security Analyst I career path (7 of 7 modules).

**Learning goal:** scope a ransomware attack from the ransom note backwards, find what was stolen and where it went, then trace the attackers' first way in.

### 🎬 Scenario

Jojo's Hospital in Lexington, Kentucky was hit by the LockByte ransomware group. They encrypted hospital files, gave the hospital 72 hours to pay, and demanded $10,000 from each patient while threatening to publish their Social Security numbers. My job was to work out how big the damage was, what data left the building, and how the attackers got in.

### 🔍 Section 1: Crypto, but the bad kind (34 questions)

**Step 1. Measure the damage.** I counted every file renamed with the .encrypted extension, then counted the machines they sat on.

```
FileCreationEvents
| where filename endswith ".encrypted"
| distinct hostname
| count
```

6,420 files were encrypted across 321 hosts, so this was hospital wide, not one machine.

**Step 2. Find patient zero from the ransom note.** The note We\_Have\_Your\_Data\_Pay\_Up.txt appeared on only one host.

```
FileCreationEvents
| where filename == "We_Have_Your_Data_Pay_Up.txt"
| project hostname, username
```

It was in C:\\Users\\andavis\\Documents on AMFB-MACHINE, which belongs to Anthony Davis. That made his machine the place the attack was launched from.

**Step 3. Read everything his machine did on the day.** I pulled all 14 process events on AMFB-MACHINE for 17 June 2024 and read them in order.

```
ProcessEvents
| where hostname == "AMFB-MACHINE"
| where timestamp between (datetime(2024-06-17) .. datetime(2024-06-18))
| project timestamp, username, process_name, process_commandline
| sort by timestamp asc
```

The command lines told the whole story of that day:

- patient\_data\_exporter.exe was downloaded from secure-health-access[.]com at 2024-06-17 14:22:29 UTC.
- It packed three network shares into zip files: \\jojos-hospital-server\\important\_data\\patient\_records (patient\_data\_1.zip), ...\\archive\\patient-records (patient\_data\_2.zip) and ...\\old-patient-data (patient\_data\_3.zip).
- The zips were sent to secure-health-access[.]com, then deleted with `cmd.exe /c del C:\Users\andavis\Documents\patient_data_*.zip` to hide the theft.
- lockbyte\_ransomer.exe was copied to a network share under the new name spread\_ransomware.exe, which is how the encryption reached 321 machines.

**Step 4. Map the attackers' infrastructure.** I looked up the exfiltration domain in passive DNS, then turned it around to find every domain on the same IPs.

```
PassiveDns
| where ip in ("203.0.113.1", "203.0.113.2")
```

secure-health-access[.]com resolved to 203.0.113[.]1 and 203.0.113[.]2, and those IPs also hosted emr-help[.]net, a second hospital themed lookalike.

**Step 5. Check what those IPs did before the attack.** The same two IPs made 37 requests to the hospital's public website, including searches about how to bypass security and searches for patient data. That was reconnaissance.

```
InboundNetworkEvents
| where src_ip in ("203.0.113.1", "203.0.113.2")
| where url has "bypass"
```

**Step 6. Find the login.** On 20 May 2024 at 00:00 UTC, 203.0.113[.]1 logged in to the network as Anthony Davis. The attackers had his valid credentials almost a month before the ransomware ran.

### 🔍 Section 2: Sharks in the hospital water (27 questions)

**Step 7. The bait: a fake restaurant ad.** Staff searching for Raising Cane's were shown a sponsored result for raisinkanes[.]com, one letter away from the real raisingcanes[.]com. This is malvertising.

```
OutboundNetworkEvents
| where url contains "raisinkanes"
| distinct src_ip
```

The fake site got 26 requests from 24 different employees. It redirected visitors through nothing-to-see-here[.]net and totally-legit-domain[.]com to two lures: Raisin\_Kane\_Promo\_Offer.docx and Raisin\_Kane\_Free\_Meal\_Voucher.pdf.

**Step 8. Find the first victim.** The first download of the Word lure was on RQJQ-MACHINE at 2024-05-01 09:56:50 UTC, through Chrome.

```
FileCreationEvents
| where filename == "Raisin_Kane_Promo_Offer.docx"
```

The process logs show it opened in Word from C:\\Users\\evbrowne\\Downloads, and the attackers then dropped cobaltstrike.exe.

**Step 9. Command and control.** Cobalt Strike called out to 93.238.22[.]122 on port 50050, the default port for a Cobalt Strike team server. The attackers then ran six short discovery commands, starting with systeminfo.

```
ProcessEvents
| where hostname == "RQJQ-MACHINE"
| where timestamp between (datetime(2024-05-01) .. datetime(2024-05-02))
```

**Step 10. Anthony's machine.** Cobalt Strike connected out from AMFB-MACHINE on 2024-05-14 12:24:45 UTC. From there the attackers:

- scanned the network with advanced-ip-scanner.exe
- collected network\_diagrams.pdf and credentials.txt, a plain text file of usernames and passwords
- zipped them into important\_network\_info.zip and sent it to nothing-to-see-here[.]net

```
ProcessEvents
| where hostname == "AMFB-MACHINE"
| where process_commandline contains "cobaltstrike"
| project timestamp, process_name, process_commandline
| sort by timestamp asc
```

**Conclusion.** One fake restaurant ad led to a Cobalt Strike foothold on 1 May. By mid May the attackers had a map of the network and a file of passwords, and on 20 May they logged in as Anthony Davis. On 17 June they stole three shares of patient records and then encrypted 6,420 files on 321 machines. The stolen credentials.txt is the most likely way they got Anthony's login, but the logs I had do not prove it directly.

### 🗺️ Attack chain at a glance

```mermaid
flowchart LR
    A["📢 Fake sponsored ad<br/>raisinkanes[.]com<br/>1 May"] --> B["📄 Word lure<br/>Cobalt Strike beacon"]
    B --> C["🔍 Discovery<br/>systeminfo and more"]
    C --> D["↔️ Spread to<br/>AMFB-MACHINE, 14 May"]
    D --> E["📤 Theft<br/>network diagrams<br/>and credentials.txt"]
    E --> F["🚪 Login with stolen<br/>credentials, 20 May"]
    F --> G["🏥 Patient data<br/>exported, 17 Jun"]
    G --> H["🔒 Ransomware<br/>6,420 files on 321 hosts"]
    classDef bad fill:#fde2e1,stroke:#dc3545,color:#000;
    class H bad;
```

### ⏱️ Attack timeline

| When (UTC) | Where | What happened |
| --- | --- | --- |
| 1 May 2024, 09:56 | RQJQ-MACHINE | Raisin\_Kane\_Promo\_Offer.docx downloaded via a fake sponsored ad for raisinkanes[.]com |
| 1 May 2024 | RQJQ-MACHINE | Word opens the lure, cobaltstrike.exe dropped, beacon to 93.238.22[.]122:50050 |
| 1 to 3 May 2024 | RQJQ-MACHINE | Six discovery commands, starting with systeminfo |
| 14 May 2024, 12:24 | AMFB-MACHINE | Cobalt Strike beacon from Anthony Davis's machine |
| Mid May 2024 | AMFB-MACHINE | advanced-ip-scanner.exe run; network\_diagrams.pdf and credentials.txt zipped and sent to nothing-to-see-here[.]net |
| Before June 2024 | Hospital website | 37 requests from 203.0.113[.]1 and .2, searching how to bypass security and for patient data |
| 20 May 2024, 00:00 | Network login | 203.0.113[.]1 logs in with Anthony Davis's credentials |
| 17 Jun 2024, 14:22 | AMFB-MACHINE | patient\_data\_exporter.exe downloaded from secure-health-access[.]com |
| 17 Jun 2024 | AMFB-MACHINE | Three patient record shares zipped, sent to secure-health-access[.]com, zips deleted |
| 17 Jun 2024 | Network share | lockbyte\_ransomer.exe copied as spread\_ransomware.exe; 6,420 files encrypted on 321 hosts; ransom note on AMFB-MACHINE |

### 🚩 Indicators of compromise

| Type | Value | Role |
| --- | --- | --- |
| Domain | raisinkanes[.]com | Malvertising lookalike of raisingcanes[.]com |
| Domain | nothing-to-see-here[.]net | Redirector, and destination for important\_network\_info.zip |
| Domain | totally-legit-domain[.]com | Redirector |
| Domain | secure-health-access[.]com | Tool download and patient data exfiltration |
| Domain | emr-help[.]net | Shares IPs with secure-health-access[.]com |
| IP | 93.238.22[.]122 (port 50050) | Cobalt Strike team server |
| IP | 203.0.113[.]1, 203.0.113[.]2 | Website recon, login as Anthony Davis, exfiltration host |
| File | Raisin\_Kane\_Promo\_Offer.docx (SHA256 bd886046266b909a8ca5f19f16e5606baf73194a70632c81fdc44ef39ba29712) | Initial lure |
| File | Raisin\_Kane\_Free\_Meal\_Voucher.pdf | Second lure |
| File | cobaltstrike.exe, advanced-ip-scanner.exe, patient\_data\_exporter.exe | Attacker tools |
| File | lockbyte\_ransomer.exe, spread\_ransomware.exe | Ransomware and its spreading copy |
| File | We\_Have\_Your\_Data\_Pay\_Up.txt (SHA256 97c348e95c8a8aeb8808f76434d73a92bbcb6b4586788365762b22624990b018) | Ransom note |

### 🎯 MITRE ATT&CK mapping

| Tactic | Technique | Evidence |
| --- | --- | --- |
| Reconnaissance | T1594 Search Victim-Owned Websites | 37 requests to the hospital site from 203.0.113[.]1 and .2 |
| Resource Development | T1583.008 Malvertising | Sponsored search result for raisinkanes[.]com |
| Execution | T1204.002 User Execution: Malicious File | Raisin\_Kane\_Promo\_Offer.docx opened in Word |
| Command and Control | T1571 Non-Standard Port | Cobalt Strike to 93.238.22[.]122:50050 |
| Discovery | T1082 System Information Discovery | systeminfo, first of six discovery commands |
| Discovery | T1046 Network Service Discovery | advanced-ip-scanner.exe |
| Credential Access | T1552.001 Unsecured Credentials: Credentials In Files | credentials.txt collected |
| Initial Access, Persistence | T1078 Valid Accounts | Login as Anthony Davis from 203.0.113[.]1 |
| Collection | T1039 Data from Network Shared Drive | Three patient record shares |
| Collection | T1560 Archive Collected Data | patient\_data\_1 to 3.zip, important\_network\_info.zip |
| Defense Evasion | T1070.004 Indicator Removal: File Deletion | del of patient\_data\_\*.zip |
| Lateral Movement | T1570 Lateral Tool Transfer | Ransomer copied to a share as spread\_ransomware.exe |
| Impact | T1486 Data Encrypted for Impact | 6,420 files on 321 hosts |
| Impact | T1657 Financial Theft | $10,000 demand per patient, threat to publish SSNs |

### 🛡️ Why the attack worked, and what I would fix

| Weakness | What I would do |
| --- | --- |
| Staff could reach a lookalike domain from a search ad | DNS filtering that blocks newly registered and lookalike domains, plus an ad blocker on hospital browsers |
| A Word file from the internet ran and dropped a tool | Block macros and untrusted Office files from the internet, and alert on Office starting other programs |
| Cobalt Strike ran for weeks without an alert | EDR rules for known attacker tools and an outbound block on unusual ports such as 50050 |
| Passwords stored in credentials.txt | Move secrets into a password manager and scan file shares for plain text credentials |
| An outside IP logged in with a staff password | MFA on every remote login, and alerts on logins from new or unknown IPs |
| One account could read every patient share | Least privilege on shares, so a single user cannot copy all patient records |
| Large uploads to an unknown domain were not stopped | Egress filtering and data loss alerts on big outbound transfers |
| The ransomware spread through a network share | Restrict who can write executables to shares, and keep offline backups to recover without paying |

### 📚 What I learned

- Start from the ransom note. The one machine that held it led straight to the account the attackers used.
- Read a suspicious host's process commands in time order. Fourteen lines on one day showed download, theft, clean up and spread.
- Passive DNS works both ways: a domain gives you IPs, and those IPs give you the attacker's other domains.
- Ransomware is the last step, not the first. The real entry was a fake ad seven weeks earlier.

---

[Back to the Security Analyst I index](README.md)
