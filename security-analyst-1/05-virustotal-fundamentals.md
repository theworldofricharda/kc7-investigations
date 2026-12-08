# 🧪 Module 5: VirusTotal Fundamentals

![Questions: 43 of 43](https://img.shields.io/badge/Questions-43%20of%2043-success?style=for-the-badge) ![Points: 2,620](https://img.shields.io/badge/Points-2%2C620-198754?style=for-the-badge) ![Completed: 30 Nov 2026](https://img.shields.io/badge/Completed-30%20Nov%202026-555?style=for-the-badge)

[Back to the Security Analyst I index](README.md)


**Result:** 43 of 43 questions across three sections, 2,620 points, finished 30 Nov 2026. This module had no log tables. All the work was done in VirusTotal itself, the free file and URL checking service owned by Google that almost every SOC uses.

**Learning goals set by KC7:** recognise harmless files from the details in a report, find the important details fast, pivot from one indicator to the next, understand code signing certificates, and use sandbox results to see what a file does.

**First rule I took away:** anything uploaded to VirusTotal becomes public, and paying customers can download it. Never upload a file that belongs to your employer. Search by hash instead.

### 🔍 Section 1: VirusTotal 101, reading a report

I looked up a file by its hash and worked through the report:

- **Detection ratio:** 0 engines flagged it, and it carried a known distributor tag (Microsoft). A clean result on a known file still needs thought. Either I grabbed the wrong hash, the file was renamed to hide (masquerading, T1036), a real file is being abused (DLL search order hijacking, T1574.001), or rarely the supplier itself was hacked, as happened to 3CX in 2023.
- **Details tab:** first submission date, creation time and the C/C++ compiler version. Microsoft deliberately sets odd creation dates so its builds always produce the same hash, so a strange date is not proof of anything on its own.
- **Names section:** the same harmless Windows file (rundll32) had been uploaded under a random name. That is exactly why you never block a file by name alone. Blocking a real Windows file could cause an outage across the whole company.

### 🔍 Section 2: VirusTotal 102, signatures, community and relations

- **Code signing can be bought.** One file was signed by a brewery (Heart Craft Brewery s. r. o.), and another claimed Intel copyright but was signed by an unrelated company (M-Trans Maciej Caban). A valid signature does not mean the file is safe.
- **YARA rules and threat labels:** a community YARA rule flagged encrypted .NET content (INDICATOR\_EXE\_DotNET\_Encrypted), and the popular threat label was trojan.stealer/msil. The Collections section linked the file to the JuiceLedger threat actor.
- **The community tab matters when the score is unclear.** A file with only 7 detections out of 62 was identified in a comment by a Sophos researcher (Colin Cowie) as Batloader, spread through fake software sites and malicious search ads (malvertising, T1583.008). Checking a commenter's profile shows how much to trust them.
- **Following an IcedID file through the Relations tab:** the file contacted plivetrakoy[.]com. Passive DNS showed that domain resolving to 193.149.180[.]175 around the time the file first appeared. Every other file talking to that domain was also malicious. Its execution parent was a tax themed ZIP, IRS\_form\_Package\_17-01-2023\_19-25-53 (1).zip, which shows how it reached victims.

### 🔍 Section 3: VirusTotal 103, certificates, padding and sandbox behaviour

- **Revoked certificates:** a signer seen on several malware files had its certificate revoked. Criminals impersonate companies to get certificates and then sell them to other malware developers.
- **Normal versus suspicious dates:** a creation time of 1992 looked odd, but it is normal for files built with Borland Delphi, which stamps every file with the same date.
- **Comments can hold indicators the report lacks:** a user posted a command and control IP address that did not appear in the Relations tab, which I could then search for separately.
- **File bloating to dodge sandboxes:** the sample was 301.35 MB, too big for most sandboxes. A deflated copy made with a tool called Debloat was only 2.52 MB and ran in five sandboxes (binary padding, T1027.001).
- **What it did when it ran (Behavior tab, Dr.Web vxCube):** it dropped a file in the user's Startup folder so it runs at every logon, wrote to a HKEY\_CURRENT\_USER registry key under shell\\open\\command that launches PowerShell, stored AES encrypted content in the registry, and started powershell.exe as a child process.

### 🗺️ My VirusTotal triage flow

```mermaid
flowchart LR
    A["🔢 Search by hash<br/>never upload"] --> B["📈 Detection ratio"]
    B --> C["✍️ Signer and<br/>distributor tag"]
    C --> D["💬 Community tab<br/>who wrote it?"]
    D --> E["🕸️ Relations<br/>domains, IPs, parents"]
    E --> F["🧪 Behavior tab<br/>sandbox results"]
    F --> G["🔎 Hunt in my<br/>own logs"]
```

### 🎯 MITRE ATT&CK techniques covered

| Technique | Where it came up |
| --- | --- |
| T1036 Masquerading | A real Windows file uploaded under a random name |
| T1574.001 Hijack Execution Flow: DLL Search Order Hijacking | Why a clean file can still be part of an attack |
| T1195.002 Supply Chain Compromise: Software Supply Chain | The 3CX case |
| T1588.003 Obtain Capabilities: Code Signing Certificates | Certificates bought or stolen to sign malware |
| T1553.002 Subvert Trust Controls: Code Signing | Malware signed by unrelated companies |
| T1583.008 Acquire Infrastructure: Malvertising | How Batloader was spread |
| T1027.001 Obfuscated Files or Information: Binary Padding | A 301 MB file to beat sandboxes |
| T1547.001 Boot or Logon Autostart Execution: Startup Folder | File dropped in the Startup folder |
| T1546.001 Event Triggered Execution: Change Default File Association | shell\\open\\command key pointing to PowerShell |
| T1059.001 Command and Scripting Interpreter: PowerShell | PowerShell launched as a child process |

### 💼 How I would use this at work

1. Search by hash, never upload company files.
2. Read the detection ratio, then check the signer, the distributor tag and the file names before deciding.
3. When the score is low or mixed, read the Community tab and check who wrote each comment.
4. Use the Relations tab to pivot to domains, IPs, parent files and other files using the same infrastructure, then search my own logs for them.
5. Use the Behavior tab to turn sandbox results into things to hunt for: startup folder files, registry keys and unusual child processes.
6. Never block a file by name alone.

### 📚 What I learned

- **Zero detections is not the same as safe,** and a valid signature is not either.
- **Context beats counts.** A 7 out of 62 score became a clear verdict once I read the community comments and relations.
- **Attackers work around tools.** Bloated files, bought certificates and renamed system files are all built to get past automated checks, so an analyst has to look closer.
- **Every report hands you new pivots.** Each domain, IP and parent file is something to search for in the company's own logs, which links straight back to the KQL work in the earlier modules.

---

[Back to the Security Analyst I index](README.md)
