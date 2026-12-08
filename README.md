<div align="center">

# 🕵️ KC7 Investigations

**Threat hunting and incident investigations written in KQL, from the free [KC7](https://kc7cyber.com) cyber investigation game**

![KC7](https://img.shields.io/badge/KC7-Security%20Analyst%20I%20Complete-success?style=for-the-badge)
![Modules](https://img.shields.io/badge/Modules-7%20of%207-blue?style=for-the-badge)
![Questions](https://img.shields.io/badge/Questions-302%20answered-orange?style=for-the-badge)
![Points](https://img.shields.io/badge/Points-9%2C615-purple?style=for-the-badge)

![KQL](https://img.shields.io/badge/KQL-Kusto%20Query%20Language-0078D4?style=flat-square&logo=microsoftazure&logoColor=white)
![Sentinel](https://img.shields.io/badge/Skills%20carry%20to-Microsoft%20Sentinel-0078D4?style=flat-square&logo=microsoft&logoColor=white)
![MITRE](https://img.shields.io/badge/Mapped%20to-MITRE%20ATT%26CK-red?style=flat-square)
![VirusTotal](https://img.shields.io/badge/Triage-VirusTotal-394EFF?style=flat-square&logo=virustotal&logoColor=white)

**Akintomide Richard Fadeyi** · [KC7 public profile](https://kc7cyber.com/profile/e7dab633) · [GitHub](https://github.com/theworldofricharda)

</div>

---

## 📖 About

KC7 is a free cyber investigation game run by the KC7 Foundation, a nonprofit. Each case gives you the security logs of a made up company, and you use KQL (Kusto Query Language) to work out what the attacker did. KQL is the same query language used in Microsoft Sentinel, Microsoft Defender XDR and Azure Data Explorer, so the skills carry straight over to a real SOC.

For each module I record the scenario, the questions I had to answer, the queries I ran, what I found, and what I would recommend to the company. I add a new write-up each time I finish a module.

## 🧭 Career paths

| Path | Status | Write-ups |
| --- | --- | --- |
| 🟢 Security Analyst I | ✅ Complete, 1 Dec 2026 (7 of 7 modules) | [📂 security-analyst-1](security-analyst-1/README.md) |
| 🟡 Security Analyst II | 🚧 In progress | Coming soon |

## 🗂️ Security Analyst I modules

| # | Module | Focus | Questions | Points |
| :-: | --- | --- | :-: | --: |
| 1 | 🎮 [How to play KC7](security-analyst-1/01-how-to-play-kc7.md) | Investigator mindset, the pivot technique | 19 | 190 |
| 2 | 🎤 [A Rap Beef](security-analyst-1/02-a-rap-beef.md) | Account takeover, phishing campaign | 35 | 950 |
| 3 | 📸 [CloutHaus](security-analyst-1/03-clouthaus.md) | Social engineering, no MFA, mail forwarding | 34 | 1,170 |
| 4 | 📰 [A Scandal in Valdoria](security-analyst-1/04-a-scandal-in-valdoria.md) | Two phishing waves, persistence, planted fake news | 80 | 2,430 |
| 5 | 🧪 [VirusTotal Fundamentals](security-analyst-1/05-virustotal-fundamentals.md) | Malware triage, code signing, sandboxes | 43 | 2,620 |
| 6 | 📊 [KQL 101](security-analyst-1/06-kql-101.md) | Core KQL commands on a hospital dataset | 30 | 1,645 |
| 7 | 🏥 [Jojo's Hospital](security-analyst-1/07-jojos-hospital-ransomware.md) | Ransomware, Cobalt Strike, data theft | 61 | 610 |
| | **Total** | | **302** | **9,615** |

## 📈 Points by module

```mermaid
pie showData
    title Points earned per module (9,615 total)
    "How to play KC7" : 190
    "A Rap Beef" : 950
    "CloutHaus" : 1170
    "A Scandal in Valdoria" : 2430
    "VirusTotal Fundamentals" : 2620
    "KQL 101" : 1645
    "Jojo's Hospital" : 610
```

## 🗓️ Progress timeline

```mermaid
timeline
    title Security Analyst I path, November to December 2026
    25 Nov : A Rap Beef badge earned
    26 Nov : CloutHaus complete
    29 Nov : A Scandal in Valdoria complete
    30 Nov : VirusTotal Fundamentals complete : KQL 101 complete
    1 Dec : Jojo's Hospital complete : Security Analyst I path complete
```

## 🔗 How I investigate: the pivot technique

Every answer is a clue that leads to the next search.

```mermaid
flowchart LR
    A["🌐 Attacker IP"] --> B["🔗 Domain<br/>PassiveDns"]
    B --> C["📧 Emails<br/>Email"]
    C --> D["👤 People targeted<br/>Employees"]
    D --> E["💻 Their devices<br/>device IP and hostname"]
    E --> F["🖱️ Clicks<br/>OutboundNetworkEvents"]
    E --> G["🚪 Logins<br/>AuthenticationEvents"]
    E --> H["⚙️ Processes and files<br/>ProcessEvents, FileCreationEvents"]
```

## 🛠️ Skills shown at a glance

- 🧮 **KQL:** where, project, take, distinct, has, has\_any, between with datetime ranges, let statements, in() to match against a list, summarize with count(), sort, getschema to learn a table, search across every table at once, toscalar(), extract\_all() to pull IP addresses out of text, parse\_url(), and datetime\_diff() to measure time gaps.
- 🔗 **Pivoting:** moving from an attacker IP to a domain, from the domain to emails, from emails to the people targeted, from a person to their device IP, and then to their clicks and logins.
- ⏱️ **Timeline building:** putting events from five different log tables in order to tell the full story of an attack.
- 🔒 **Ransomware scoping:** working back from a ransom note to the first infected machine, the data that was stolen, and the attackers' infrastructure.
- 🎯 **MITRE ATT&CK mapping:** naming each attacker action with its ATT&CK technique.
- 📝 **Reporting:** explaining what happened, why it worked, and what to fix, in plain language.

## ⚠️ Notes for readers

> [!WARNING]
> **Spoilers.** These write-ups contain the answers and queries for each module. If you plan to play KC7 yourself, try the modules first.

- 🛡️ **Defanged indicators.** Every domain, URL, email address and IP address outside the query blocks is defanged (for example `example[.]com`, `user[@]example[.]com`, `198.51.100[.]12`) so nothing is clickable.
- 🎭 **Fictional and real data.** In the log investigations (A Rap Beef, CloutHaus, A Scandal in Valdoria and Jojo's Hospital) the companies, people and attacker infrastructure are fictional data created by KC7. Real brand names such as Dior appear only as lures in those stories. The VirusTotal module uses real public VirusTotal reports, so its indicators belong to real malware. Do not visit them.
- 🧫 **No real systems.** All investigations were done inside KC7's own training data, not on any real network.
