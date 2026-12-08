# 🎤 Module 2: A Rap Beef: An Intro to Security Investigations

![Questions: 35 of 35](https://img.shields.io/badge/Questions-35%20of%2035-success?style=for-the-badge) ![Points: 950](https://img.shields.io/badge/Points-950-e36209?style=for-the-badge) ![Completed: 25 Nov 2026](https://img.shields.io/badge/Completed-25%20Nov%202026-555?style=for-the-badge)

[Back to the Security Analyst I index](README.md)


**Result:** 35 of 35 scored questions across two sections, 950 points, badge earned 25 Nov 2026.

**Learning goals set by KC7:** identify the parts of a phishing campaign, read security logs to find malicious activity, and investigate a basic intrusion. Topics: reconnaissance, dark web, phishing.

### 🎬 Scenario

I played a Security Analyst at OWL Records, a record label. OWL artist Dwake was in a public feud with Present, a rapper signed to a rival label, Dollar Currency Records (DCR). A contact tipped me off that DCR had hired a hacker who used the IP address 18.66.52[.]227 to look around the OWL Records website in early April 2024. My job was to find out what the hacker did and how far they got.

### 🗂️ Log sources used

| Table | What it holds | How I used it |
| --- | --- | --- |
| Employees | Staff names, roles, email addresses, device IPs, usernames | Found the CEO, the people targeted, and Dwake's device IP |
| InboundNetworkEvents | Requests made to the company website from outside | Saw what the hacker searched for and the password reset |
| PassiveDns | Which domains an IP address has pointed to | Turned the hacker's IP into their phishing domain |
| Email | Every email received, with sender, subject, link and security verdict | Found the phishing emails and who got them |
| OutboundNetworkEvents | Links clicked from inside the company network | Proved Dwake clicked the phishing link |
| AuthenticationEvents | Login attempts and their result | Proved the hacker logged in with Dwake's password |

### 🔍 Part 1: Account takeover using public information

**Step 1. Get to know the company.** I started by finding the CEO (Sean Crater) to get used to the Employees table.

```
Employees
| where role == "CEO"
```

**Step 2. Look at the hacker's activity on the website.** I filtered website traffic to the hacker's IP on 10 April 2024. This returned 19 requests.

```
InboundNetworkEvents
| where timestamp between (datetime("2024-04-10T00:00:00") .. datetime("2024-04-11T00:00:00"))
| where src_ip has "18.66.52.227"
| project url
```

Reading the URLs showed the hacker searching the site for OWL artists, mainly Dwake. They were looking for his email address, and they found it: dwake\_audrey[@]owl-records[.]com. They also searched for opinions on his music, which made the motive clear.

**Step 3. Spot the password reset.** The last URL the hacker visited contained a reset password parameter. To reset a password at OWL Records you answer security questions, such as your mother's maiden name and your childhood pet's name.

Dwake had given both answers away in a diss track: his mother's side of the family is named Washington, and his childhood pet was called Fluffy. I searched for those words in the hacker's requests:

```
InboundNetworkEvents
| where timestamp between (datetime("2024-04-10T00:00:00") .. datetime("2024-04-11T00:00:00"))
| where url has_any("washington", "fluffy")
| where src_ip has "18.66.52.227"
```

This returned the exact request where the hacker answered the security questions at owl-records[.]com/account/security-questions and reset Dwake's email password. With his email under their control, they also reset his Instagram password and posted an embarrassing picture the next day.

### 🔍 Part 2: The phishing campaign

After the Instagram incident, someone on the dark web threatened Present. My contact warned that DCR's next move would likely be phishing, so I went looking for it.

**Step 4. Turn the IP into a domain.**

```
PassiveDns
| where ip == "18.66.52.227"
```

The hacker's IP pointed to **betterlyrics4u[.]com**.

**Step 5. Find emails containing that domain.** I checked the Email table layout with take 10, saw that links sit in the link column, and searched it. This returned 13 phishing emails.

```
Email
| take 10

Email
| where link has "betterlyrics4u.com"
```

Most were sent from ghostwritersanonymous[@]protonmail[.]com and the rest from wemakebeatz[@]gmail[.]com.

**Step 6. Work out who was targeted.** I saved the email recipients in a variable and matched them against staff records.

```
let _targets = Email
| where link has "betterlyrics4u.com"
| distinct recipient;
Employees
| where email_addr in (_targets)
```

The campaign went mostly after staff with the role Rapper. One other role was hit: Lead Rapper, which is Dwake Audrey. His device IP is 10.10.0[.]5.

**Step 7. Read the email Dwake received.** Subject: "\[EXTERNAL\] RE: Need a ghostwriter for your next hit?". It was signed "ghostwriter" and linked to hxxp://betterlyrics4u[.]com/share/online/published/enter. The email security product gave it a verdict of **CLEAN**, so it reached his inbox.

**Step 8. Check whether he clicked.**

```
OutboundNetworkEvents
| where url == "http://betterlyrics4u.com/share/online/published/enter"
| where src_ip == "10.10.0.5"
```

He clicked at 2024-04-15T12:03:12Z and landed on a fake login page with a button reading "login to speak with ghost writer". It is very likely he typed in his username and password.

**Step 9. Check whether the stolen password was used.**

```
AuthenticationEvents
| where username == "dwaudrey"
| where src_ip == "18.66.52.227"
```

The hacker logged in from 18.66.52[.]227 at 2024-04-15T13:03:12Z, exactly one hour after the click. Result: **Successful Login**.

**Step 10. See what they did inside the account.**

```
InboundNetworkEvents
| where timestamp between (datetime("2024-04-12T00:00:00") .. datetime("2024-05-01T00:00:00"))
| where url has "dwaudrey"
| where src_ip has "18.66.52.227"
```

Ten requests showed the hacker searching Dwake's mailbox for damaging material and finally downloading it as **DwakesDirtySecrets.zip**.

### 🗺️ Attack chain at a glance

```mermaid
flowchart LR
    A["🔎 Recon<br/>Hacker browses OWL site<br/>finds Dwake's email"] --> B["🔑 Password reset<br/>Security questions answered<br/>from his own song"]
    B --> C["📱 Instagram takeover<br/>Embarrassing post"]
    A --> D["🌐 Infrastructure<br/>betterlyrics4u[.]com<br/>on the hacker's IP"]
    D --> E["🎣 Phishing<br/>13 emails to OWL rappers<br/>all marked CLEAN"]
    E --> F["🖱️ Click<br/>Dwake opens the link<br/>15 Apr 12:03"]
    F --> G["🚪 Login<br/>Stolen password used<br/>one hour later"]
    G --> H["📦 Theft<br/>DwakesDirtySecrets.zip<br/>downloaded"]
    classDef bad fill:#fde2e1,stroke:#dc3545,color:#000;
    class H bad;
```

### ⏱️ Attack timeline

| When (UTC) | What happened | Evidence |
| --- | --- | --- |
| 10 Apr 2024 | Hacker browses the OWL website for artist details and finds Dwake's email address | InboundNetworkEvents, 19 requests |
| 10 Apr 2024 | Hacker answers Dwake's security questions with details from his song and resets his password | InboundNetworkEvents, security questions URL |
| 11 Apr 2024 | Dwake's Instagram is taken over through his email and an embarrassing picture is posted | Scenario |
| Before 15 Apr | Domain betterlyrics4u[.]com set up on the hacker's IP | PassiveDns |
| Mid Apr 2024 | 13 phishing emails sent to OWL rappers, all marked CLEAN | Email |
| 15 Apr 12:03:12 | Dwake clicks the phishing link from 10.10.0[.]5 | OutboundNetworkEvents |
| 15 Apr 13:03:12 | Hacker logs into Dwake's account from 18.66.52[.]227 | AuthenticationEvents |
| After the login | Hacker searches the mailbox and downloads DwakesDirtySecrets.zip | InboundNetworkEvents, 10 requests |

### 🚩 Indicators of compromise

| Type | Value |
| --- | --- |
| Attacker IP | 18.66.52[.]227 |
| Phishing domain | betterlyrics4u[.]com |
| Phishing URL | hxxp://betterlyrics4u[.]com/share/online/published/enter |
| Sender | ghostwritersanonymous[@]protonmail[.]com |
| Sender | wemakebeatz[@]gmail[.]com |
| Email subject | \[EXTERNAL\] RE: Need a ghostwriter for your next hit? |
| Stolen file | DwakesDirtySecrets.zip |

### 🎯 MITRE ATT&CK mapping

| Tactic | Technique | What the attacker did |
| --- | --- | --- |
| Reconnaissance | T1594 Search Victim Owned Websites | Searched the OWL Records site for artist details |
| Reconnaissance | T1589.002 Gather Victim Identity Information: Email Addresses | Found Dwake's email address |
| Resource Development | T1583.001 Acquire Infrastructure: Domains | Set up betterlyrics4u[.]com |
| Resource Development | T1585.002 Establish Accounts: Email Accounts | Used Proton Mail and Gmail sender accounts |
| Persistence | T1098 Account Manipulation | Reset Dwake's password through security questions |
| Initial Access | T1566.002 Phishing: Spearphishing Link | Sent ghostwriter themed emails with a fake login link |
| Execution | T1204.001 User Execution: Malicious Link | Dwake clicked the link |
| Initial Access, Defense Evasion | T1078 Valid Accounts | Logged in with Dwake's stolen password |
| Collection | T1114.002 Email Collection: Remote Email Collection | Searched Dwake's mailbox |
| Collection | T1560 Archive Collected Data | Bundled the material into a zip file |

### 🛡️ Why the attack worked and what I would recommend

| Weakness | Recommendation |
| --- | --- |
| Password resets relied on security questions whose answers were public | Replace security questions with MFA based recovery, and train public facing staff not to share personal details that unlock accounts |
| No MFA, so a stolen password was enough to log in | Enforce MFA for all accounts, with phishing resistant methods for high profile staff |
| The email filter marked all 13 phishing emails CLEAN | Block or quarantine links to newly seen domains and free mail senders that impersonate business contacts |
| A login from an external IP one hour after a click raised no alarm | Alert on logins from a new external IP shortly after a user clicks a link from an external email |
| The attacker IP was already known from Part 1 | Block known attacker IPs and their domains at the firewall and proxy as soon as they are found |

### 🔎 Next queries to scope the incident

The game only asked about Dwake. In a real SOC I would next check whether any other targeted rapper clicked the link or had a login from the attacker. These queries are my own follow up and were not part of the graded answers:

```
let phish_links = Email
| where link has "betterlyrics4u.com"
| distinct link;
let victim_ips = Email
| where link has "betterlyrics4u.com"
| join kind=inner (Employees) on $left.recipient == $right.email_addr
| distinct ip_addr;
OutboundNetworkEvents
| where url in (phish_links)
| where src_ip in (victim_ips)

AuthenticationEvents
| where src_ip == "18.66.52.227"
| summarize attempts = count() by username, result
```

### 📚 What I learned

- **Oversharing is an attack surface.** One verse gave away two security answers. Personal details in public are part of the risk picture.
- **Email filters miss things.** A CLEAN verdict does not mean safe. Analysts still have to check what reached inboxes.
- **The pivot chain works.** One IP led to a domain, 13 emails, the targeted people, a click, a login and the stolen file.
- **Time gaps tell a story.** A login exactly one hour after a click is a strong sign of stolen credentials being tested.

---

[Back to the Security Analyst I index](README.md)
