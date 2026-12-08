# 📸 Module 3: CloutHaus: Social Media leads to Compromise

![Questions: 34 of 34](https://img.shields.io/badge/Questions-34%20of%2034-success?style=for-the-badge) ![Points: 1,170](https://img.shields.io/badge/Points-1%2C170-d63384?style=for-the-badge) ![Completed: 26 Nov 2026](https://img.shields.io/badge/Completed-26%20Nov%202026-555?style=for-the-badge)

[Back to the Security Analyst I index](README.md)


**Result:** 34 of 34 questions across two sections, 1,170 points, finished 26 Nov 2026.

**Learning goals set by KC7:** spot phishing and spear phishing, recognise social engineering, investigate malicious email forwarding rules, use KQL to investigate an incident, understand what MFA stops and what happens without it, and see how oversharing online feeds targeted attacks.

### 🎬 Scenario

Afomiya Storm is a fashion and lifestyle influencer in Washington, D.C. who has just joined CloutHaus, a brand management company, as an Influencer Partner. Her Instagram is very public and lists her personal Gmail for brand deals. A fake Dior collaboration email lands in her inbox, she clicks, and an attacker gets into her company account. My job was to trace the phishing attack, find out how the intruder got in, and work out what they took.

### 🗂️ Log sources used

| Table | How I used it |
| --- | --- |
| Employees | Found her work email, username (afstorm), role, and that MFA was turned off on her company account |
| Email | Found the fake Dior email and, later, the emails forwarded out of her mailbox |
| OutboundNetworkEvents | Proved she clicked the phishing link |
| PassiveDns | Mapped the attacker's IPs to their domains |
| AuthenticationEvents | Found the attacker's successful login and later failed attempts |
| InboundNetworkEvents | Read the attacker's searches on the CloutHaus website |

### 🔍 Part 1: Got Clout? How the attacker got in

**Step 1. Social engineering through Instagram.** During an Instagram Stories Q&A, a follower asked questions that were really her security questions. The attacker then tried to reset her personal email password using the answers (Lalibela and Kidus). It failed because her personal email sent a code to her phone. MFA saved that account.

**Step 2. Learn about the target inside the company.** I started with the Employees table.

```
Employees
| take 10

Employees
| summarize count() by company_domain

Employees
| where name contains "afomiya"
| distinct mfa_enabled
```

Her work email is afomiya\_storm[@]clouthaus[.]com and her role is Influencer Partner. Her company account had **MFA turned off**, the opposite of her personal email.

**Step 3. Find the fake Dior email.**

```
Email
| where recipient == "afomiya_storm@clouthaus.com"
| where subject contains "DIOR" or links contains "dior"
```

The email came from collabs[@]dior-partners[.]com with the subject "\[EXTERNAL\] Exclusive Partnership Opportunity with Dior". The link pointed to hxxps://super-brand-offer[.]com/login, a fake login page.

**Step 4. Confirm the click.**

```
OutboundNetworkEvents
| where url contains "https://super-brand-offer.com/login"
```

She clicked at 2025-04-03T11:20:00Z and typed her username, afstorm, into the fake page.

**Step 5. Map the attacker's infrastructure.**

```
PassiveDns
| where domain contains "super-brand-offer.com"

PassiveDns
| where ip contains "198.51.100.12"
| distinct domain
```

The phishing domain lives on 198.51.100[.]12, which hosts three domains: super-brand-offer[.]com, dior-partners[.]com and influencer-deals[.]net. One server, three fake brand sites.

**Step 6. The damage outside work.** Because she reused passwords, the attacker also took over her Instagram and messaged her followers asking them to send money for fake investment deals. From her posts, a reverse image search of her apartment view gave away her building (The Apartments at City Center), and a close up photo of her keys let the attacker into her mailbox. She recovered by changing every password, stopping password reuse and turning on MFA.

### 🔍 Part 2: Inside the Clout Breach, what the attacker did

**Step 7. Find the attacker's login.**

```
AuthenticationEvents
| take 5
| getschema

AuthenticationEvents
| where username == "afstorm"
| project timestamp, src_ip, user_agent, result
| sort by timestamp asc
```

At 2025-04-03 12:20:00 UTC, exactly one hour after her click, there was a **successful login** from **182.45.67[.]89**. The browser was Internet Explorer 5 on Windows Server 2003 (user agent "MSIE 5.0; Windows NT 5.2"), software over 20 years old that no real user runs today. The IP geolocates to Jinan, Shandong, China. On 7 April a second outside IP, 109.52.231[.]254, made several login attempts that all failed.

**Step 8. Pivot from the login IP.**

```
search "109.52.231.254"
| summarize count() by $table

PassiveDns
| where ip contains "182.45.67.89"
| distinct domain
```

182.45.67[.]89 hosts influencer-deals[.]net and dior-partners[.]com, the same domains as the phishing server. That links the login to the phishing campaign.

**Step 9. Read the attacker's searches on the company site.**

```
InboundNetworkEvents
| where src_ip == "182.45.67.89"
| where url has "search"
| project timestamp, src_ip, user_agent, url
| sort by timestamp asc

InboundNetworkEvents
| where user_agent has "MSIE 5.0"
| project timestamp, src_ip, url
| sort by timestamp asc
```

The searches showed targeted stalking: how to hack her location, her home address "for a friend", her Venmo transaction history, and a fake birthday party to lure her somewhere.

**Step 10. Find what left the mailbox.**

```
Email
| where sender == "afomiya_storm@clouthaus.com"
| where recipient !endswith "@clouthaus.com"
| where timestamp >= datetime(2025-04-03 12:20)
| project timestamp, sender, recipient, subject
| sort by timestamp asc
```

A forwarding rule was sending her mail to **noreply[@]influencer-deals[.]net**. On 8 April 2025, starting at 15:50 UTC, 21 emails were forwarded in a few minutes, including her direct deposit form, a passport scan, a bank statement and year end tax documents. The forwarding kept working without the attacker needing to log in again.

**Conclusion.** The attacker's goal was all of it: identity theft, financial fraud, spying on her brand contacts, and long term access.

### 🗺️ Attack chain at a glance

```mermaid
flowchart LR
    A["📸 Instagram Q&A<br/>Security answers<br/>harvested"] --> B["🛑 Personal email reset<br/>blocked by MFA"]
    A --> C["🎣 Fake Dior email<br/>collabs[@]dior-partners[.]com"]
    C --> D["🖱️ Click<br/>3 Apr 11:20"]
    D --> E["🚪 Login with no MFA<br/>182.45.67[.]89<br/>Internet Explorer 5"]
    E --> F["🕵️ Stalking searches<br/>location, address, Venmo"]
    E --> G["📤 Forwarding rule<br/>21 sensitive emails out"]
    classDef good fill:#d1e7dd,stroke:#198754,color:#000;
    classDef bad fill:#fde2e1,stroke:#dc3545,color:#000;
    class B good;
    class G bad;
```

### ⏱️ Attack timeline

| When (UTC) | What happened | Evidence |
| --- | --- | --- |
| Before joining CloutHaus | Instagram Q&A harvests security answers; personal email reset blocked by MFA | Scenario, authentication screenshot |
| 3 Apr 2025 11:20:00 | She clicks the fake Dior link and enters her username | OutboundNetworkEvents |
| 3 Apr 2025 12:20:00 | Attacker logs in from 182.45.67[.]89 using Internet Explorer 5 | AuthenticationEvents |
| During the compromise | Attacker searches the CloutHaus site for her location, address and Venmo history | InboundNetworkEvents |
| 7 Apr 2025 | Failed login attempts from 109.52.231[.]254 | AuthenticationEvents |
| 8 Apr 2025 15:50 onward | 21 sensitive emails forwarded to noreply[@]influencer-deals[.]net | Email |

### 🚩 Indicators of compromise

| Type | Value |
| --- | --- |
| Phishing sender | collabs[@]dior-partners[.]com |
| Phishing URL | hxxps://super-brand-offer[.]com/login |
| Domains | super-brand-offer[.]com, dior-partners[.]com, influencer-deals[.]net |
| Phishing server IP | 198.51.100[.]12 |
| Attacker login IP | 182.45.67[.]89 (Jinan, China) |
| Other suspicious IP | 109.52.231[.]254 (failed logins) |
| User agent | MSIE 5.0; Windows NT 5.2 |
| Forwarding address | noreply[@]influencer-deals[.]net |

### 🎯 MITRE ATT&CK mapping

| Tactic | Technique | What the attacker did |
| --- | --- | --- |
| Reconnaissance | T1593.001 Search Open Websites/Domains: Social Media | Studied her Instagram posts and Q&A |
| Reconnaissance | T1598 Phishing for Information | Asked security question answers disguised as fan questions |
| Reconnaissance | T1594 Search Victim Owned Websites | Searched the CloutHaus site for her address and accounts |
| Resource Development | T1583.001 Acquire Infrastructure: Domains | Registered three fake brand domains |
| Initial Access | T1566.002 Phishing: Spearphishing Link | Sent the fake Dior collaboration email |
| Execution | T1204.001 User Execution: Malicious Link | She clicked the link |
| Initial Access | T1078 Valid Accounts | Logged in with her stolen password, no MFA in the way |
| Resource Development | T1586.001 Compromise Accounts: Social Media Accounts | Took over her Instagram to scam followers |
| Collection | T1114.003 Email Collection: Email Forwarding Rule | Forwarded her sensitive emails to an outside address |

### 🛡️ Why the attack worked and what I would recommend

| Weakness | Recommendation |
| --- | --- |
| MFA was off on her company account, though her personal email had it | Make MFA mandatory for every company account before first login |
| Password reuse let one stolen password open Instagram too | Train staff to use a password manager and unique passwords |
| Mail could be auto forwarded to any outside address | Block automatic forwarding to external domains and alert when a new inbox rule is created |
| A login from a 20 year old browser in another country raised no alarm | Alert on legacy user agents and logins from new countries, and block legacy browsers at sign in |
| Public posts revealed security answers, her building and her keys | Coach public facing staff on what not to share, and stop using security questions for account recovery |

### 📚 What I learned

- **MFA is the difference.** The same attacker failed against her MFA protected personal email and walked into her company email that had none.
- **Shared infrastructure ties a case together.** The login IP and the phishing server hosted the same domains, which proved one actor was behind both.
- **Forwarding rules are quiet persistence.** Changing the password is not enough. Inbox rules must be checked and removed as part of every account compromise response.
- **Old user agents are a cheap, strong signal.** Nobody legitimately signs in with Internet Explorer 5 in 2025.

---

[Back to the Security Analyst I index](README.md)
