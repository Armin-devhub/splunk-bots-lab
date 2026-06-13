# Splunk Threat Investigation — Boss of the SOC (BOTSv1)

A hands-on SOC-analyst investigation in **Splunk Enterprise**, reconstructing a real
intrusion from **33 million log events** using **SPL** (Splunk's search language) and
mapping the attack to the **Cyber Kill Chain**.

The data is **[Splunk Boss of the SOC v1 (BOTSv1)](https://github.com/splunk/botsv1)** —
a public training dataset published by Splunk's security team: a frozen archive of every
log a deliberately-built lab company ("Wayne Enterprises") produced while a red team
attacked it in August 2016. This project works **Scenario 1: the APT web-defacement** by
the threat group **Po1s0n1vy**.

> This is the **SIEM-investigation / threat-hunting** layer of my SOC portfolio. It sits
> alongside my [Wazuh SIEM lab](https://github.com/Armin-devhub/wazuh-siem-lab) (detection
> engineering) and [IOC enrichment tool](https://github.com/Armin-devhub/ioc-enrichment-tool)
> (triage automation).

![Brute-force login attempts grouped by source IP](screenshots/brute-force-by-ip.png)

*Catching the attack: POST login attempts to the Joomla admin, grouped by source IP — the brute-force hosts stand out immediately.*

---

## What this project demonstrates

| Skill | How |
|---|---|
| **Splunk / SPL** | `search`, `stats`, `sort`, `rex`, `eval`, `table`, `match()`, `cidrmatch()`, field extraction |
| **Threat hunting** | Reconstructed a full intrusion from raw logs across multiple data sources |
| **Cyber Kill Chain** | Mapped every finding to a kill-chain stage (recon → exploitation → actions on objectives) |
| **Log analysis** | Worked HTTP/network capture, Suricata IDS, firewall, and Windows/Sysmon sourcetypes |
| **Analyst tradecraft** | Corroboration over single signals; distinguishing scan noise from real logins |
| **IOC extraction** | Pulled attacker IPs, compromised credentials, malware, and defacement artifacts |

---

## The investigation, by Kill Chain stage

**Victim web server:** `192.168.250.70` (`imreallynotbatman.com`) · **Attacker:** `40.80.148.42` · **Staging/brute-force host:** `23.22.63.114`

### 1️⃣ Reconnaissance — automated vulnerability scan
One source, `40.80.148.42`, sent **17,483** HTTP requests to the web server — far more than
any legitimate client. Inspecting its **51 distinct User-Agents** revealed attack payloads
signed `acunetix_wvs_security_test` (the **Acunetix** scanner) plus SQL-injection
(`(select(0)from(select(sleep(9)))v)`) and command-injection (`$(nslookup ...)`) probes.

```spl
index=botsv1 imreallynotbatman.com sourcetype=stream:http
| stats count by src_ip
| sort -count
```

### 2️⃣ Exploitation — credential brute force
`23.22.63.114` submitted **412 distinct passwords in ~90 seconds (~4.6/sec)** against the
Joomla admin login — clearly automated. The successful password was found with a behavioral
tell: every guess appears once, but **`batman` appears twice** — a reused password is one
that worked.

```spl
index=botsv1 sourcetype=stream:http http_method=POST form_data=*passwd*
| rex field=form_data "passwd=(?<password>[^&]+)"
| stats count by password
| sort -count
```

![Cracked password — batman appears twice](screenshots/cracked-password.png)

*Every brute-forced password was tried once — except `batman`, tried twice. A reused password is a successful one. Compromised account: `admin` / `batman`.*

**Analyst note — corroboration, not a single signal:** a count of 2 alone proves nothing
(a login/logout/relogin would do that too). The verdict rests on four signals that all agree:
**(1)** rate — 412 passwords in 90s is non-human; **(2)** source — 100% of login attempts
came from external IPs, zero internal, so no legitimate admin exists in the window;
**(3)** the passwords are a dictionary; **(4)** the `batman` submissions came from the same
hosts that ran the scan and brute force.

### 3️⃣ Installation / Login — the handoff
The two `batman` submissions came from **two different attacker IPs, 92 seconds apart**:
`23.22.63.114` cracked it (05:46:33), then `40.80.148.42` logged in directly with the
known password (05:48:05). A key distinction: of `40.80.148.42`'s 1,094 POSTs to the admin
page, only **1** was a real login — the other **1,093** were Acunetix scan payloads.
*Counting requests counts the wrong thing; you must inspect what the request contained.*

```spl
index=botsv1 sourcetype=stream:http http_method=POST administrator src_ip=40.80.148.42
| eval kind=if(match(form_data,"passwd"),"real login","scanner payload")
| stats count by kind
```

### 4️⃣ Installation & Actions on Objectives — malware, then defacement
**~4 minutes after the login**, the attacker `40.80.148.42` transferred the Po1s0n1vy
malware **`3791.exe`** to the web server `192.168.250.70` (caught by the FortiGate firewall,
Suricata IDS, and web capture at ~05:52); it then **executed on the host at 05:56** (Sysmon,
69 events). Shortly after, the compromised server reached **out** to `23.22.63.114` and
pulled down **`poisonivy-is-coming-for-you-batman.jpeg`** — the image that defaced the
homepage and the Po1s0n1vy group's calling card. That single malware filename appears across
**five log sources at once** — the essence of a SIEM: one indicator, every defensive layer.

```
05:48  40.80.148.42 logs in  →  05:52 uploads 3791.exe  →  05:56 it runs  →  06:06 defacement pulled
```

```spl
index=botsv1 sourcetype=stream:http poisonivy
| table _time src_ip dest_ip http_method uri_path
| sort _time

index=botsv1 3791.exe
| stats count by sourcetype
```

![One IOC across five log sources](screenshots/cross-layer-3791.png)

*The malware `3791.exe` seen simultaneously in Sysmon, the FortiGate firewall, Suricata IDS, and web traffic — one indicator correlated across the whole stack.*

---

## Indicators of Compromise (IOCs)

| Type | Value | Role |
|---|---|---|
| IP | `40.80.148.42` | Acunetix scan + successful login |
| IP | `23.22.63.114` | Credential brute force + defacement staging |
| Account | `admin` / `batman` | Compromised Joomla admin |
| Tool | Acunetix WVS | Reconnaissance scanner |
| Malware | `3791.exe` | Po1s0n1vy payload |
| File | `poisonivy-is-coming-for-you-batman.jpeg` | Defacement image |
| Target | `192.168.250.70` (`imreallynotbatman.com`) | Victim web server |

---

## Reproduce it

> Requires Splunk Enterprise (free) on Windows/Linux/macOS.

```powershell
# 1. Install Splunk Enterprise (free 60-day trial -> perpetual Splunk Free)
#    https://www.splunk.com/en_us/download/splunk-enterprise.html

# 2. Download the BOTSv1 pre-indexed dataset (~6 GB) and unpack into Splunk's apps folder
tar -xzf botsv1_data_set.tgz -C "C:\Program Files\Splunk\etc\apps"

# 3. Restart Splunk so it loads the data
& "C:\Program Files\Splunk\bin\splunk.exe" restart

# 4. In Splunk Web (http://localhost:8000), Search & Reporting, time range = All time:
#    index=botsv1
#    Then run the SPL in this report. Full hunt-by-hunt detail is in investigation-notes.md.
```

Dataset download links: [BOTSv1 (full + attack-only)](https://github.com/splunk/botsv1).
**Note:** the data is from August 2016, so always set the time picker to **All time**.

---

## Lessons learned (honest notes)

- **A weak signal is a lead, not a verdict.** The whole investigation turned on *corroborating*
  signals rather than trusting any single count.
- **Counting events ≠ understanding events.** A raw POST count mixed a vulnerability scan in
  with real logins; the truth needed the `form_data` content, not the count.
- **Field extraction depends on the right add-on.** The Windows Security & Sysmon logs are
  present and keyword-searchable, but their structured fields (`Image`, `EventCode`, …) only
  extract cleanly with the Splunk Sysmon/Windows Technology Add-ons (not installed here), so
  the investigation is built on the network sources, which parse out of the box.

---

## Repo structure

```
splunk-bots-lab/
  README.md                # this report
  investigation-notes.md   # detailed hunt-by-hunt findings + every SPL query
  screenshots/             # evidence from the Splunk UI
```

## Tech stack

Splunk Enterprise 10.2 · SPL · Splunk Stream · Suricata · Sysmon · FortiGate · Cyber Kill Chain · MITRE ATT&CK (T1595, T1110, T1105)

---

*Investigated by Armi Fahim as part of a SOC-analyst portfolio, using the public Splunk
Boss of the SOC v1 training dataset. Safe, synthetic lab data — no real systems involved.*
