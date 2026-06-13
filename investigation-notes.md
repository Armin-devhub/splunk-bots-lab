# Investigation Notes — Operation Po1s0n1vy (BOTSv1)

**Analyst:** Armi Fahim
**Dataset:** Splunk BOTSv1 (Boss of the SOC v1) — Wayne Enterprises, August 2016
**Scenario:** The public website `imreallynotbatman.com` was defaced by the threat group **Po1s0n1vy**. Reconstruct the intrusion and extract indicators of compromise (IOCs), mapped to the **Cyber Kill Chain**.

---

## Key entities

| Role | Value |
|---|---|
| Victim web server | `192.168.250.70` (`imreallynotbatman.com`) |
| Primary attacker | `40.80.148.42` |
| Secondary attacker infra | `23.22.63.114` |

---

## Findings by Kill Chain stage

### 1. Reconnaissance
**Finding:** A single source, `40.80.148.42`, sent **17,483** HTTP requests to the web server `192.168.250.70` — orders of magnitude more than any legitimate client. This is the attacker probing the target.

**SPL:**
```spl
index=botsv1 imreallynotbatman.com sourcetype=stream:http
| stats count by src_ip
| sort -count
```

**IOCs:** `40.80.148.42` (attacker), `192.168.250.70` (target), `23.22.63.114` (related infra).

---

### 2. Reconnaissance — scanning tool
**Finding:** Filtering the attacker's web traffic by User-Agent revealed **51 distinct User-Agent strings**. ~17,420 requests used a single spoofed Chrome string (the brute-force tool), but dozens of one-off entries carried attack payloads whose signature `acunetix_wvs_security_test` identifies the scanner as **Acunetix Web Vulnerability Scanner**. The payloads also show the scanner testing for **SQL injection** (`(select(0)from(select(sleep(9)))v)`, `-1 OR 2+...`) and **command injection** (`$(nslookup ...)`).

**SPL:**
```spl
index=botsv1 sourcetype=stream:http src_ip=40.80.148.42
| stats count by http_user_agent
| sort -count
```

**IOC / TTP:** Scanner = **Acunetix**; automated web-app vulnerability scanning (SQLi, command injection).

---

### 3. Delivery / Exploitation — credential brute force
**Finding:** A raw count of POSTs to the admin page is misleading — it conflates the **vulnerability scan** with real **logins**. Splitting each host's POSTs by whether the request actually carried a password (`form_data` contains `passwd`):

| src_ip | real logins (passwd) | scanner payloads (no passwd) | role |
|---|---|---|---|
| `23.22.63.114` | **412** | 0 | credential brute force |
| `40.80.148.42` | **1** | 1,093 | Acunetix scan + one surgical login |

So the actual credential brute force was **412 password attempts from `23.22.63.114`**; the 1,094 POSTs from `40.80.148.42` were overwhelmingly Acunetix injection payloads (consistent with its 51 scanner User-Agents in Finding #2) plus a single real login.

**SPL (the distinction that matters — counting requests counts the wrong thing):**
```spl
index=botsv1 sourcetype=stream:http http_method=POST administrator src_ip=40.80.148.42
| eval kind=if(match(form_data,"passwd"),"real login","scanner payload")
| stats count by kind
```

**IOC / TTP:** Brute-force authentication (**MITRE T1110**) from `23.22.63.114` (412 attempts); `40.80.148.42` ran the Acunetix scan and the single successful login.

---

### 4. Exploitation — successful credential & account compromise
**Finding:** Extracting `passwd=` from every login submission shows a brute-force wordlist (each password tried once) with one exception: **`batman`**, submitted **twice** — a reused password is a password that worked. Checking *who* submitted it reveals a two-host relay:
- `2016-08-11 05:46:33` — `23.22.63.114` submits `admin` / `batman` (the credential brute force reaches the correct password — 412 attempts from this host).
- `2016-08-11 05:48:05` — `40.80.148.42` submits `admin` / `batman` (~92 s later, the main attacker logs in directly with the now-known password).

**SPL:**
```spl
index=botsv1 sourcetype=stream:http http_method=POST form_data=*passwd*
| rex field=form_data "passwd=(?<password>[^&]+)"
| stats count by password
| sort -count
```

**Analyst note:** the query is not scoped to the attacker IPs, but that is safe here — the only password submissions in the window come from the two attacker hosts, and the detection signal is the *repeat count* (a password tried >1× succeeded), independent of identity. Confirming identity additionally exposed the 23.22.63.114 → 40.80.148.42 handoff.

**Corroboration (why a count of 2 is sufficient *here*):** the repeat count is only the lead — the verdict rests on four independent signals that all agree:
1. **Rate** — `23.22.63.114` tried **412 distinct passwords in 1.5 min (~275/min, ~4.6/sec)**: automated, not human.
2. **Source** — **100% of login attempts came from external IPs**; zero internal (`192.168.x`) logins, so no legitimate admin exists in the window.
3. **Wordlist** — the passwords are a dictionary (`dave, baby, august, cool, sammy, rock`, …).
4. **Attribution** — both `batman` submissions come from the same external hosts that ran the Acunetix scan and the brute force.

**IOCs / facts:** Compromised account `admin`; password **`batman`**; credential brute force from `23.22.63.114`; successful interactive login from `40.80.148.42`.

---

### 5. Installation — malware delivery & execution (`3791.exe`)
**Finding:** ~4.5 minutes after the successful login, the attacker delivered a payload. The Po1s0n1vy malware **`3791.exe`** was transferred from `40.80.148.42` (the host that had just logged in) to the web server `192.168.250.70`, then executed on the host. Network sensors caught the transfer; host logs caught the execution:

| Time (2016-08-11) | Source | Evidence |
|---|---|---|
| 05:48:05 | stream:http | `40.80.148.42` logs in with `admin`/`batman` |
| 05:52:45 | FortiGate (`fgt_utm`) | firewall observes file `3791.exe` (monitored) |
| 05:52:47 | Suricata + stream:http | `40.80.148.42` → `192.168.250.70` transferring `3791.exe` |
| 05:56:18 | Windows Security (3) + Sysmon (69) | `3791.exe` executes on the host |

**How the malware was discovered (no prior knowledge of the filename):** pivoting from known facts (attacker IP, server, post-login timeframe), ask the firewall whether *any* executable crossed the network — a web server receiving an `.exe` is inherently abnormal:
```spl
index=botsv1 sourcetype=fgt_utm filename="*.exe"
| stats count by filename
```
This returns exactly one file — `3791.exe` — which the firewall logged transferring `40.80.148.42 → 192.168.250.70`. The Suricata IDS independently narrates the whole intrusion via its alert signatures (Acunetix scan, SQLi, XSS, Shellshock):
```spl
index=botsv1 sourcetype=suricata (src_ip=192.168.250.70 OR dest_ip=192.168.250.70)
| stats count by alert.signature | sort -count
```

**IOC / TTP:** Ingress tool transfer / malware delivery (**MITRE T1105**); payload `3791.exe` delivered by `40.80.148.42`, discovered via firewall file-transfer logging.

---

### 6. Actions on Objectives — website defacement
**Finding:** The compromised web server `192.168.250.70` made outbound **GET** requests to attacker/staging host `23.22.63.114` for **`poisonivy-is-coming-for-you-batman.jpeg`** (2016-08-11 ~06:06 and ~06:13) — the image used to deface `imreallynotbatman.com`. The filename is the Po1s0n1vy group's calling card. The same host (`23.22.63.114`) that ran the credential brute force also **staged the defacement payload**.

**SPL:**
```spl
index=botsv1 sourcetype=stream:http poisonivy
| table _time src_ip dest_ip http_method uri_path
| sort _time
```

**Cross-layer correlation:** the Po1s0n1vy malware `3791.exe` appears across **Sysmon (69), FortiGate firewall, Suricata IDS, and web (stream:http)** — one indicator, every defensive layer:
```spl
index=botsv1 3791.exe | stats count by sourcetype
```

**IOCs:** defacement image `poisonivy-is-coming-for-you-batman.jpeg` (staged on `23.22.63.114`); malware `3791.exe`.

**Tooling note:** the Windows Security and Sysmon logs are present and keyword-searchable, but their structured fields (`Image`, `ParentImage`, `EventCode`, …) are **not auto-extracted** because the Splunk Add-on for Sysmon / Windows TA was not installed. The network sources (`stream:http`, `suricata`, `fgt_*`) parse cleanly out of the box, so the investigation is built on those. *(Real-world lesson: field extraction depends on the matching Technology Add-on.)*

---

<!-- more findings appended as the investigation progresses -->
