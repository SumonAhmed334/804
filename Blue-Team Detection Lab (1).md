# Blue-Team Detection Lab — Suricata, iptables, Wazuh, Sysmon

Dec 25, 2026 · @Sumon Ahmed

## Lab topology & ground rules

Everything runs on the isolated `192.168.102.0/24` network. For the malware and attack steps, nothing should reach your host or the internet.

| Host | IP | Role | Key software |
| --- | --- | --- | --- |
| node1 | 192.168.102.41 | IDS/IPS sensor | Suricata |
| node2 | 192.168.102.42 | SIEM manager | Wazuh manager + indexer + dashboard |
| win11-a | 192.168.102.43 | Victim endpoint | Windows 11, Wazuh agent, Sysmon |
| win11-b | 192.168.102.44 | Attacker / 2nd victim | Windows 11 (RDP attacker; injection target) |

All Wazuh agents enroll to the manager on **node2 (192.168.102.42)**.

**Ground rules**

- Snapshot each Windows victim VM before any detonation so you can roll back cleanly.
- For Task 3a (live malware), set the victim VM’s NIC to host-only or an internal-only network — not bridged, not NAT’d to the internet, not shared with your host. Revert the snapshot afterward.
- Keep the brute-force, injection and malware steps strictly inside this lab. They are detection exercises; the telemetry they generate is the graded deliverable.
- Validate every rule offline (`suricata -T`, `wazuh-logtest`) before the live trigger, so you prove the rule fired — not luck.

## Task 1a — Custom Suricata signature → alert (node1)

Turn an IOC from your threat-intel report into a Suricata rule, trigger it, and show the alert in `fast.log` / `eve.json`. Replace my placeholder IOCs with the real ones from your report.

**Example IOCs used below:** bad IP `203.0.113.66`, C2 domain `evil-c2.example`, malicious URI `/gate.php`.

**1. Write the rule(s)** in `/etc/suricata/rules/local.rules`:

```
# IP IOC — any traffic to the known-bad host
alert ip any any -> 203.0.113.66 any (msg:"THREATINTEL outbound to known-bad IP"; sid:1000001; rev:1;)

# DNS IOC — query for the C2 domain
alert dns any any -> any any (msg:"THREATINTEL DNS query for C2 domain"; dns.query; content:"evil-c2.example"; nocase; sid:1000002; rev:1;)

# HTTP IOC — request to the malicious URI
alert http any any -> any any (msg:"THREATINTEL HTTP request to malicious URI"; flow:established,to_server; http.uri; content:"/gate.php"; nocase; sid:1000003; rev:1;)

# TLS IOC — SNI match (for HTTPS C2)
alert tls any any -> any any (msg:"THREATINTEL TLS SNI match C2 domain"; tls.sni; content:"evil-c2.example"; nocase; sid:1000004; rev:1;)
```

Rules of thumb: `sid` must be unique (1000000+ is the local range), `msg` is what shows in the alert, pick the protocol keyword (`http.uri`, `dns.query`, `tls.sni`) that matches how the IOC actually appears on the wire.

**2. Make sure the file is loaded.** In `/etc/suricata/suricata.yaml`, under `rule-files:` include `- local.rules`. Then validate syntax — this parses rules without running:

```
suricata -T -c /etc/suricata/suricata.yaml -v
```

You want `Configuration provided was successfully loaded` and a non-zero rule count.

**3. Run Suricata (IDS mode)** on the interface that sees the traffic:

```
systemctl restart suricata          # or: suricata -c /etc/suricata/suricata.yaml -i ens18
grep -c 'rules' /var/log/suricata/suricata.log   # confirm rules loaded
```

**4. Trigger the event** from the victim (or node1 itself) — in the lab only:

```
nslookup evil-c2.example
curl --max-time 5 http://203.0.113.66/gate.php
curl --max-time 5 http://evil-c2.example/gate.php
```

**5. Confirm the alert** — this is the full-marks screenshot:

```
tail -f /var/log/suricata/fast.log
tail -f /var/log/suricata/eve.json | jq 'select(.event_type=="alert") | {sid:.alert.signature_id, msg:.alert.signature, src:.src_ip, dst:.dest_ip}'
```

The `fast.log` line shows your `msg` and `sid` with source/dest IPs. Screenshot both the rule and the triggered alert.

## Applied rules — the two threat-intel reports

Report-sourced versions of the Task 1a signature. Swap these in for the placeholder IOCs above.

### BlackCat (ALPHV) — marked IOC: the onion portal host

[Unit 42 — BlackCat Ransomware](https://unit42.paloaltonetworks.com/blackcat-ransomware/)

This report publishes almost no clear-web IOCs — no IPs, domains or hashes; it only states that the C2 domains are covered by DNS signatures without listing them. The one concrete network indicator is the Tor negotiation-portal host.

**IOC used →** `2cuqgeerjdba2rhdiviezodpu3lc4qz2sjf4qin6f7std2evleqlzjid.onion` (the `?access-key=` value is per-victim, so match the host, not the full URL).

```
alert http any any -> any any (msg:"THREATINTEL BlackCat onion portal host (Unit42)"; flow:established,to_server; http.host; content:"2cuqgeerjdba2rhdiviezodpu3lc4qz2sjf4qin6f7std2evleqlzjid.onion"; nocase; sid:1000010; rev:1; reference:url,unit42.paloaltonetworks.com/blackcat-ransomware/;)
```

Lab trigger — a direct `.onion` won’t resolve without Tor, so feed Suricata the host string with a crafted Host header:

```
curl --max-time 5 -H "Host: 2cuqgeerjdba2rhdiviezodpu3lc4qz2sjf4qin6f7std2evleqlzjid.onion" http://192.168.102.41/
```

**Honest caveat for your write-up:** real Tor traffic is encrypted, so this host would not appear on the wire in a true infection. The rule catches it on a clearnet/Tor2web gateway or when the string appears in cleartext (e.g. a dropped ransom note). Say this — graders like the caveat.

### DarkGate — custom rule: AutoHotkey package retrieval

[Unit 42 — DarkGate uses Excel files](https://unit42.paloaltonetworks.com/darkgate-malware-uses-excel-files/)

Chain: Excel → VBS/JS → PowerShell, then PowerShell pulls the AutoHotkey runtime plus `script.ahk`, `test.txt` (and `a.bin` on the certutil path) over **plain HTTP GET** from short lowercase paths.

**IOCs used → the AutoHotkey-package delivery hosts:**

| Host | Date | Package paths |
| --- | --- | --- |
| `adfhjadfbjadbfjkhad44jka.com` | Mar 12 | `/aa`, `/xxhhodrq`, `/zanmjtvh` |
| `nextroundst.com` | Mar 13 | `/aa`, `/ffcxlohx`, `/nlcsphze` |
| `diveupdown.com` | Mar 15 | `/aa`, `/aaa`, `/hlsxaifp`, `/yhmrmmgc` |

**Rule 1 — GET to any known delivery host** (high-confidence; this is the one to submit):

```
alert http any any -> any any (msg:"DARKGATE AutoHotkey package retrieval - known delivery host (Unit42)"; flow:established,to_server; http.method; content:"GET"; http.host; pcre:"/^(adfhjadfbjadbfjkhad44jka|nextroundst|diveupdown)\.com$/i"; classtype:trojan-activity; sid:1000020; rev:1; reference:url,unit42.paloaltonetworks.com/darkgate-malware-uses-excel-files/;)
```

**Rule 2 — same hosts + the characteristic short package path**, so new random 8-char names still hit:

```
alert http any any -> any any (msg:"DARKGATE AutoHotkey package path on delivery host (Unit42)"; flow:established,to_server; http.method; content:"GET"; http.host; pcre:"/^(adfhjadfbjadbfjkhad44jka|nextroundst|diveupdown)\.com$/i"; http.uri; pcre:"/^\/(aa|aaa|[a-z]{8})$/"; classtype:trojan-activity; sid:1000021; rev:1;)
```

Lab trigger — point the host at your Suricata sensor with a crafted Host header, or add the domain to the victim’s `hosts` file pointing at a lab web server:

```
curl --max-time 5 -H "Host: diveupdown.com"  http://192.168.102.41/aaa
curl --max-time 5 -H "Host: nextroundst.com" http://192.168.102.41/aa
```

**Note on `.ahk`:** the `.ahk`/`.exe` filenames are assigned locally by PowerShell, not present in the URL — so don’t write a URI rule for `script.ahk`; match host + path instead. DarkGate’s later C2 (separate from AHK retrieval) is HTTP POST with Base64 bodies to `updateleft.com`, `wear626.com` and `78.142.18.222:80`, if you also want a C2 signature.

## Task 1b — Block the IOC with iptables (+ block/reject logs)

Suricata in IDS mode only *watches* — the block is a separate firewall control. The trick for “show block/reject logs” is to chain a `LOG` target in front of the drop so every blocked packet writes a kernel log line.

**1. Build a logging block chain:**

```
# Create a dedicated chain: log, then drop
iptables -N IOC_BLOCK
iptables -A IOC_BLOCK -j LOG --log-prefix "IOC-BLOCK-DROP: " --log-level 4
iptables -A IOC_BLOCK -j DROP

# Send traffic to the bad IP into that chain.
# OUTPUT  = traffic originating on node1 itself
# FORWARD = traffic node1 routes for the victims
iptables -I OUTPUT  -d 203.0.113.66 -j IOC_BLOCK
iptables -I FORWARD -d 203.0.113.66 -j IOC_BLOCK
```

For a **REJECT** instead of a silent DROP (sender gets an ICMP/RST back):

```
iptables -N IOC_REJECT
iptables -A IOC_REJECT -j LOG --log-prefix "IOC-BLOCK-REJ: " --log-level 4
iptables -A IOC_REJECT -j REJECT --reject-with icmp-admin-prohibited
```

**2. Find the logs.** The `LOG` target writes to the kernel ring buffer, which your syslog daemon routes to a file:

```
dmesg -w | grep IOC-BLOCK                 # live kernel buffer
journalctl -k -f | grep IOC-BLOCK         # systemd journal
grep IOC-BLOCK /var/log/kern.log          # Debian/Ubuntu
grep IOC-BLOCK /var/log/messages          # RHEL/Rocky
```

Each line shows `SRC=`, `DST=`, `PROTO=` and ports — that is your block/reject evidence screenshot.

**3. Test it:**

```
curl --max-time 5 http://203.0.113.66/gate.php
# DROP   -> curl hangs then times out
# REJECT -> curl fails immediately (connection refused / prohibited)
```

**4. Verify the rule is being hit** (packet/byte counters prove traffic matched):

```
iptables -L IOC_BLOCK -v -n --line-numbers
iptables -L FORWARD   -v -n --line-numbers
```

**5. Make it persistent:**

```
apt install iptables-persistent && netfilter-persistent save   # Debian/Ubuntu
# or: iptables-save > /etc/iptables/rules.v4
```

## Task 1 twist — troubleshooting alert vs. block

The core lesson: **Suricata (detection) and iptables (prevention) are independent layers. An alert is not a block.** When they disagree, it is almost always one of the causes below.

### Scenario A — alert fires, but traffic is NOT blocked

This is the *expected* default: IDS-mode Suricata alerts, it does not drop. Walk these in order:

- **Suricata is in IDS mode, not IPS.** `af-packet` sniffing can never drop. To actually block with Suricata you need inline mode: `NFQUEUE` (`iptables -I FORWARD -j NFQUEUE --queue-num 0`, run `suricata -q 0`) with rules whose action is `drop`, not `alert`. If the task’s block is iptables-only, this is fine — the “no block” is Suricata behaving correctly.
- **iptables rule in the wrong chain.** If node1 only *routes* for the victims, the block must be in `FORWARD`. `OUTPUT` only catches traffic that originates on node1 itself. Check counters: `iptables -L -v -n --line-numbers` — zero packets = rule never matched.
- **Rule order.** iptables is first-match. An earlier `ACCEPT` in the same chain short-circuits your `DROP`. Insert at the top with `-I`, or fix the ordering.
- **Traffic never reaches node1.** The victim isn’t using node1 as its gateway, or routing is asymmetric. Confirm with `ip route` on the victim and `conntrack -L | grep 203.0.113.66` on node1.
- **The IOC IP moved.** CDN / DNS round-robin means the domain now resolves elsewhere; block by domain-derived IPs or use the DNS/SNI signatures.

### Scenario B — traffic IS blocked, but NO alert

- **Drop happens before Suricata inspects.** If an iptables `DROP` in `PREROUTING`/`FORWARD` kills the packet before it hits Suricata’s capture point, Suricata never sees it. Fix: feed Suricata from a SPAN/mirror or a tap so it inspects regardless of the firewall, or (NFQUEUE) ensure inspection precedes the verdict.
- **Rule not actually loaded.** Syntax error, duplicate `sid`, or `local.rules` not included. Re-run `suricata -T` and check `Loaded N rules` in `suricata.log` / `stats.log`.
- **Wrong interface or checksum offload.** Suricata listening on the wrong NIC, or NIC offload corrupts captured packets. Disable offload: `ethtool -K ens18 rx off tx off gro off lro off`.
- **Protocol mismatch.** An `http.uri` rule won’t match HTTPS traffic — the URI is encrypted. Use `tls.sni` / JA3 for TLS C2.
- **Flow condition unmet.** `flow:established,to_server` needs a completed handshake. If a SYN is dropped first, the flow never establishes, so the rule can’t match.
- **Logging broken.** `eve.json` / `fast.log` not writing — wrong `default-log-dir`, permissions, or disk full.

### Diagnostic quick-reference

| Symptom | First command | What it tells you |
| --- | --- | --- |
| Block not matching | `iptables -L -v -n --line-numbers` | Packet counters per rule |
| Rules not loaded | `suricata -T -c ... -v` | Syntax errors, rule count |
| Traffic not seen | `ethtool -S ens18`, `suricata stats.log` | Capture / drop counters |
| Path check | `ip route`, `conntrack -L` | Whether traffic transits node1 |

### Tie them together (bonus)

To make an alert *cause* a block, run a small watcher that reads `eve.json` and adds an iptables drop for the alert’s `src_ip` — this is exactly what Wazuh active-response and fail2ban do. Mention this in your write-up as the “detection → prevention” bridge.

## Task 2 — RDP brute force: simulate & detect with Wazuh

Goal: generate many **Event ID 4625 (failed logon), Logon Type 10 (RemoteInteractive = RDP)** on win11-a, forward them to Wazuh on node2, and fire a brute-force alert. Attacker = win11-b.

### Victim setup (win11-a, .43)

- Enable Remote Desktop (Settings → System → Remote Desktop). Lab only.
- Make sure failed logons are audited:

  ```
  auditpol /set /subcategory:"Logon" /success:enable /failure:enable
  ```
- Install the Wazuh agent, point it at manager `192.168.102.42`, register and start it. The agent forwards the Windows **Security** channel by default (`ossec.conf` has a `localfile` with `<location>Security</location>` and `<log_format>eventchannel</log_format>`).
- **NLA note:** with Network Level Authentication on, a failed RDP auth may be logged as 4625 with Logon Type 3 at the NLA stage. To reliably get **Type 10**, disable NLA on the victim for the lab so the attempt reaches the interactive logon stage.

### Simulate the attack (from win11-b, .44) — lab only

Any standard credential-testing tool, run against *your own* victim with a small bogus password list, produces the repeated failures. Examples (one is enough):

```
hydra  -t 4 -V -f -l administrator -P pw.txt rdp://192.168.102.43
ncrack -vv --user administrator -P pw.txt rdp://192.168.102.43
crowbar -b rdp -s 192.168.102.43/32 -u administrator -C pw.txt
```

The failures are the point — each one is a 4625/Type 10 event. Keep this strictly on the lab network.

### Detect in Wazuh (manager on node2)

Wazuh’s Windows ruleset already classifies 4625 as an auth failure and has frequency rules for repeated failures. To be explicit and reliable for grading, add local rules in `/var/ossec/etc/rules/local_rules.xml`:

```xml
<group name="windows,rdp_bruteforce,">

  <!-- Single RDP (Type 10) failed logon -->
  <rule id="100100" level="5">
    <if_sid>60122</if_sid>   <!-- Windows logon-failure base rule; VERIFY id (see last section) -->
    <field name="win.eventdata.logonType">^10$</field>
    <description>RDP failed logon (Type 10) for $(win.eventdata.targetUserName)</description>
    <mitre><id>T1110</id></mitre>
  </rule>

  <!-- Correlation: 8+ RDP failures from one source in 120s = brute force -->
  <rule id="100101" level="12" frequency="8" timeframe="120">
    <if_matched_sid>100100</if_matched_sid>
    <same_field>win.eventdata.ipAddress</same_field>
    <description>RDP brute-force: 8+ Type-10 failures in 120s from $(win.eventdata.ipAddress)</description>
    <mitre><id>T1110.001</id></mitre>
  </rule>
</group>
```

**How it works:** rule `100100` layers onto the base 4625 rule via `if_sid` and narrows it to Logon Type 10. Rule `100101` uses `frequency`/`timeframe` + `if_matched_sid` + `same_field` to fire once a single source IP trips `100100` eight times in two minutes — that is the brute-force detection.

**Prove it before the live run:**

```
/var/ossec/bin/wazuh-logtest     # paste a sample 4625 event, confirm 100100 matches
systemctl restart wazuh-manager
```

Then run the attack and, in the dashboard (Threat Hunting / Discover), filter `rule.id:100101` or `data.win.system.eventID:4625`. Screenshot the burst of 4625 events **and** the level-12 brute-force alert.

## Task 3a — Sysmon + Wazuh malware detection

Configure Sysmon on a Wazuh-agent endpoint, download your group’s assigned MalwareBazaar sample into the VM, and make Wazuh alert on it. **Each group uses a different sample (different SHA256).**

### Safety (expands the task’s own caution)

- Victim must be a **VM with a pre-detonation snapshot**.
- Network host-only / internal-only, **not** connected to your host or the internet while the sample is on disk or running.
- MalwareBazaar samples download as a zip with password `infected`. Never unzip or copy to your host.
- Revert the snapshot after you capture the evidence.

### Install & configure Sysmon

1. Download Sysmon (Sysinternals) and a vetted config — SwiftOnSecurity’s `sysmonconfig-export.xml` or Olaf Hartong’s modular config both enable process creation, image load, file create, network and hashing.
2. Install:

   ```
   sysmon64.exe -accepteula -i sysmonconfig.xml
   ```
3. Sysmon now logs to `Microsoft-Windows-Sysmon/Operational`.

### Forward Sysmon to Wazuh

Add to the agent’s `ossec.conf`, then restart the agent:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

### Which Sysmon events carry the detection

| Sysmon EID | Event | What it gives you |
| --- | --- | --- |
| 11 | FileCreate | The `.exe` written to Downloads + the process that wrote it (browser) |
| 15 | FileCreateStreamHash | Mark-of-the-Web ADS = “downloaded from internet” |
| **1** | **ProcessCreate** | **Image, CommandLine, ParentImage, and Hashes (MD5/SHA256/IMPHASH) — the key event** |
| 3 | NetworkConnect | C2 callback on execution |

### Detection rule — hash match (most reliable)

This directly satisfies “show detection of the malware.” Put your sample’s real SHA256 in a rule on the manager:

```xml
<group name="sysmon,malware,">
  <rule id="100200" level="12">
    <if_sid>61603</if_sid>   <!-- Sysmon EID 1 ProcessCreate base rule; VERIFY id -->
    <field name="win.eventdata.hashes" type="pcre2">(?i)SHA256=YOUR_SAMPLE_SHA256</field>
    <description>Known malware executed: $(win.eventdata.image)</description>
    <mitre><id>T1204.002</id></mitre>
  </rule>
</group>
```

Behavioural alternatives (if you don’t want to hardcode the hash): process created from `\Downloads\` or `\Temp\`, unsigned image, or a browser spawning an `.exe`.

### Showing “how Sysmon logs are utilised”

The grader wants the chain made visible. In your report, put side by side: the raw **Sysmon EID 1** event (Image + Hashes + ParentImage + CommandLine) and the **Wazuh alert** that fired from it. That is the “Sysmon log → Wazuh decode → rule match → alert” story.

**Order of operations:** validate with `wazuh-logtest` on a captured EID 1 first → restart manager → detonate in the isolated VM → screenshot Sysmon event + Wazuh alert → revert snapshot.

## Task 3b — Detect DLL injection with Wazuh

Detect a DLL/process injection and explain the decoders and rules that fire. Sysmon (from 3a) supplies the telemetry.

### What injection looks like in Sysmon

| Sysmon EID | Event | Injection signal |
| --- | --- | --- |
| **8** | **CreateRemoteThread** | Source process starts a thread in another process — the classic injection event (SourceImage, TargetImage, StartModule) |
| 10 | ProcessAccess | A process opens another with injection rights (`GrantedAccess` like `0x1F0FFF`, or VM-write + create-thread masks) |
| 7 | ImageLoad | Target loads a DLL from an unusual/unsigned path |
| 25 | ProcessTampering | Image replacement / hollowing (newer Sysmon) |

### Simulate it (lab only)

Use a standard, published detection-testing method rather than custom code — the recommended one is **Atomic Red Team test T1055.001 (Process Injection: DLL Injection)**, run inside the isolated VM. It performs a textbook `CreateRemoteThread` injection so you get EID 8 / EID 10 telemetry to detect. The focus of the task is the detection, not the injector.

### The decoder — what the task wants explained

There is **no custom decoder to write.** Sysmon events arrive as Windows eventchannel records, and Wazuh’s built-in **`windows_eventchannel`** decoder parses the JSON into `win.system.*` (EventID, Channel, etc.) and `win.eventdata.*` (SourceImage, TargetImage, GrantedAccess…) fields. Every custom rule below just matches on those decoded fields — state exactly this in your write-up.

### The rules

Wazuh’s shipped Sysmon ruleset (the `0595-win-sysmon_*.xml` files) already gives each Sysmon EID a base rule. Your local rules layer on top via `if_sid`:

```xml
<group name="sysmon,dll_injection,">

  <!-- CreateRemoteThread into another process -->
  <rule id="100300" level="12">
    <if_sid>61612</if_sid>   <!-- Sysmon EID 8 base rule; VERIFY id -->
    <description>Possible injection via CreateRemoteThread: $(win.eventdata.sourceImage) -> $(win.eventdata.targetImage)</description>
    <mitre><id>T1055.001</id></mitre>
  </rule>

  <!-- Process opened with injection-capable access rights -->
  <rule id="100301" level="10">
    <if_sid>61610</if_sid>   <!-- Sysmon EID 10 base rule; VERIFY id -->
    <field name="win.eventdata.grantedAccess" type="pcre2">(?i)0x1F0FFF|0x1F3FFF|0x1438|0x143A</field>
    <description>Suspicious process access (injection rights): $(win.eventdata.sourceImage) -> $(win.eventdata.targetImage)</description>
    <mitre><id>T1055</id></mitre>
  </rule>
</group>
```

**Explaining each in your report:**

- **Decoder:** `windows_eventchannel` turns the Sysmon JSON into fields; no custom decoder needed.
- **Rule 100300:** fires on the EID 8 base rule (`if_sid`) — `CreateRemoteThread` is itself the high-fidelity signal, so it’s level 12 with the MITRE `T1055.001` tag.
- **Rule 100301:** fires on EID 10 and adds a `GrantedAccess` filter. The masks matter: `0x1F0FFF` = `PROCESS_ALL_ACCESS`; combinations carrying `PROCESS_VM_WRITE (0x20)` + `PROCESS_CREATE_THREAD (0x2)` + `PROCESS_VM_OPERATION (0x8)` are the hallmark of write-then-inject.

**Validate & evidence:** paste a captured EID 8 event into `wazuh-logtest`, confirm `100300` fires, then screenshot the alert and the decoded event fields. In the report, name the `rule.id` that fired and the exact field that matched.

## Finding your exact base rule IDs & field names

The `if_sid` values and `win.eventdata.*` field names I used (60122, 61603, 61610, 61612…) are the common ones, but **they vary by Wazuh ruleset version** — don’t trust them blind, confirm them on your own box. This is also the single best habit for the whole lab.

**Method 1 — `wazuh-logtest` (offline, fastest):**

```
/var/ossec/bin/wazuh-logtest
```

Paste one raw event (a 4625, a Sysmon EID 1, etc.). It prints the matched **decoder**, the **rule id** that fired, and **every extracted field** with its exact name and value. Use that rule id as your `if_sid` and those field names in your `<field>` conditions.

**Method 2 — the dashboard:** trigger the event once, open the alert in Threat Hunting / Discover, and expand the JSON. `rule.id` is the base rule; the `data.win.eventdata.*` keys are the exact field names.

**Method 3 — grep the shipped ruleset:**

```
grep -rn "logon"  /var/ossec/ruleset/rules/0575-win-*​.xml
grep -rn "8"      /var/ossec/ruleset/rules/0595-win-sysmon*.xml
```

### Watch-outs

- **Field name case.** It’s `win.eventdata.logonType`, `win.eventdata.ipAddress`, `win.eventdata.grantedAccess` — camelCase, and case-sensitive in rules. Copy them from a real decoded event.
- **Edit local files only.** Put custom rules in `/var/ossec/etc/rules/local_rules.xml`, never in `/var/ossec/ruleset/` (overwritten on upgrade).
- **Restart after every rule change:** `systemctl restart wazuh-manager`, then re-test.
- **Custom IDs 100000+** are the safe local range — won’t collide with shipped rules.

## Submission checklist — screenshots per task

| Task | Capture for full marks |
| --- | --- |
| 1a | The custom rule in `local.rules` + the triggered alert in `fast.log`/`eve.json` (msg + sid visible) |
| 1b | The iptables rules (`iptables -L -v -n`) + the `IOC-BLOCK` log lines (SRC/DST) + curl timing out/refused |
| 1 twist | The symptom you hit + the diagnostic command output + the fix, written as a short root-cause note |
| 2 | `local_rules.xml` 100100/100101 + the burst of 4625 (Type 10) events + the level-12 brute-force alert |
| 3a | Sysmon install + `ossec.conf` localfile + Sysmon EID 1 (Image/Hashes) **beside** the Wazuh malware alert |
| 3b | The injection run + Sysmon EID 8/10 event + the triggered rule, with decoder/rule explanation in text |

**Two things graders most often dock marks for:** (1) showing an *event* but not a *triggered alert* — make sure the Wazuh/Suricata alert itself is in frame; (2) for 3a/3b, not explaining the decoder→rule chain in words. Add one or two sentences per detection naming the `rule.id`, the base `if_sid`, and the exact field that matched.

**Suggested order to work through it:** 1a → 1b → reproduce the twist → Task 2 → install Sysmon once (serves 3a and 3b) → 3b injection → 3a malware last (detonate, capture, revert).
