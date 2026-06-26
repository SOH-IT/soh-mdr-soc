# Microsoft Native SOC — Current-State Handoff

**Project:** Arctic Wolf replacement — Microsoft-native SOC
**Audience:** Internal IT team (technical)
**As-built date:** June 2026
**Companion files:** `SOC_Architecture_Diagram.svg`, `SOC_KQL_Reference.md`

---

## 1. Goal

Replace Arctic Wolf MDR **and** network sensors with a Microsoft-native SOC built
on Microsoft Sentinel, Defender XDR, Entra ID, and a self-hosted syslog collector
for network devices — operated by the internal IT team.

Two ingestion tracks feed one SIEM:

- **Track A — Cloud:** Defender XDR, Entra ID, M365, Azure Activity, Defender for
  Cloud → Sentinel via cloud-to-cloud connectors. Replaces the **MDR/monitoring**
  half of Arctic Wolf (identity + endpoint + collaboration).
- **Track B — Network:** Meraki / Cisco / Versa syslog → collector VM → Sentinel.
  Replaces the **network sensor** half.

---

## 2. Environment

| Item | Value |
|------|-------|
| Users | ~250 |
| Endpoints | ~350 (reporting in Defender for Endpoint) |
| Identity | Microsoft Entra ID only — **no on-prem AD** |
| Servers | Cloud VMs |
| Licensing | Microsoft 365 **E5** (all security features available) |
| Firewalls/switches | Cisco Meraki (MX / MS), Cisco switches/routers |
| WAN | Crown Castle **Versa SD-WAN** (Azure node + on-prem physical devices) |

---

## 3. Key Azure resources (real names)

| Resource | Name / value |
|----------|--------------|
| Log Analytics workspace | `Sentinel-LAW` |
| Region | South Central US |
| Sentinel | Onboarded to `Sentinel-LAW` |
| Collector VM | `SOH-LogCollector-VM0` |
| Collector private IP | `172.19.0.4` |
| Collector size | `Standard_F4s_v2` (4 vCPU / 8 GiB) |
| Collector OS | Ubuntu 22.04 LTS |
| Collector NSG | `SOH-LogCollector VM0-nsg` |
| Collector public IP | `SOH-LogCollector VM0-ip` (**tech debt — should be removed**) |
| DCR (ours) | `soh-logcollector-dcr` (Syslog + Perf → `Sentinel-LAW`) |
| vnet | `vnet-southcentralus-3` (172.19.x range) |
| Bastion | `vnet-southcentralus-3-bastion` (private SSH access) |
| Unrelated VM | `soh-dev-vm01` / RG `soh-dev-rg` — **NOT ours, do not touch** |
| Unrelated DCR | `soh-dev-law01-dcr` — belongs to `soh-dev-vm01`, **leave alone** |

> Access to the collector is via **Bastion** (private). JIT (Defender for Cloud)
> gates direct SSH on port 22.

---

## 4. What is built and validated

### Track B — collector pipeline (receiving end DONE; BLOCKED on network routing)

**Status: Azure side fully built and proven. Blocked on Crown Castle routing
ticket (pending) — no network logs arriving yet.**

Built and validated:
- AMA installed on `SOH-LogCollector-VM0` and validated (Heartbeat + Perf flowing).
- Dedicated DCR `soh-logcollector-dcr` created and associated **to the correct VM**
  (an earlier misassociation to `soh-dev-vm01` was the root cause of an initial
  no-data issue — now fixed).
- rsyslog UDP listener configured: `/etc/rsyslog.d/10-remote-udp.conf`
  (`imudp` on port 514). Bound on `0.0.0.0:514` and `[::]:514`.
- End-to-end receiving pipeline **proven** via loopback test
  (`TRACKB-TEST-MESSAGE-001` confirmed in the `Syslog` table).
- NSG inbound rule `Allow-SyslogUDP-514-Inbound` (priority 1011): Allow / UDP /
  src port `*` / dest `172.19.0.4` / dest port `514`. **Reverted to scoped Source
  (device IPs)** after a temporary Any-source diagnostic — do not leave on Any.

**Current blocker (diagnosed):**
- Meraki is configured and forwarding to `172.19.0.4:514`, but `tcpdump -n -i any
  udp port 514` on the collector shows **0 packets captured** — traffic is not
  reaching the Azure vnet at all.
- Collector, listener, AMA, DCR, and NSG are all ruled out (loopback proved the
  receiving chain; 0 packets at the NIC means the break is upstream of Azure).
- Root cause: the **Versa SD-WAN route between on-prem and the `172.19.x` vnet is
  not yet established** — Crown Castle routing **ticket is filed and pending**.
- Note: 0 packets (not "packets from a translated IP") also rules out NAT/source-
  scoping as the current issue — it is genuinely a routing/reachability gap.

**Unblock test sequence (run when Crown Castle ticket completes):**
1. **Ping** `172.19.0.4` from the Meraki dashboard tools (network engineer).
   Success = route now exists. *(Not yet tested — network engineer unavailable.)*
2. **tcpdump** on the VM: `sudo timeout 180 tcpdump -n -i any udp port 514`.
   Packets arriving = UDP 514 traversing the fabric.
3. **Syslog query** (see KQL reference §2): a new `HostName` ≠ `SOH-LogCollector-VM0`
   confirms end-to-end ingestion into Sentinel.
4. Read the **actual source IP** off the arriving logs and tighten the NSG to it.

**Caveat:** a successful ping (ICMP) does not guarantee UDP 514 flows — Versa may
route ICMP but block UDP 514 by policy. If ping works but tcpdump stays at 0,
that is a Versa firewall-policy item to raise with Crown Castle, not an Azure fix.

### Track A — cloud connectors (data layer essentially complete)
**11 connectors connected.** Confirmed flowing in `Sentinel-LAW`:

| Connector | Status | Validation |
|-----------|--------|------------|
| Microsoft Defender XDR | Connected | Incidents/alerts syncing; `SecurityIncident`, `AlertInfo`, `AlertEvidence` populated |
| Defender for Endpoint events | Connected | Device event tables toggled on; `DeviceInfo` propagating after fix |
| Microsoft Entra ID | Connected | Diagnostic setting → `Sentinel-LAW`; `SigninLogs` propagating after fix |
| Microsoft 365 | Connected | `OfficeActivity` confirmed (~1,000 rows/hr) |
| Azure Activity | Connected (via policy) | Still propagating — verify next session |
| Defender for Cloud (tenant-based) | Connected | `SecurityAlert` flowing |
| Defender for Cloud Apps | Connected | Bonus (E5) |
| Entra ID Protection | Connected | Risk verdicts → `SecurityAlert` |
| Defender for Office 365 | Connected | — |
| Syslog via AMA | Connected | Used by Track B |
| Defender for Identity | **Intentionally N/A** | No on-prem AD — nothing to monitor; not a fault |

---

## 5. Tech debt & known gaps

Listed worst-first. None are blockers to data ingestion, but several are
blockers to *effective detection* or are security exposures.

### High priority
1. **No detections enabled (A5 not done).** Analytics rules, **Fusion**, and
   **UEBA** are NOT turned on. Data is flowing into Sentinel but **nothing is
   detecting on it** — there are effectively no alarms yet. This is the single
   biggest gap. Until A5 is done, the SOC is collecting, not detecting.
2. **Collector still has a public IP** (`SOH-LogCollector VM0-ip`). With UDP 514
   now opened inbound, an `Any`-source rule on a public VM would expose an
   unauthenticated UDP port to the internet. Mitigation in place: NSG source
   should be scoped to device IPs. **Action: remove the public IP** — Bastion +
   Versa make it redundant.
3. **Broad SSH NSG rule (`SSH Allow Any→Any`, priority 1001).** Currently
   neutralized only because a JIT deny (priority 1000) sits in front of it on
   port 22. Fragile. **Action: delete rule 1001** and rely on Bastion + JIT.

### Medium priority
4. **No cost baseline.** Daily ingestion volume is unknown, especially for
   incoming Meraki/Cisco/ASA syslog (ASA/Firepower can be very chatty). Establish
   a baseline before widening collection. See KQL §1 (Usage) and §2 (Syslog volume).
5. **DCR facility scope is broader than intended.** Loopback test landed on
   facility `user`, meaning the DCR collects more than the originally planned
   `local0–local7`. Fine functionally; revisit for cost once real device volume
   is visible.
6. **Versa NAT behavior unknown (deferred).** Not yet confirmed whether Versa
   NATs syslog into Azure. *Current 0-packets finding rules NAT out as the present
   blocker* (NAT would still show packets, just from a translated IP). Resolve
   once routing is live: read the observed source IP off arriving `Syslog` rows
   (KQL §2) and tighten the NSG source to match.
7. **Azure Activity not yet confirmed in data.** Connector is green but data was
   still propagating at handoff. Verify `AzureActivity` returns rows.

### Lower priority / decisions pending
8. **Defender for Cloud paid plans not enabled.** DfC connector streams whatever
   alerts the current (largely free-tier) plans generate. Fewer server-level
   detections until Defender for Servers (~$15/server/mo) is considered. Cost
   decision — revisit in review, not urgent.
9. **Ticketing system undecided.** Automation (future) Phase needs a target
   (ServiceNow / Jira / Freshservice / Teams-Planner). Left modular.
10. **24/7 human coverage model undecided.** Business expectation is 24/7 with
    Arctic Wolf already retired. Internal IT cannot realistically staff overnight
    eyes-on-glass for 250 users. Plan: automation-first (auto-isolate / auto-disable
    + Defender attack disruption) for after-hours containment, with a decision
    needed on after-hours human escalation (internal on-call vs. MS-focused MDR
    for nights/weekends). **This is the gap most likely to undercut "visibility ≥
    Arctic Wolf."**

---

## 6. Open items (immediate, to finish Track B)

**Track B is blocked on the Crown Castle routing ticket. The items below are
sequenced around that dependency.**

Done:
- [x] NSG rule created (`Allow-SyslogUDP-514-Inbound`) and **reverted to scoped
      Source** (device IPs) after Any-source diagnostic.
- [x] **Meraki** configured to forward to `172.19.0.4:514/UDP`.
- [x] Collector receiving chain proven (loopback test).

Blocked on Crown Castle (routing ticket pending):
- [ ] **Versa route** on-prem ↔ `172.19.x` established (the actual blocker).
- [ ] **Ping** `172.19.0.4` from Meraki tools — *network engineer to run; currently
      unavailable.* Use this as the signal that routing went live.
- [ ] After routing: `tcpdump` shows UDP 514 arriving → new `HostName` in `Syslog`.

Still to confirm / pending input:
- [ ] **Source IPs / CIDRs** confirmed by network engineer (request drafted).
- [ ] **NAT vs. no-NAT** at the Versa edge — resolve empirically by reading the
      observed source IP off arriving `Syslog` rows, then tighten the NSG.
- [ ] Add **Cisco** (`logging host 172.19.0.4 transport udp port 514`) and
      **Versa** sources once Meraki is proven.

---

## 7. Next steps (roadmap)

1. **Finish Track B** (open items above) — get real network logs landing.
2. **A5 — enable detections** (the priority-1 tech-debt item):
   - Turn on built-in analytics rules (identity: impossible travel, password
     spray, risky sign-in; endpoint: malware/compromise). These depend on
     `SigninLogs` and `Device*` tables — confirm those are flowing first.
   - Enable **Fusion** and **UEBA** (E5-licensed).
   - **Run the Defender for Endpoint test alert** on a test endpoint to prove the
     full detection path (alert → `SecurityAlert` → `SecurityIncident` →
     analytics). *(Explicitly deferred to this step during build.)*
3. **Hardening pass:** remove collector public IP; delete SSH rule 1001.
4. **Custom KQL detections** for network data (firewall admin changes,
   unauthorized VPN, config drift) once Meraki/Cisco data is flowing.
5. **Automation playbooks:** Teams alert, ticket creation (system TBD), endpoint
   isolation, user disable, high-severity escalation. Weight toward auto-containment
   for the 24/7 model.
6. **Operations model:** finalize daily/weekly/monthly cadence + after-hours
   decision. Establish cost-review using KQL §1.
7. **Decommission Arctic Wolf** once parity is validated against success criteria.

---

## 8. Success criteria (from project charter)

- [x] Sentinel receiving Microsoft cloud telemetry (Defender / Entra / M365 / Azure)
- [ ] Sentinel receiving Cisco Meraki / network syslog *(receiving end built & proven; BLOCKED on Crown Castle routing ticket)*
- [x] Defender XDR integrated
- [ ] Internal IT can investigate incidents in Sentinel *(possible now; detections pending A5)*
- [ ] Automated response operational
- [ ] After-hours / 24/7 coverage model decided
- [ ] Security visibility ≥ Arctic Wolf
- [ ] Arctic Wolf retired

---

## 9. Gotchas worth remembering (lessons from the build)

- **Meraki syslog is UDP only** — no TCP option in the dashboard. The listener is
  `imudp`; don't configure TCP and expect Meraki data.
- **Meraki plain syslog lands in `Syslog`, not `CommonSecurityLog`.** The latter
  is CEF-only and will stay empty unless a CEF forwarder is added.
- **A DCR does nothing without AMA + a correct association.** The initial no-data
  issue was a DCR associated to the wrong VM. Always verify DCR → Resources lists
  the *intended* collector.
- **Run KQL in the Logs blade**, not Defender Advanced Hunting, for workspace
  tables (`Perf`, `Heartbeat`, `Syslog`).
- **Connector "Disconnected" label lags reality.** It reflects "last data
  received," not connection health. Verify the underlying diagnostic setting and
  the actual table data, not the status word.
- **NSG source port for syslog is `*`, destination port is `514`** — a common
  swap that silently matches nothing.
