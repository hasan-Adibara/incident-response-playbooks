# Incident response playbooks: the first two hours are a decision problem, not a procedure problem

Three a.m.: one startled analyst, an incomplete picture, irreversible decisions made by whoever happens to be boldest. That is the state of most organizations between minute zero and the arrival of an incident commander, a bridge call, and momentum around hour three -- and it is the window in which an unprepared organization loses options it did not know it had. These playbooks exist for that window. They are decision documents, not procedure manuals -- built around the genuinely hard calls in each scenario, tradeoffs stated instead of hidden, because a checklist that hides tradeoffs fails exactly when the situation stops matching it. Everything here comes from incidents and IR engagements I have run or been pulled into, and from watching which early decisions aged well and which the organization spent months unwinding.

## Containment is a tradeoff, not a reflex

The reflexive containment move -- pull the cable, kill the segment -- is often the wrong first move, and the reason is visibility. Killing the network buys time but blinds you: you no longer see what is moving, exfiltrating, or pivoting, and blind containment of ransomware frequently converts a contained incident into an unknown-scope one. The playbooks state which telemetry supports which containment choice, because that decision is made with the monitoring you actually have, not the monitoring you wish you had. If you lack the telemetry to track lateral movement, aggressive isolation is the honest choice; if you have it, selective isolation preserves both containment and evidence. Every playbook opens with the same question -- what can you see, at what latency, over what retention -- before offering a single action.

## The three clocks

The model I hand new incident commanders is the three clocks: every incident runs on three, and the fight is the difference between their speeds. The attacker clock is how fast the adversary converts access into objectives -- for a competent operator, hours: access to theft to movement to staging inside a single shift. The defender clock is escalation latency -- detection routed, triaged, commander appointed, authority granted -- measured in half-days in unprepared organizations because it runs through approval chains. The evidence clock is your telemetry's retention, and it is the cruelest: default Windows Security log rotation fills 20 MB in hours on a busy server, M365's Unified Audit Log holds 180 days standard, a year only with E5/G5, and a shop with seven days of local retention has lost the access event before anyone looks. The model explains the classic failures without exotic theory: the seven-day-retention shop discovering eleven-day-old access lost the evidence clock before the whistle; the org that contained beautifully but spent nine hours getting sign-off to isolate has been losing the defender clock the whole time. When I audit IR readiness, I am measuring the speed of the three clocks, because playbooks are cheap and clock-speed decides outcomes.

## Memory before shutdown, always

Powering off the compromised host is the instinct under pressure, and usually the costliest evidence decision available. Volatile memory holds the injected code, the master keys, and the C2 configuration disk forensics never see -- and in modern intrusions where the payload lives only in memory, powering off destroys the malware itself. The acquisition order is fixed: memory first, then volatile artifacts, then disk image, then network state. Acquisition must be defensible:

```
# memory acquisition on a live Windows host, output to an external write-once device
winpmem_v3.3.rc3.exe -o \\.\E:\ir\WS0421-20261209.raw --volume_format raw
# hash before the drive leaves the room -- the chain of custody starts here
certutil -hashfile E:\ir\WS0421-20261209.raw SHA256 > E:\ir\WS0421-20261209.raw.sha256
```

Run the capture-window arithmetic so nobody is surprised on the bridge: a 32 GB RAM image on USB 3 at a realistic 300-400 MB/s lands in 80 to 110 seconds; the same host on a USB 2 enclosure at 30 MB/s is eighteen minutes, and eighteen minutes of an unresponsive machine is when someone in the room reaches for the power button. Print the expected duration next to the step. When imaging will not fit the window, triage collection is the honest fallback:

```
# triage collection without full imaging -- the 20-minute version when imaging is not possible
Get-ChildItem -Recurse "$env:SystemRoot\Temp","$env:TEMP" |
  Where-Object LastWriteTime -gt (Get-Date).AddDays(-3) | Copy-Item -Destination E:\ir\tmp
wevtutil epl Security E:\ir\WS0421-security.evtx
wevtutil epl Microsoft-Windows-Sysmon/Operational E:\ir\WS0421-sysmon.evtx
```

The shutdown instinct is cultural and old: from an era when disk was the evidence and downtime the cost.

## The operator decision path in the first hour

The first hour is a short decision tree, and the forks matter more than any command. Fork one: is this crypto activity or something quieter? The tempting option when the alert says ransomware is to begin recovery immediately -- reimage, restore, move on. It is the wrong turn, because in the modern pattern the encryption is the last event, not the first: the operator spent days stealing data and mapping the estate before detonating, and rebuilding without the pre-encryption timeline guarantees a repeat. The right order is confirm crypto, then hunt backwards for the staging before you restore anything. Fork two: scope from the alert or scope from the identity? The tempting option is to scope to the flagged host -- one machine, clean containment, tidy ticket. Wrong turn, because the alert names where you saw the attacker, not where the attacker started; the identity path (which accounts, which sessions, which OAuth grants) is almost always wider than the host path. Fork three: does the client want the attacker watched or evicted? Eviction feels decisive and is frequently premature -- evicting before you understand the initial access vector hands the adversary a free re-entry and burns your only chance to watch the tooling.

## Account compromise is a session problem, not a password problem

The golden question in account compromise is scope: where else did this identity go? The playbook walks the session and token inventory, service accounts sharing credentials, OAuth grants that outlive the password, and application sessions that never re-check authentication after revocation. Artifacts that outlive a password reset: refresh tokens at the IdP, persistent browser cookies, Microsoft 365 mailbox forwarding rules (check `Get-InboxRule` and the transport-rule equivalent), OAuth consent grants under the account's app authorizations, registered MFA devices, and any PAT or app password the account issued. Password resets feel decisive and frequently accomplish nothing -- the attacker's refresh tokens survive the reset, and the mail forwarding rules survive everything short of an explicit check. Compromise response has to enumerate every artifact outliving the credential, because the credential was never the attacker's real asset; the session was. Organizations that treat password reset as remediation are closing the door the attacker already walked through and calling the room secure.

## Ransomware: the backup question comes before the ransom question

The ransomware playbook sequences the first hour deliberately: confirm crypto activity versus a false positive, establish scope of isolation, verify backup status -- all before any ransom conversation exists. The ordering matters because the ransom decision is only rational after you know your recovery position, and opening the negotiation channel first means negotiating from panic. The backup verification step is the one that gets faked: existence is not recoverability, and the playbook demands evidence -- a test restore of a critical dataset, not a green dashboard. The technical details that decide the hour: whether the backup catalog itself is on a domain-joined system (it usually is, and ransomware operators look for it first), whether the backups are application-consistent or crash-consistent for the database tier, and whether restore tooling exists outside the encrypted estate. The entire negotiation-position calculus depends on a fact most organizations have never verified under pressure -- and discovering your backups are unrecoverable during an incident is the most expensive possible time to learn it.

The exfiltration math belongs here too, because it decides whether you are negotiating from strength. An attacker staging 100 GB on a Comcast-class 10 Mbps business uplink needs 800 Gbit / 10 Mbit = 80,000 seconds, call it 22 hours of continuous egress; at a modest 1 Mbps throttled channel it is nine days. That is why egress volume baselining is one of the few detections that reliably buys back negotiating position: a terabyte out the door is visible in netflow to anyone who looks, and it tells you the backup-negotiation conversation is happening from a weaker position than the dashboard suggests.

## Insider scenarios break the perimeter assumption

The insider playbook exists because every other playbook assumes the threat arrives from outside, and insiders invalidate that assumption. The first-hour questions are different: normal authentication, normal tooling, abnormal intent. There is no malware to contain and often no policy violation to point at, which makes the response evidentiary rather than technical -- preserve access records, data movement records, and intent context, in that order, and involve HR and legal before touching anything, because mishandling an insider case has employment-law consequences that outlive the security ones. Insider response is also where the organization discovers how much of its monitoring was aimed outward: the telemetry that catches an external attacker -- perimeter alerts, malware detection -- is nearly blind to an authorized identity doing unauthorized things, and the gap can only be closed with behavior-over-time baselines that must exist before the incident.

## The decisions table that actually gets used at 2 a.m.

This is the table the playbooks compress into, because at 2 a.m. nobody reads nine pages:

| Decision | Trigger condition | Action | What it costs you |
|---|---|---|---|
| Isolate vs monitor | Lateral movement visible? | Monitor if telemetry covers it; isolate if not | Monitoring loses the attacker trail |
| Memory now vs later | Host identified as source | Immediately, before any reboot | Delay risks reboot wiping keys |
| Reset password only | No session/token evidence | Never -- full session revocation instead | Reset alone leaks persistence |
| Pull backups offline | Crypto confirmed on domain | Disconnect backup targets at storage layer | Catalog exposure to attacker |
| Legal/HR in loop | Insider hypothesis | Before any custodian interview | Early interviews tip evidence |
| Public comms freeze | Any confirmed breach | Single channel, template language | Ad-hoc statements become evidence |

Why a table and not a runbook? Pre-agreed decisions convert the boldest-person problem into a lookup, valid only if argued through in daylight, once, by people who understood the costs.

## Cost accounting: what each response move costs

Response actions are purchases, priced in noise, artifacts, and options destroyed. Full network isolation of a host: cheap in noise (the attacker notices, which is sometimes acceptable), expensive in lost trail -- every hour of blind isolation is an hour of attacker behavior you will never reconstruct. aggressive domain-wide password resets: decisive-looking, but they flood Entra telemetry with thousands of forced reauths and MFA prompts in an hour -- exactly the condition where the attacker's one anomalous sign-in hides, and it triggers helpdesk load that slows everything else. Killing a compromised service account: correct, but every downstream integration it feeds starts failing within minutes, so the playbook prices that by dependency map before the kill, not after. The loudest move on the whole board is domain-wide credential rotation -- it is the one action the adversary cannot fail to notice, so it belongs late in the sequence unless the situation forces it. The quietest valuable move is log preservation (snapshot event stores, raise retention, export the UAL): nearly zero attacker-side signal, maximal downstream value. When a bridge call debates two actions, I ask which one is reversible. Preserve logs and you can always contain later; contain first and you can never unpreserve the trail.

## Failure modes and how they announce themselves

Memory acquisition fails quietly and often: winpmem's driver gets blocked by driver-signature policy or an EDR with kernel protections, and the tool exits with an access-denied error the stressed analyst reads as "tool broken." Wrong recovery: reboot and retry, which destroys the evidence the tool was for. Right recovery: capture triage artifacts (Sysmon log, $MFT, prefetch, registry hives) live, and pull the memory image later via hypervisor snapshot if the host is virtualized -- also the argument for preferring VMs for high-value roles. Second failure: `wevtutil epl` on the Security log returns nothing on a host where log access is restricted or the log has already rotated past the incident window. The tell is an .evtx file of a few hundred kilobytes. Wrong recovery is moving on; right recovery is immediately querying the Siem/forwarder copies, which is why the playbook exports central logs in parallel, not as an afterthought. Third: the test restore succeeds for a file share but the database tier restores as crash-consistent with 40 minutes of lost transactions, discovered mid-recovery. The tell is a restore tooling that has only ever been exercised on shares. Right recovery is a peacetime restore drill per tier, annually, with the results written into the ransomware playbook's expected-recovery-time column.

## Communication is containment for humans

Every playbook carries communication templates, and that is not bureaucracy. The second leak vector in every incident is the organization's own staff -- well-meaning employees posting about outages, executives speculating on timelines, teams forwarding indicators to vendors before containment. Templates constrain that, the same way isolation constrains the attacker.

The single pattern I see most often, year after year: organizations discovering during the incident that their event log retention is seven days, and the initial access happened eleven days ago. The incident becomes an archaeology project precisely when speed matters most. Retention is an incident-response control, and it is set in peacetime or not at all.

An incident response plan is not measured by how well it runs when everything goes to plan. It is measured by which options it preserves when nothing does -- and the first two hours are where those options are spent or saved.

## The dialectic: the strongest IR posture, and what still beats it

The strongest version of this defense: EDR everywhere with 14-day telemetry, IdP signal in the same console, retention measured in years for security stores, pre-agreed containment authorities, quarterly restore drills per tier and a standing retainer for the first outside responder. Running all of that compresses the defender clock to minutes and preserves options most shops never have. Two clients ran close to that shape; containment decisions were lookups, not arguments. The bypass evolution is not faster malware; it is slower intrusions. Against excellent telemetry, the resourced adversary waits: dwell in legitimate tooling, act in business hours, touch nothing a baseline flags -- the program's own maturity becomes the cover, because a quiet estate generates no pages. The second evolution targets the playbook itself: intrusion sets read the same public frameworks, so TTP selection is partially informed by what the target's playbook expects to see. Where it genuinely holds: everything requiring speed -- most incidents end at one host. Where it does not: patient tradecraft inside legitimate identity and tooling, where telemetry is complete and the anomaly is absent. That is the honest limit of any playbook: it converts known attack shapes into decisions, and its residual risk is the shapes it has not named.

## End-to-end trace: one alert through the first ninety minutes

Follow one artifact: a single Sysmon event 13 -- an unsigned binary in `C:\Users\jsvc\AppData\` calling `cmd.exe /c whoami`, at 02:41. Hop 1: the rule fires; the analyst's first decision is clock-reading, not action -- what do the host's last 24 hours show, and is retention deep enough to answer? Hop 2: the timeline shows the binary arrived 26 hours earlier via a scheduled task under a service account -- the alert host is not patient zero, and the alert-scope instinct dies here. Transition: host-scoped to identity-scoped response. Hop 3: identity lookup shows the account authenticated to four more hosts within an hour; the isolate-vs-monitor fork resolves to selective isolation of two hosts, watch on the other two, because telemetry covers them. Hop 4: memory capture on the two isolated hosts lands in the window -- 32 GB at USB 3, under two minutes each -- recovering the C2 configuration disk will never show. Transition: containment to evidence. Hop 5: the C2 domain pivots to the mail gateway logs, which show initial access: a phishing attachment opened eleven days ago, retrievable only because retention was set in peacetime. Hop 6: the cascade ends with the re-entry path preserved, staging identified, nothing evicted -- eviction before understanding access is the named fork. Ninety minutes, six hops, and the outcome was decided at hop 1 -- by retention, not by skill.

## Actor tiers against the same first hour

Script kiddie: deploys a commodity loader, trips every EDR signature within an hour, and the incident is over before a commander exists -- automated containment does its job and one analyst closes a ticket. Organized intrusion set: optimizes for the defender clock -- they detonate nothing, move at the speed of approved change tickets, use living-off-the-land tooling the EDR sees but baselines as administrative, and their real target is the window before the bridge call forms. Advanced/resourced actor: treats the mature program as terrain, reading the same MITRE mappings the defender built detections from and selecting TTPs from the gap between detections and baselines -- their intrusion's most distinctive feature is its absence of features. What each tier predicts: a quiet night, administrative noise resembling the service desk's worst week, and an incident discovered by a third party months later. The prediction that matters: detections are calibrated to tier one, analysts are experienced at tier two, nobody is staffed for tier three -- which is why hunting exists as a function separate from response.

## Detection engineering: retention itself as an alertable control

```yaml
title: Security Log Retention Below Incident Threshold
id: 8c2e5a94-1d7f-4b63-9e0c-5a8f2d7b4e91
status: stable
logsource:
    category: cloud
    product: m365
detection:
    selection_config:
        service: 'Exchange'
        setting_path: 'AuditLogAgeLimit'
    filter_compliant:
        setting_value|gte: 180
    condition: selection_config and not filter_compliant
```

Rendered against tenant configuration dumps collected weekly. False-positive budget: pilot and sandbox tenants genuinely run short retention -- I budget one acceptable finding per ten tenants, handled with an explicit waiver list rather than tuning, because a retention gap found mid-incident is unrecoverable in a way no other failure is. The rule fires rarely, and every firing is a standing option loss measured in days of timeline.

## What I would hunt next

Three adjacent surfaces the playbooks imply but most programs never exercise. First, the IdP-to-SIEM path: every playbook assumes identity telemetry arrives in minutes, and nobody tests the response when the IdP logging pipeline itself is the degraded component -- a tabletop that kills the feed would watch the three clocks desynchronize. Second, third-party session inventories: OAuth grants that outlive credentials are enumerated in the account-compromise playbook but never inventoried in peacetime; a standing grant inventory with owner and expiry converts that section from forensics to lookup. Third, the decision table itself: nobody re-tests its triggers against current attack economics -- the exfil math behind "isolate now" changed at 10 Gbps cloud egress, and the table ages silently.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
