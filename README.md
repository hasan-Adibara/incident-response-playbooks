# Incident response playbooks: the first two hours are a decision problem, not a procedure problem

Three a.m. There is one startled analyst, an incomplete picture, and a set of irreversible decisions being made by whoever happens to be boldest. That is the state of most organizations between minute zero and the arrival of an incident commander, a bridge call, and momentum around hour three -- and it is the window in which an unprepared organization loses options it did not know it had. These playbooks exist for that window. They are decision documents, not procedure manuals -- each one is built around the genuinely hard calls in its scenario, with the tradeoffs stated instead of hidden, because a checklist that hides tradeoffs fails exactly when the situation stops matching the checklist. Everything here comes from incidents and IR-style engagements I have run or been pulled into, and from watching which early decisions aged well and which ones the organization spent months unwinding.

## Containment is a tradeoff, not a reflex

The reflexive containment move -- pull the network cable, kill the segment -- is often the wrong first move, and the reason is visibility. Killing the network buys time but blinds you: you no longer see what is still moving, exfiltrating, or pivoting, and blind containment of a ransomware event frequently converts a contained incident into an unknown-scope incident. The playbooks state which telemetry supports which containment choice, because that decision is made with the monitoring you actually have, not the monitoring you wish you had. If you lack the telemetry to track lateral movement, aggressive isolation is the honest choice; if you have it, selective isolation preserves both containment and evidence. Every playbook therefore opens with the same question -- what can you currently see, at what latency, over what retention -- before it offers a single action.

## The three clocks

The organizing model I hand to new incident commanders is what I call the three clocks: every incident runs on three clocks, and the fight is the difference between their speeds. The attacker clock is how fast the adversary converts access into objectives -- for a competent operator, hours: initial access to credential theft to lateral movement to staging can all happen inside a single shift. The defender clock is your escalation latency -- detection routed, triaged, commander appointed, authority granted -- which in unprepared organizations is measured in half-days because it runs through human approval chains. The evidence clock is your telemetry's retention, and it is the cruelest: default Windows Security log rotation on a busy server fills its 20 MB in hours, Microsoft 365's Unified Audit Log holds 180 days standard (a year only with E5/G5), and a shop with seven days of local retention has already lost the access event by the time anyone looks. The model explains the classic failures without any exotic theory. The seven-day-retention shop discovering eleven-day-old initial access has simply lost the evidence clock before the whistle. The org that contained beautifully but spent nine hours getting sign-off to isolate has been losing the defender clock the whole time. When I audit a client's IR readiness, I am really measuring the speed of their three clocks, because playbooks are cheap and clock-speed is what actually decides outcomes.

## Memory before shutdown, always

The instinct under pressure is to power off the compromised host, and it is usually the costliest evidence decision available. Volatile memory holds the injected code, the injected threads, the master keys, and the C2 configuration that disk forensics will never see -- and in modern intrusions, where the payload frequently exists only in memory, powering off destroys the malware itself. The acquisition order is fixed and reasoned: memory capture first, then targeted volatile artifacts, then disk image, then network state. The acquisition itself must be defensible:

```
# memory acquisition on a live Windows host, output to an external write-once device
winpmem_v3.3.rc3.exe -o \\.\E:\ir\WS0421-20261209.raw --volume_format raw
# hash before the drive leaves the room -- the chain of custody starts here
certutil -hashfile E:\ir\WS0421-20261209.raw SHA256 > E:\ir\WS0421-20261209.raw.sha256
```

Run the arithmetic on the capture window so nobody is surprised at the bridge: a 32 GB RAM image on USB 3 at a realistic 300-400 MB/s lands in 80 to 110 seconds; the same host on a USB 2 enclosure at 30 MB/s is eighteen minutes, and eighteen minutes of an unresponsive machine is when someone in the room reaches for the power button. Print the expected duration next to the step. When imaging is not possible in the window available, the triage collection is the honest fallback:

```
# triage collection without full imaging -- the 20-minute version when imaging is not possible
Get-ChildItem -Recurse "$env:SystemRoot\Temp","$env:TEMP" |
  Where-Object LastWriteTime -gt (Get-Date).AddDays(-3) | Copy-Item -Destination E:\ir\tmp
wevtutil epl Security E:\ir\WS0421-security.evtx
wevtutil epl Microsoft-Windows-Sysmon/Operational E:\ir\WS0421-sysmon.evtx
```

The shutdown instinct is cultural, and it is old: it comes from an era when disk was the evidence and downtime was the cost.

## The operator decision path in the first hour

The first hour is a short decision tree, and the forks matter more than any command. Fork one: is this crypto activity or something quieter? The tempting option when the alert says ransomware is to begin recovery immediately -- reimage, restore, move on. It is the wrong turn, because in the modern pattern the encryption is the last event, not the first: the operator spent days stealing data and mapping the estate before detonating, and rebuilding without the pre-encryption timeline guarantees a repeat. The right order is confirm crypto, then hunt backwards for the staging before you restore anything. Fork two: scope from the alert or scope from the identity? The tempting option is to scope to the flagged host -- one machine, clean containment, tidy ticket. Wrong turn, because the alert names where you saw the attacker, not where the attacker started; the identity path (which accounts, which sessions, which OAuth grants) is almost always wider than the host path. Fork three: does the client want the attacker watched or evicted? Eviction feels decisive and is frequently premature -- evicting before you understand the initial access vector hands the adversary a free re-entry and burns your only chance to watch the tooling.

## Account compromise is a session problem, not a password problem

The golden question in an account compromise is scope: where else did this identity go? The playbook walks the session and token inventory, the service accounts sharing credentials, the OAuth grants that outlive the password, and the application sessions that never re-check authentication after a revocation. The concrete artifacts that outlive a password reset: refresh tokens at the IdP, persistent browser cookies, Microsoft 365 mailbox forwarding rules (check `Get-InboxRule` and the transport-rule equivalent), OAuth consent grants under the account's app authorizations, registered MFA devices, and any PAT or app password the account issued. Password resets feel decisive and frequently accomplish nothing -- the attacker's refresh tokens survive the reset, and the mail forwarding rules survive everything short of an explicit check. Identity compromise response has to enumerate every artifact that outlives the credential, because the credential was never the attacker's real asset; the session was. Organizations that treat password reset as remediation are closing the door the attacker already walked through and calling the room secure.

## Ransomware: the backup question comes before the ransom question

The ransomware playbook sequences the first hour deliberately: confirm crypto activity versus a false positive, establish scope of isolation, verify backup status -- all before any ransom conversation exists. The ordering matters because the ransom decision is only rational after you know your recovery position, and organizations that open the negotiation channel first negotiate from panic. The backup verification step is the one that gets faked: backups exist, but existence is not recoverability, and the playbook demands evidence -- a test restore of a critical dataset, not a dashboard showing green. The technical details that decide the hour: whether the backup catalog itself is on a domain-joined system (it usually is, and ransomware operators look for it first), whether the backups are application-consistent or crash-consistent for the database tier, and whether restore tooling exists outside the encrypted estate. The entire negotiation-position calculus depends on a fact most organizations have never verified under pressure -- and discovering your backups are unrecoverable during an incident is the most expensive possible time to learn it.

The exfiltration math belongs here too, because it decides whether you are negotiating from strength. An attacker staging 100 GB on a Comcast-class 10 Mbps business uplink needs 800 Gbit / 10 Mbit = 80,000 seconds, call it 22 hours of continuous egress; at a modest 1 Mbps throttled channel it is nine days. That is why egress volume baselining is one of the few detections that reliably buys back negotiating position: a terabyte out the door is visible in netflow to anyone who looks, and it tells you the backup-negotiation conversation is happening from a weaker position than the dashboard suggests.

## Insider scenarios break the perimeter assumption

The insider playbook exists because every other playbook assumes the threat arrives from outside, and insiders invalidate every control built on that assumption. The first-hour questions are different: normal authentication, normal tooling, abnormal intent. There is no malware to contain and often no policy violation to point at, which means the response is evidentiary rather than technical -- preserve the access records, the data movement records, and the intent context, in that order, and involve HR and legal before touching anything, because mishandling an insider case has employment-law consequences that outlive the security ones. Insider response is also where the organization discovers how much of its monitoring was aimed outward: the telemetry that catches an external attacker -- perimeter alerts, malware detection -- is nearly blind to an authorized identity doing unauthorized things, and the gap can only be closed with behavior-over-time baselines that must exist before the incident.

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

Why a table and not a runbook? Because pre-agreed decisions convert the boldest-person-in-the-room problem into a lookup, and the lookup is only valid if it was argued through in daylight, once, by people who understood the costs.

## Cost accounting: what each response move costs

Response actions are purchases, and they should be priced in noise, artifacts, and options destroyed. Full network isolation of a host: cheap in noise (the attacker notices, which is sometimes acceptable), expensive in lost trail -- every hour of blind isolation is an hour of attacker behavior you will never reconstruct. Aggressive password resets across the domain: decisive-looking, but it floods Entra sign-in telemetry with thousands of forced reauths and MFA prompts in an hour, which is exactly the condition in which the attacker's one anomalous sign-in hides, and it triggers helpdesk load that slows everything else. Killing a compromised service account: correct, but every downstream integration it feeds starts failing within minutes, so the playbook prices that by dependency map before the kill, not after. The loudest move on the whole board is domain-wide credential rotation -- it is the one action the adversary cannot fail to notice, so it belongs late in the sequence unless the situation forces it. The quietest valuable move is log preservation (snapshot event stores, raise retention, export the UAL): nearly zero attacker-side signal, maximal downstream value. When a bridge call debates two actions, I ask which one is reversible. Preserve logs and you can always contain later; contain first and you can never unpreserve the trail.

## Failure modes and how they announce themselves

Memory acquisition fails quietly and often: winpmem's driver gets blocked by an enforced driver-signature policy or an EDR with kernel protections, and the tool exits with an access-denied style error that a stressed analyst reads as "tool broken." Wrong recovery: reboot and retry, which destroys the evidence the tool was for. Right recovery: capture triage artifacts (Sysmon log, $MFT, prefetch, registry hives) live, and pull the memory image later via hypervisor snapshot if the host is virtualized -- which is also the argument for preferring VMs for high-value roles. Second failure: `wevtutil epl` on the Security log returns nothing on a host where log access is restricted or the log has already rotated past the incident window. The tell is an .evtx file of a few hundred kilobytes. Wrong recovery is moving on; right recovery is immediately querying the Siem/forwarder copies, which is why the playbook exports central logs in parallel, not as an afterthought. Third: the test restore succeeds for a file share but the database tier restores as crash-consistent with 40 minutes of lost transactions, discovered mid-recovery. The tell is a restore tooling that has only ever been exercised on shares. Right recovery is a peacetime restore drill per tier, annually, with the results written into the ransomware playbook's expected-recovery-time column.

## Communication is containment for humans

Every playbook carries communication templates, and that is not bureaucracy. The second leak vector in every incident is the organization's own staff -- well-meaning employees posting about outages, executives speculating on timelines, teams forwarding indicators to vendors before containment. Templates constrain that, the same way isolation constrains the attacker.

The single pattern I see most often, year after year: organizations discovering during the incident that their event log retention is seven days, and the initial access happened eleven days ago. The incident becomes an archaeology project precisely when speed matters most. Retention is an incident-response control, and it is set in peacetime or not at all.

An incident response plan is not measured by how well it runs when everything goes to plan. It is measured by which options it preserves when nothing does -- and the first two hours are where those options are spent or saved.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
