# Incident Response Playbooks

These are decision-oriented IR playbooks, written for the first two hours of an incident, when most of the damage is decided. They are not procedure manuals; each one is built around the decisions that are genuinely hard under pressure, with the tradeoffs stated rather than hidden.

## Playbook format

Each playbook carries trigger conditions, a first-hour checklist, containment options with their tradeoffs, evidence preservation steps, communication templates, and the decision tree for the hardest call in that scenario. The first-hour framing is deliberate: after two hours, the incident has an incident commander, a bridge, and momentum; the first two hours are where an unprepared organization loses options it did not know it had.

## Ransomware

The first-hour decisions are scope of isolation (host, segment, or site), confirmation of crypto activity versus a false positive, and backup status verification, all before any ransom conversation. The tradeoffs table is the core of the playbook: killing the network buys time but kills visibility, while selective isolation preserves both, but only when you have the telemetry to see what is still moving; the playbook states which telemetry supports which choice, because that decision is made with the monitoring you actually have, not the monitoring you wish you had. Evidence preservation under pressure: memory before shutdown, always, and the playbook includes the acquisition order and the reason, because the instinct to power off is strong and usually wrong.

## Account compromise

Scope determination is the golden question: where else did this identity go? The playbook walks the session and token inventory, the service accounts sharing credentials, and the OAuth grants that outlive the password. Session revocation done right covers the revocation gaps that leave attackers logged in: refresh tokens, persistent cookies, and the application sessions that never check the directory again. The reset problem is stated bluntly: password resets without session and token revocation are theater, and the playbook includes the verification steps that prove revocation actually happened, because "we reset the password" has closed more reopened incidents than any other sentence in IR.

## Insider scenarios

Insider cases are procedurally different from technical ones from minute one: evidence handling under legal hold basics, chain of custody, and the recognition that the IT helpdesk ticket is already evidence and must stop being edited. The discretion protocols cover detection-to-action timing with HR and Legal, because acting too fast burns the investigation and acting too slow extends the exposure, and the playbook's decision tree exists precisely because neither mistake is recoverable.

## Cross-cutting

Communication templates cover internal, executive, and the customer notification decision framework, with the regulatory clocks referenced per jurisdiction family. The after-action review format is built to produce changes rather than blame: findings phrased as system properties rather than individual failures, each with an owner and a date, reviewed at a fixed interval. The playbooks also carry the quiet lesson from real incidents: the organizations that respond well are the ones that practiced the first two hours, not the ones with the thickest plan.

## Scope and authorization

Playbooks are for teams responsible for responding to incidents in their own environments or supporting clients under an IR engagement agreement. Evidence handling steps assume you operate under your jurisdiction's legal requirements, and the legal-hold and notification sections defer to counsel, because the playbook's job is the technical decision layer, not the legal one.