# Client engagements

When Security Assist runs Dolos in a client's network, these are agreed in writing before the
first run. The list is a checklist for the engagement letter and the data processing
agreement, not a contract template; both are reviewed by the parties' own counsel.

## Engagement letter (rules of engagement)

| Item | Why it matters | Where it ends up in Dolos |
|---|---|---|
| **Scope**: networks, as CIDRs | Dolos touches nothing else | `scope:` |
| **Exclusions**: critical, medical, industrial or third-party systems | Never touched, not even by the ping sweep | `exclude:` |
| **Period**: first and last day | The cage refuses every action outside it | `authorization.date`, `authorization.valid_until` |
| **Window**: days and hours, time zone | Runs only then; a run stops when the window closes | `window:` |
| **Authorizer**: name and role at the client, entitled to authorize testing of this network | Recorded in every run | `authorization.by` |
| **Reference**: engagement or order number | Ties every run to this letter | `authorization.reference` |
| **What Dolos does**: read-only reconnaissance, user enumeration without passwords, no exploitation | Sets expectations; the action list in [How Dolos works](../how-it-works.md#how-the-boundary-is-enforced) is the annex | The action registry |
| **Assumed breach** (optional): whether the client wants credentialed AD reads with one account they supply, and which account | The one exception to "no credentials"; still read-only. Needs its own line in the letter. See [assumed breach](../features/assumed-breach.md) | `assumed_breach.acknowledged: true` and the account; recorded in every run |
| **Local AI model**: the run is driven by a model on the Dolos host, nothing leaves it | Some clients ask about AI; the model only proposes, the cage decides | `llm.model` |
| **Approval step**: whether the client wants to see the scan results before follow-ups | Human in the loop | `approve_followups:` |
| **Contacts**: operator, client's technical contact, SOC, escalation, with phone numbers reachable during the window | Someone to call when something breaks | The runbook |
| **Stop criteria**: who may order a stop, and how | Anyone on the contact list can stop a run | `./dolos stop` |
| **Where Dolos runs**: a host supplied by the client, or one brought in by Security Assist | Determines who manages the host | |
| **Third parties**: hosting providers or MSPs whose systems are in scope, and their permission | Scanning a provider's systems needs the provider's consent too | `exclude:` until given |
| **Deliverables**: report, SIEM comparison, audit log | What the client receives | `out/report.md`, `out/compare.md`, `out/audit.jsonl` |
| **Who may read the report** | It lists possible attack paths through the client's network. Agree on the readers and how it is sent | `attack_paths: false` in the config leaves the paths out |
| **Deletion**: when Security Assist deletes the run output | Storage limitation | `dolos purge --older-than 0 --yes` |
| **Liability** for disruption despite the safeguards | Read-only does not mean zero risk | [Residual risks](residual-risks.md) annexed |

## Data processing agreement (Article 28 GDPR)

The client is the controller; Security Assist processes on the client's instructions. Beyond
the standard clauses, the agreement records:

- **subject and duration:** reconnaissance simulation during the engagement period;
- **categories:** account names, host names and IP addresses (see
  [data protection](data-protection.md));
- **location:** only on the Dolos host inside the client's network, or on a host brought in
  by Security Assist that stays in the client's premises; no transfer to third parties or
  outside the EU; no cloud services involved, including for the AI model;
- **sub-processors:** none;
- **security measures:** the [threat model](threat-model.md) and
  [control mapping](control-mapping.md) as annex;
- **deletion:** run output deleted at the end of the engagement, or handed over and then
  deleted, with confirmation in writing;
- **assistance:** Security Assist supports the client's DPIA with the
  [data protection](data-protection.md) description.

## A host brought in by Security Assist

If Security Assist brings its own Dolos host into the client's network:

- full-disk encryption, and no other client's data on it;
- the client's network team decides where it connects (VLAN, SPAN port);
- after the engagement: `dolos purge --older-than 0 --yes`, and the disk is wiped before the
  host is used for another client.
