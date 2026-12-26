# Where to place a decoy

A decoy is something new that no legitimate user touches: a host on an unused address, a
share, a web path, a DNS record, an account. Any touch is an alert you can trust, but only if
an intruder comes there. The run shows where it did, so the report names the **three places**
where a decoy pays off most, picked one at a time:

1. **What your SOC missed:** a decoy there gives an alert where detection falls short. From
   `dolos compare` when you ran it; until then from the Dolos rule pack, and the report says so.
2. **What it adds:** each place covers what the earlier picks did not, so two file servers do
   not take two of the three places while a technique is still uncovered.
3. **How early the intruder came there:** a decoy at step 3 fires before it has learned much.

| Decoy | Proposed where | Only when the run |
|---|---|---|
| A host on an unused address | the free address among the live hosts of a segment that was swept, in scope and not excluded | swept or scanned that segment |
| A share with a decoy document | a server whose shares were listed | listed shares there |
| A canary path (`/backup.zip`, `/.env`) | a web server that was probed | probed that web server |
| A DNS record | the DNS server | queried DNS (reverse sweep, zone transfer) |
| A honeytoken account | the domain found | looked up accounts, the password policy or trusts |

Never on a fragile or excluded host, and never an existing host or share: a real user would
touch it. A decoy host counts only what touching its address proves (the sweep and the scan);
what it offers besides is named, not counted. This is advice: Dolos places nothing and sends
nothing for it, and the three places are in `report.json` (`decoys`) for your own tooling.
