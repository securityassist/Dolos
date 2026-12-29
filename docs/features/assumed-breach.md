# Assumed breach

Most intrusions do not start at an open port. They start with one phished account. From there an
attacker reads Active Directory and plans a route to a domain admin, long before any exploit.

Assumed-breach mode lets Dolos start from that same place: one ordinary account you supply. It is
the single exception to "Dolos uses no credentials". It is off by default, and everything it does
is still read-only.

## What it does

Given one account, after the ordinary run, Dolos logs on to a domain controller **you named** and
reads two things with that account:

- **Privileged group members** (`ad_admins`): who is in Domain Admins, Enterprise Admins,
  Administrators and the other protected groups. These are the accounts an attacker wants to
  become.
- **Kerberoastable accounts** (`ad_spn_accounts`): the user accounts that carry a service
  principal name. An attacker can ask for a ticket for each and try to crack it offline. Dolos
  lists them only; it never requests a ticket. The report makes them a route to close, with what
  to do per account.

Both are authenticated LDAP reads over a protected channel (LDAPS). They log on, so a successful
read is a sign-in event (Windows 4624) and the reads are what the directory logs and Defender for
Identity can see. This is the point: these detections only fire on a logged-on read, so a
credential-free run cannot test them.

The findings go in the report, under "Assumed breach", with advice: shrink privileged-group
membership, and give service accounts long random passwords or use group managed service
accounts.

## The failed-logon markers

In this mode the [log marker](log-marker.md) also logs on, so you can check whether your
authentication logs reach your SIEM. Dolos sends one logon as a name that does not exist (`dolos`
plus the run's id):

- **LDAP**, as `<marker>@<domain>`, to at most two of the domain controllers you named;
- **SMB**, as the bare `<marker>` name, to at most two SMB servers the run found.

Each should appear in your authentication log as a failed logon with status "no such user"
(Windows 4625). The password is a random throwaway value, never your account's. It is not empty,
because Windows by default takes a name with an empty password as an anonymous logon and logs no
failure. The name cannot match a real account, so nothing is locked out.

This is tested against Samba only. On a Windows domain controller, check once by hand that the
marker appears as a 4625 event in its Security log. Until you have, a missing LDAP marker is no
proof that your domain controller's logs do not arrive.

The web and DNS markers are unchanged: a GET and a DNS query, no logon. A web or application
sign-in marker is not sent, because most servers do not log the username of a failed sign-in, so
it would prove little.

## The boundary still holds

- **Read-only.** No writes, no changes to ACLs or GPOs, no lateral movement, no password spray.
  Dolos never guesses, sprays or harvests a password.
- **One account you supply.** Its password sits in a file. The cage hands the file to
  `ldapsearch` with `-y`, so the password never reaches a command line, the planner, the model,
  the audit log or the report. The bind identity (the account name) is logged, because the audit
  trail must show which account did the reads.
- **Only to servers you named, and only if they prove who they are.** Any host can open an LDAP
  port, so the password never goes to a host just because the run found one. The cage refuses any
  other address. The connection is LDAPS, and the certificate must chain to your `ca_file` and
  carry the configured name. A fake server or a man in the middle gets no password.
- **One refused logon, then it stops.** A wrong password costs one failed attempt per run. The
  cage does not use the account again in that run, so Dolos cannot lock it out. When a domain
  controller cannot be reached, Dolos tries the next one you named. The report says what
  happened; it never shows a failed logon as an empty directory.
- **A separate registry.** The two credentialed actions live apart from the default 35, so the
  default set and its fingerprint are provably unchanged. Outside the mode the cage refuses them.
  The run_start record names the mode, the bind identity and a fingerprint of the credentialed
  actions, so an auditor sees exactly what ran.
- **Same cage checks.** Scope, exclusions, the fragile-host list, the scan window and the policy
  apply to these reads like any other action.

## Turning it on

Put the two files in `deploy/config/`: that folder is mounted in the container as `config/`, and
git ignores `*.pw` and `*.pem` there. In `deploy/config/scope.yaml`:

```yaml
assumed_breach:
  bind: svc-recon@corp.example       # a UPN or an LDAP DN
  password_file: config/recon.pw
  domain: corp.example
  domain_controllers:                # the only servers the account is used on (1 to 4)
    - {host: dc01.corp.example, ip: 10.0.0.10}
  ca_file: config/dc-ca.pem          # PEM: the CA that signed their LDAPS certificates
  acknowledged: true                 # required in production and test (see below)
```

- **The password file** holds only the password, without a line break: `ldapsearch` sends a line
  break as part of the password. Do not use `echo`. This asks for it without showing it:

  ```bash
  cd Dolos-Recon/deploy
  (umask 077; read -rsp 'Password: ' p; printf '%s' "$p" > config/recon.pw)
  ```

  Dolos refuses to start with an empty file or one with a line break.
- **The CA certificate** is your internal CA's root (and any intermediate) in PEM format.
- **The host name** must be the one in the certificate, and must resolve to that address on the
  Dolos host. If its DNS does not know the name, add it to `/etc/hosts` on the host and recreate
  the container with `./dolos down` and `./dolos up`.

Then start with `./dolos assumedbreach`. Give the account the fewest rights possible: an ordinary
domain user is enough.

In production and test the engagement must explicitly permit logged-on reads with this account:
set `acknowledged: true`. Without it the config is refused. The ordinary authorization (who
approved the scan, for which period, under which engagement) is required as always.

## What it proves, and what it does not

The reads show what one ordinary account can see in your directory today, and whether your SOC
sees a logged-on read at all. Finding the failed-logon marker proves that your domain controller's
authentication log reaches your SIEM. Neither proves that every AD log source arrives, and Dolos
still does not test what an attacker does after this first read.

## Detecting it

- [`ldap_simple_bind`](../../detections/ldap_simple_bind.yaml) fires on a named account that logs
  on over an LDAP simple bind. It is tested on the lab's Samba domain controller. List the
  applications that bind this way in `KnownSources`.
- [`ad_recon_ldap_queries.kql`](../../detections/hunting/ad_recon_ldap_queries.kql) is a hunting
  query for Windows domain controllers with Defender for Identity. It looks for the two searches
  themselves. The lab has no Defender for Identity, so this one is **not tested**.

Listing accounts with a service principal name counts as account discovery (T1087.002). It is not
counted as Kerberoasting (T1558.003), because Dolos requests no ticket. A read whose logon failed
counts as no technique at all.
