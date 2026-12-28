# What a run does

One scenario, `subnet_recon`, covers every network: it finds the hosts, then looks at each
service it finds. The sections after it say what that means for Windows networks and for the
other services you are likely to have.

## The `subnet_recon` scenario

`pta run` (or `dolos start`) lets a planner work through the scope on its own: it proposes a
step, the cage decides, the planner reads the result and picks the next step.

**The scripted planner (the fallback and the test scenarios) has a fixed order** (the LLM
agent picks its own order, and the approval comes at its first step that is not discovery):

1. **Scan, nmap only:** ping sweep (excluded addresses passed to `nmap --exclude`), a port
   scan of every live host, version detection on the open ports.
2. **Results:** hosts, open ports, versions, and the follow-ups Dolos plans. With
   `approve_followups: true` (the default) the run waits here for `./dolos approve`. The wait
   does not count toward `max_duration_s`; without an answer within `approval_wait_s` (default
   8 hours) the run ends without follow-ups. The scan window and the authorization still hold
   once you approve.
3. **Follow-ups by open port:** web paths, fingerprint and content on web servers, host keys
   on SSH, shares, dialects and users on SMB, the RootDSE, SRV records and user names on a
   domain controller, banners on anything else.

The scripted planner is not an LLM, but it imitates how an AI agent works a network, so the
telemetry looks like one:

- **Adaptive.** A sweep finds live hosts, each live host gets a port scan and version
  detection, each open service gets follow-ups that fit it: web paths for a web server, host
  keys for SSH, a share listing for SMB, the RootDSE for a domain controller. A readable
  `robots.txt` makes it dig further; a RootDSE that names the domain leads to its SRV records.
- **Varied but replayable.** Order, parameters and path choices come from a seeded random
  generator. Two runs differ; the same seed (`--seed`, or `seed:` in the config) replays a run.
- **Hops between hosts** in the follow-up phase, with a preference for the host it just
  looked at.
- **Agent rhythm** in the follow-up phase: quick bursts of tool calls, a pause of a few
  seconds to "think" after a finding, now and then a long deliberation. The
  [pace](pace.md) stretches or shortens those pauses. The scan phase runs
  straight through, like a scanner.
- **Explains itself.** Every step carries a one-line reason, written to the audit log as
  `planner_note`.

```text
$ pta run config/lab.yaml
scenario subnet_recon, seed 42, scope ['10.66.2.8/29']
[   1.5s]  1. ping_sweep       map live hosts in 10.66.2.8/29
...
[ 119.6s] 16. nse_safe         LDAP on 10.66.2.13:389: looks like a domain controller; read its RootDSE
[ 136.0s] 17. dns_srv_lookup   10.66.2.13 is a domain controller for dolos.lab: ask its DNS for the domain's SRV records (other DCs, Kerberos, global catalog)
[ 137.3s] 18. nse_safe         which SMB dialects does 10.66.2.13 speak, and does it require signing?
[ 138.7s] 19. smb_list_shares  SMB on 10.66.2.13: list its shares without credentials
...
done: 23 steps in 171s (no more leads); hosts found: 10.66.2.10, 10.66.2.11, 10.66.2.12, 10.66.2.13
```

The lab config sets `approve_followups: false`, so the demo and CI run unattended. Without it,
`pta run` in a terminal asks before the follow-ups. On the practice lab this run leaves no blind spots, and the
[`ai_agent_recon_burst`](../../detections/ai_agent_recon_burst.yaml) rule sees seven recon techniques
from one source.

## Windows and Active Directory

Dolos runs wherever Docker runs: on premises, in a branch office, or in any cloud (Azure,
AWS, Google Cloud). Many of those networks are Windows networks with Active Directory, and
Dolos handles them with the same read-only actions:

- **Host discovery over TCP.** Firewalls often drop ping: the Windows firewall does by
  default, and so do many cloud security groups. So the sweep also knocks on the usual
  server ports (22, 80, 135, 139, 443, 445, 3389, 5985) next to ICMP echo.
- **What a Windows service tells any client**, through allowlisted NSE scripts: SMB dialects,
  signing and clock (`smb-protocols`, `smb2-security-mode`, `smb2-time`), the NTLM info of RDP,
  SQL Server and web logins (`rdp-ntlm-info`, `ms-sql-ntlm-info`, `http-ntlm-info`: computer
  name, domain, Windows build), and SQL Server's version (`ms-sql-info`).
- **Domain controllers.** LDAP on 389 or 3268 gets an anonymous RootDSE read
  (`ldap-rootdse`), which names the domain. Only then, if the host also runs DNS, the planner
  asks that server for the domain's SRV records (`dns_srv_lookup`): the DC locator records for
  LDAP, Kerberos, the global catalog and password changes.
- **More of what a domain controller tells anyone.** The RootDSE once more over UDP, the way
  Windows clients locate a DC (`cldap_ping`); the RPC services its endpoint mapper lists
  (`rpc_endpoint_enum`, `rpcclient epmlookup`); the password and lockout policy, if it gives it
  without a logon (`password_policy_discovery`: minimum length, complexity, lockout threshold);
  and the domains it trusts (`domain_trust_enum`). The policy is evidence in the report for
  the defender: it shows how much guessing an account allows. Dolos itself never tries a
  password.
- **Names for addresses.** A DNS server in the scope is asked for the PTR names of the scope
  networks (`reverse_dns_sweep`, `nmap -sL`). The cage refuses a DNS server outside the scope,
  so an internal address list never goes to an outside resolver.
- **Certificates and enrollment.** TLS ports (443, 636, 3269, 3389, 8443 and others) get their
  certificate read (`tls_cert_inspect`): the subject names the host, other names in it are
  listed as seen and never scanned. Web hosts and DCs are checked for AD Certificate Services
  web enrollment on `/certsrv/` (`adcs_endpoint_discovery`, status code only).
- **RDP** gets whether it requires NLA, its NTLM info and its certificate (`rdp_fingerprint`).

The practice lab has a Samba Active Directory domain controller (`dc.dolos.lab`) to try this
on, and three detections watch for it (see [Detections](detections.md)).

## Beyond Windows: mail, files, WordPress, SNMP and DNS

The same rule applies to the services found in most networks next to Active Directory: ask
what any client may ask, and stop there.

- **UDP.** After its TCP scan, and only if that shows no fragile device, each host gets a short
  UDP scan of at most 100 ports (DNS, DHCP, TFTP, NTP, NetBIOS, SNMP, IKE, syslog, SSDP among them).
- **SNMP.** An agent that answers the community `public` gets its system description,
  name and interfaces read (`snmp_query`).
- **DNS.** Every DNS server is asked for a zone transfer of every domain the run has learned
  (`dns_zone_transfer`, with `dig axfr`). The domain can come from LDAP, from a mail server's
  greeting or from an NTLM banner.
- **Mail.** An SMTP server gets `smtp-commands`, whose greeting usually names the mail domain,
  and then a user enumeration against that domain (`smtp_user_enum`).
- **NFS.** A portmapper or NFS port gets its export list read (`nfs_list_exports`); nothing is
  mounted.
- **WordPress.** A site with `/wp-login.php`, or one that httpx recognises as WordPress, gets
  its plugins, themes and authors listed (`wordpress_enum`). This uses nmap's
  `http-wordpress-enum` and `http-wordpress-users`, not WPScan: WPScan downloads its
  vulnerability database from the internet at every start, and nothing in Dolos phones home.
- **Banners.** IMAP, POP3 and VNC get their safe info scripts (`imap-ntlm-info`,
  `pop3-ntlm-info`, `vnc-info`).
- **Databases.** SQL Server, MySQL, Redis, Elasticsearch and MongoDB ports get the product and
  version they tell any client (`db_fingerprint`); nothing is queried.
- **Exposed management.** A Docker API (2375, 2376) or a Kubernetes API or kubelet (6443,
  10250) is asked only whether it answers without a logon and which version it runs
  (`container_api_probe`). rsync lists its modules (`rsync_module_list`), IKE on UDP 500 names
  its VPN product (`vpn_ike_fingerprint`) and TFTP on UDP 69 its server (`tftp_probe`). No file
  is fetched: guessing TFTP file names is out.
