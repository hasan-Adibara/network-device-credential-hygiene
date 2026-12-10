# Network Device Credential Hygiene: a credential vault that forwards packets as a side effect

Network devices are the quietest holders of powerful credentials in any estate, and my thesis after years of assessing enterprise and telco networks is this: credential hygiene on network gear is worse than on servers by an order of magnitude, not because the devices are harder to secure but because nobody treats them as identity-bearing systems. A switch config is not configuration -- it is a credential store with a forwarding table attached. Every password line, SNMP community, SSH key, and TACACS secret in that config is an identity, and identity on network devices outlives employees, vendors, and entire architecture generations.

## The shadow identity store: a mental model

The model that organizes this assessment I call the shadow identity store: every network device holds a second directory of identities that no identity team owns, no SIEM watches, and no offboarding process touches. The store has three layers. The config layer: username lines, enable secrets, SNMP communities, PSKs, and SSH keys living in the running config and its backups. The template layer: the golden configs and automation playbooks that clone one credential across a fleet, so a single secret authenticates on hundreds of devices and a single leak is a fleet compromise. The fossil layer: credentials that exist in backups, TFTP archives, vendor templates, and old monitoring scrapes long after the device was reconfigured -- credentials nobody rotated because nobody remembers they exist. An attacker who obtains one config file does not inherit a device; he inherits the shadow directory of the whole network, and the assessment's job is to make that directory visible, attributable, and owned. The shift for clients is uncomfortable but productive: audit your switch configs the way you audit your domain admin group, because the privilege level is comparable and the governance is not.

## Local accounts are the archaeology layer

Every device I sample carries local accounts nobody can explain. The enable password from the original deployment, a username created for a vendor engineer in 2014, the "temp" admin from a migration, service accounts named for departed staff. The assessment technique is straightforward and effective: pull the config from a representative sample across sites and eras, enumerate every `username`, every `enable secret`, every local fallback account, and ask the client to attribute each one. The unattributed remainder is the finding, and it is rarely zero:

```bash
# from the config export: every identity line, ready for the attribution meeting
grep -E "^username |^enable (secret|password)|^ip ftp username|^snmp-server community" *.cfg | sort -u
```

Password format matters as much as presence. Cisco type-7 passwords are reversible obfuscation -- decodable in seconds with public tools, not a cryptographic control at all -- so their presence is a finding by itself even when the underlying password is strong. Where type-9 (scrypt) or PBKDF2-based hashes exist, verify the algorithm is actually in use, because many platforms will happily store a weak hash if the input was configured through a legacy path. The part that matters most: local accounts are the credential path that survives every AAA outage and every offboarding process, which makes them exactly what an attacker with one config read inherits wholesale.

## SNMP communities are the plaintext credentials nobody audits

SNMP remains the most common unmanaged credential in enterprise networks. Version 2c communities cross the wire in cleartext and function as usernames without passwords -- "public" for read, "private" for write on anything misconfigured, and vendor-default strings that survived a decade of device refreshes. I probe every device subnet with a small set of default and guessed communities, and the hit rate is consistently high enough that it structures my whole view of network operations: whoever configured these devices was moving fast, and nobody has audited since:

```bash
snmpstatus -v 2c -c public 10.10.0.5                          # read probe
snmpgetnext -v 2c -c private 10.10.0.5 .1.3.6.1               # write-tier probe (read-only check)
snmpbulkwalk -v 2c -c <found-community> 10.10.0.5 .1.3.6.1.2.1   # full topology harvest
```

A working read community yields interface status, ARP and routing tables, system descriptions -- full topology reconnaissance with no authentication events to alert on. A working write community is a network compromise primitive: on classic Cisco IOS, writable SNMP with the config-copy MIB family has historically allowed config retrieval and replacement without touching the CLI, so a write community is not a hardening gap but the equivalent of handing out enable access. The remediation is unglamorous and non-negotiable: SNMPv3 with authPriv (SHA or better, AES), unique credentials per trust zone, and ACLs limiting which sources may query at all.

The signal-versus-exposure mapping I assess against:

| Credential type | What it grants | Detection when abused | Field prevalence |
|---|---|---|---|
| type-7 password line | the password itself (reversible) | none -- it is static in config | near-universal on legacy fleets |
| default SNMP v2c read | topology, ARP, routes, interfaces | nothing -- no auth events | high, especially access layers |
| default/guessed v2c write | config pull/push via config-copy MIB | nothing on-device | lower but recurring |
| shared enable secret | device administration | one logon event, indistinguishable | very high |
| IPsec PSK in config | site-to-site tunnel identity | none until used | high on WAN estates |
| SSH key without passphrase | device administration | logon event only | moderate |

Read the right-hand column. It is dominated by "none" because these credentials authenticate silently -- the abuse of a network credential does not look like a logon, it looks like legitimate management traffic.

## Keys and secrets scattered across the config

Beyond passwords, device configs accumulate other long-lived secrets that config-file handling treats carelessly: SSH host keys shared across device templates in some platforms, so one compromise implicates the fleet's identity; RSA key pairs for IKE or certificates with keys exportable from config backups; management URLs with embedded credentials; and IPsec pre-shared keys sitting in plaintext in the same file as everything else. Where do configs go? Backups land on TFTP servers with no authentication, on file shares readable by helpdesk, in version control with history that preserves every secret ever committed, and in monitoring tools that scrape configs for change detection and store them unencrypted. I assess the whole path -- generation, storage, transport, retention, deletion -- because a credential rotated on the device but preserved forever in a 2018 backup on an unauthenticated TFTP server has not been rotated at all. The secret's lifecycle is a property of the whole pipeline, and almost every network team sees only the first stage.

## Rotation is the control that reveals everything else

Ask any network team how often device credentials rotate and the honest answer is "when someone leaves" -- and only for accounts tied to a person. Shared enable passwords, SNMP communities, TACACS secrets, and IPsec PSKs rotate approximately never, which means every departed engineer, every compromised laptop that ever held a config, and every vendor with historical access retains live credentials indefinitely. Network credentials have no natural expiry, so their lifetime is a policy choice, and the absence of the policy is a standing invitation. A defensible baseline: unique administrative credentials per trust zone at minimum, unique per device where the management platform supports it; AAA (TACACS+ or RADIUS) as the primary path with local accounts reduced to a single per-device break-glass credential, tested annually; SNMPv3 everywhere with documented communities in a secret manager; and config backups treated as secret material with the same access controls as password databases.

## The operator decision path

Credential assessments fork on how far to prove exposure without destabilizing the management plane. Fork one: probe SNMP communities actively or audit them from config alone? The tempting option is the active probe, because a live `snmpstatus` response is evidence no config review can match. Wrong turn on fragile estates: some access-layer devices and embedded gear handle unexpected SNMP load badly, and a bulkwalk across a /24 of ill switches can degrade a management plane that production traffic shares. The right move is config-first analysis, then a small, rate-limited probe set against a sample of subnets, read-tier first, write-tier verified with a single getnext rather than a walk. Fork two: demonstrate the write-community config-copy primitive or report it theoretically? The tempting option is the full pull -- retrieve the running config over SNMP and wave it as proof. Wrong turn: pulling a config through the same MIB an attacker would use can trip device CPU alarms and, on some platforms, writes an audit trail the change-control team then has to explain. The right move is proving read-level reach of the copy MIB and letting the write capability stand on the vendor's documentation plus the ACL gaps. Fork three: dump every attributed credential into the report, or deliver an inventory with masked values? The tempting option is the full dump, because nothing motivates rotation like a spreadsheet of live enable secrets. Wrong turn: that spreadsheet is itself a shadow identity store -- email it around and you have recreated the problem in Outlook. The right move is a masked inventory delivered through the client's secret manager, the rotation evidence -- not the values -- as the artifact.

## The arithmetic of the shadow store

The numbers that make this topic concrete are inventory and exposure numbers. Attribution arithmetic: across the config samples I pull, typically 20 to 40 percent of local identity lines cannot be attributed by the client in the attribution meeting -- on a 2,000-device estate, hundreds of live unowned credentials. Hash arithmetic: type-7 lines appear on a large share of legacy fleets, and one reversible line next to a TFTP backup is a password recovered without ever touching the device. SNMP arithmetic: default or guessable v2c communities answer on a meaningful share of access-layer subnets I probe, and one working read community converts a subnet into a topology map in minutes. Template arithmetic: where golden templates clone credentials, one leaked secret multiplies by the fleet size -- a 300-unit rollout is a 300-device breach from a single file. Rotation arithmetic: a shared enable secret untouched for five years has outlived, at typical attrition, most of the engineers who ever knew it -- the statistic that finally gets rotation policies funded. And the pipeline arithmetic: a config backup retained forever on an unauthenticated TFTP server means the estate's credential exposure window is not the rotation period but forever.

## Opsec and cost accounting

The opsec profile is gentle compared to most assessments, and the discipline is in keeping it that way. Passive layer: config collection via the client's own backup system, attribution meetings, backup-path review, TFTP traffic sampling from existing flow data -- zero management-plane contact. Active layer: SNMP probes limited to designated sample subnets, rate-limited, read-tier first, write-tier reduced to single-packet verification. What I refuse: no brute forcing of SNMP communities at scale, no config-copy write operations on production devices, no enable-password cracking beyond offline checks against the client's own hashes with their authorization, and no probing of management interfaces outside the agreed source address. One caution worth writing down: the output of this assessment is itself credential material, so the working files are handled under the client's secret-management rules from day one -- an assessor who emails himself a config dump has just added a line to someone else's shadow store. Client-side cost: config exports for a representative sample (roughly 5 to 10 percent of the fleet, stratified by site and era), backup infrastructure access, one attribution meeting with the network leads, and a day of platform-team time for SNMPv3 migration scoping. The attribution meeting is the highest-yield hour in the engagement.

## Failure modes: how credential assessments mislead

The first failure is the running-config fixation: reviewing only the live config while the fossil layer -- backups, templates, monitoring scrapes -- keeps every retired credential alive; assess the whole pipeline, storage through deletion. The hash failure is the type-9 comfort: seeing scrypt hashes and marking the fleet green, while the platform stores weak hashes for anything entered through legacy syntax -- verify the algorithm per line, not per platform. The AAA failure is the fallback trap: counting TACACS+ integration as solved and ignoring that every device keeps a local break-glass account whose password has not changed since commissioning -- treat local accounts as their own control set with their own rotation. The scope failure is the template blindness: sampling device configs and missing the golden templates, which is where the fleet-wide credentials live -- one template review outranks a hundred device samples. And the reporting failure is the value dump: delivering live secrets in plaintext artifacts that circulate forever, recreating the shadow store inside the client's own remediation program. The template-fossil case is my standing example: one estate had the strongest password in any device config on a local account named after the integrator who deployed the core network in 2011. It survived two password-policy programs and three platform refreshes because it lived in the golden template, and the template outlived the company that created it. Nobody could tell me what the account did; the honest answer was nothing, except authenticate.

## Treat device credentials as monitored identities

The defender surface here is thin but buildable. Concretely: alert on authentication to device management interfaces from sources outside the declared management subnets (the reachability question becomes a detection rule the moment the allowed-source list exists). Monitor for local-user creation and `enable secret` changes in config diffs -- the persistent-access move after any device compromise, and a one-line diff. Track type-7 and default-community presence as a compliance metric with a burn-down owner, because these are measurable and their count going to zero is the only honest progress report. Alert on SNMP queries from non-management sources: the read-community abuse is invisible to authentication logs but visible as traffic to UDP 161 from the wrong places. Treat TFTP as a protocol that should simply not exist -- any TFTP traffic on a modern estate is a finding, not a flow. And the cheapest highest-yield control in the entire space: daily config collection with diffing into a system the network team actually reads, because every credential lifecycle failure in this topic becomes visible as a diff someone did not expect. Credential hygiene is not a device setting -- it is a lifecycle owned by a named person, and a lifecycle owned by "the template" is owned by nobody.

## The dialectic: the strongest credential defense, argued honestly

The strongest network-device credential posture I have assessed: TACACS+ with per-command authorization; local accounts reduced to one sealed break-glass credential; SNMPv3 authPriv with v2c disabled at the template level; type-9 hashing enforced by config compliance; config backups encrypted in a secret manager; every credential owned and rotation-dated. Against the classic attack set it is genuinely strong: type-7 recovery has nothing to recover, default communities are deleted, the fossil layer is drained. I have lost arguments against estates like this. The bypass evolution runs elsewhere. First, the automation layer: the live secret moved to the Ansible vault password, the NAC API key, the IPAM service account -- a credential store with worse governance than any switch config I have audited. Second, the human layer: per-command authorization is only as strong as the account that logs in, and a phished network admin walks through the best device hygiene in the world. Where it genuinely holds: one config leak stops equaling a fleet; it equals one device, with the rest reachable only through paths that generate authentication events. What it does not do is remove the target -- it moves it from the config to everything that touches the config.

## End-to-end trace: one SNMP community, from config to compromise

One artifact: a v2c read community, "publ1c-ro", set in a 2016 rollout, never touched since.

1. Birth. The commissioning engineer edits the template's placeholder community slightly and applies it to 300 switches. Transition: a credential is born with no owner, no expiry, no record.
2. Replication. The golden template carries it to every future device; three refresh generations later it exists on 900 nodes. Transition: one secret becomes fleet-wide by construction.
3. Fossilization. The rollout config lands on TFTP, the server decommissions into a file share, the share is copied into a monitoring tool. Transition: the credential outlives its devices.
4. Discovery. An attacker with one foothold on the share greps the archives; the string surfaces in seconds. Transition: the shadow store is read with no packet sent to any device.
5. Use. From a user VLAN, `snmpstatus -v 2c -c publ1c-ro` against the nearest access switch answers. Transition: UDP 161 traffic no authentication log records.
6. Harvest. A bulkwalk of .1.3.6.1.2.1 returns interfaces, ARP, routes, and the management VLAN addressing. Transition: topology mapped without touching a management protocol.
7. Pivot. The ARP table names the gateway and the NAC server. Transition: reconnaissance completes unlogged.

Every hop before step 5 was invisible to device telemetry, because the credential was born, replicated, and stolen in the file layer.

## Actor tiers: three budgets, one community string

Script kiddie: runs the default-community list from a pentest distro across the live subnet range; loud UDP scans, whatever answers gets walked. Telemetry: UDP 161 probe volume any flow sensor sees.

Organized intrusion set: never probes. Configs come from a compromised backup server or monitoring platform, credentials are extracted offline, each used exactly once, from a management subnet where the pivot allows, timed with legitimate polling. The tell is the file-share access weeks earlier that nobody correlated.

Advanced / resourced actor: does not need the community. They compromise the network management platform itself -- the system that legitimately holds every credential and pushes configs -- and the fleet obeys. Defenders see a legitimate management session doing legitimate things; the platform's telemetry matters more than any device's.

## Detection engineering: one rule, honest false positives

```yaml
title: SNMP query from non-management source
id: 3a7c9e14-52b8-4d0f-9e21-88c4a6b30d77
status: stable
logsource:
  category: network_connection
  product: zeek
detection:
  selection:
    service: 'snmp'
    dst_port: 161
  filter_mgmt:
    src_subnet|contains:
      - '10.10.100.0/24'
      - '10.10.120.0/24'
  condition: selection and not filter_mgmt
tags:
  - attack.t1046
```

False-positive budget: printers, UPS cards, and voice gateways answering SNMP from user VLANs -- a few dozen reviewed events per week until the asset inventory catches them, then near-silent. I accept the burn-in because the alternative leaves the one protocol that authenticates silently outside detection entirely.

## What I would hunt next

The automation credential layer: every network-automation stack holds a decryptable fleet secret -- vault, access log, and backup path, before auditing another switch. The vendor service layer: support tunnels and call-home credentials, outside every rotation cycle I have seen reviewed. The IPv6 management plane: dual-stack devices whose v6 addresses never made it into the ACLs or the monitoring scope, because the v4 inventory was the inventory.
**The line I will sign: a network device is a credential vault that forwards packets as a side effect. Inventory its secrets the way you would inventory a domain admin list -- because that is what the config file is.**

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
