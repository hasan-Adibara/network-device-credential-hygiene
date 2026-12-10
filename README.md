# Network Device Credential Hygiene: a credential vault that forwards packets as a side effect

Network devices are the quietest holders of powerful credentials in any estate, and my thesis after years of assessing enterprise and telco networks is this: credential hygiene on network gear is worse than on servers by an order of magnitude, not because the devices are harder to secure but because nobody treats them as identity-bearing systems. A switch config is not configuration -- it is a credential store with a forwarding table attached. Every password line, SNMP community, SSH key, and TACACS secret in that config is an identity, and identity on network devices outlives employees, vendors, and entire architecture generations.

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

A working read community yields interface status, ARP and routing tables, system descriptions -- full topology reconnaissance with no authentication events to alert on. A working write community is a network compromise primitive: on classic Cisco IOS, writable SNMP with the OLD-CISCO-CPU-MIB-era `ccCopy` MIB family (CISCO-CONFIG-COPY-MIB) has historically allowed config retrieval and replacement without touching the CLI, which is why a write community is not a hardening gap but an equivalent of handing out enable access. The remediation is unglamorous and non-negotiable: SNMPv3 with authPriv (SHA or better, AES), unique credentials per trust zone, and ACLs limiting which sources may query at all.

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

Beyond passwords, device configs accumulate other long-lived secrets that config-file handling treats carelessly: SSH host keys (shared across device templates in some platforms, so one compromise implicates the fleet's identity), RSA key pairs generated for IKE or certificates with keys exportable from config backups, management URLs with embedded credentials, and pre-shared keys for IPsec tunnels sitting in plaintext in the same file as everything else.

Where do configs go? Backups land on TFTP servers with no authentication, on file shares readable by helpdesk, in version control with history that preserves every secret ever committed, and in monitoring tools that scrape configs for change detection and store them unencrypted. I assess the whole path: generation, storage, transport, retention, and deletion -- because a credential rotated on the device but preserved forever in a 2018 backup on an unauthenticated TFTP server has not been rotated at all. The secret's lifecycle is a property of the whole pipeline, and almost every network team has visibility into only the first stage.

## Rotation is the control that reveals everything else

Ask any network team how often device credentials rotate and the honest answer is "when someone leaves" -- and only for accounts tied to a person. Shared enable passwords, SNMP communities, TACACS secrets, and IPsec PSKs rotate approximately never, which means every departed engineer, every compromised laptop that ever held a config, and every vendor with historical access retains live credentials indefinitely. Network credentials have no natural expiry, so their lifetime is a policy choice, and the absence of the policy is a standing invitation.

A defensible baseline: unique administrative credentials per trust zone at minimum, unique per device where the management platform supports it; AAA (TACACS+ or RADIUS) as the primary path with local accounts reduced to a single per-device break-glass credential, tested annually and rotated on schedule; SNMPv3 everywhere with documented communities in a secret manager; and config backups treated as secret material with the same access controls as password databases.

## Firmware, defaults, and the vendor question

Credential hygiene extends below the configuration file. Device images ship with default accounts and vendor service credentials that some platforms silently re-create on upgrade; management interfaces on hardware cards (out-of-band controllers, PDU and UPS management, console servers) carry defaults that never appear in the running config the team reviews. The assessment therefore samples the boot environment and the management cards, not just the running config: check default account lists per vendor, verify that any vendor service access has been disabled or credentialed, and confirm that a device restored from backup does not resurrect credentials the hardening program believed were gone. The credential estate is larger than the configuration estate, and it is exactly the part that survives config sanitization, device reimaging, and audit cycles.

## Treat device credentials as monitored identities

The defender surface here is thin but buildable. Concretely: alert on authentication to device management interfaces from sources outside the declared management subnets (the management-plane reachability question becomes a detection rule the moment the allowed-source list exists). Monitor for local-user creation and `enable secret` changes in config diffs -- the persistent-access move after any device compromise, and a one-line diff. Track type-7 and default-community presence as a compliance metric with a burn-down owner, because these are measurable and their count going to zero is the only honest progress report.

Alert on SNMP queries from non-management sources: the read-community abuse is invisible to authentication logs but visible as traffic to UDP 161 from the wrong places. Treat TFTP as a protocol that should simply not exist -- any TFTP traffic on a modern estate is a finding, not a flow. And the cheapest highest-yield control in the entire space: daily config collection with diffing into a system the network team actually reads, because every credential lifecycle failure in this whole topic becomes visible as a diff someone did not expect.

One estate I assessed had the strongest password in any device config on a local account named after the integrator who deployed the core network in 2011. It survived two password-policy programs and three platform refreshes because it lived in the golden template, and the template outlived the company that created it. Nobody could tell me what the account did; the honest answer was nothing, except authenticate. Credential hygiene is not a device setting -- it is a lifecycle that has to be owned by someone, and "the template" is not a someone.

A network device is a credential vault that forwards packets as a side effect. Inventory its secrets the way you would inventory a domain admin list -- because that is what the config file is, and nobody is mopping the floor of a decade's accumulation on their own.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
