# SAP Attack Surface Discovery
[![build and release of Container image](https://github.com/SecuritySilverbacks/SAP-AttackSurfaceDiscovery/actions/workflows/build_and_release.yml/badge.svg)](https://github.com/SecuritySilverbacks/SAP-AttackSurfaceDiscovery/actions/workflows/build_and_release.yml)

> [!WARNING]
> Make sure you have the appropriate permissions to actively scan and test applications. Without doing so, you might face legal implications

The project aims to help organizations and security professionals to identify and discover open SAP services through the use of different network scanning techniques. This allows individuals to further test these services for any potential threat that might affect SAP applications in their organizations.  

## OWASP CBAS project

Three areas within the __NO MONKEY Security Matrix__ can benefit from the project:
1. Identify – NIST Security Functions
2. Detect - NIST Security Functions
3. Integration – IPAC Model

### Identify | Integration

When applied to a single organization, the results from the project can aid organizations to further concentrate their efforts in the IDENTIFY and INTEGRATION quadrant of the NO MONKEY Security Matrix.

### Detect | Integration

Another potential area of benefit will be under the DETECT and INTEGRATION quadrant, this will allow organizations to automate their monitoring capabilities when it comes to publishing SAP application to the internet. If publishing these applications is not a requirement and have been done due to misconfiguration then the organization would be able to properly detect it.

More information can be found on the [OWASP CBAS project Page](https://owasp.org/www-project-core-business-application-security/)

## SAP Attack Surface Discovery Wiki

More information, benefits and details to each service can be found in the [Wiki](https://github.com/SecuritySilverbacks/SAP-AttackSurfaceDiscovery/wiki)

[![button](./.assets/cio.png)](https://github.com/SecuritySilverbacks/SAP-AttackSurfaceDiscovery/wiki)

## Communication and Contribution

Anyone interested in supporting, contributing or giving feedback join us in our [discord channel](https://discord.gg/8c9jwUQ)

We have also included a section about contribution in out Wiki, which can be found [here](https://github.com/SecuritySilverbacks/SAP-AttackSurfaceDiscovery/wiki#how-to-contribute)

## Getting Started

Clone this repository **with submodules** (recommended):

```bash
git clone --recurse-submodules https://github.com/SecuritySilverbacks/SAP-AttackSurfaceDiscovery.git
cd SAP-AttackSurfaceDiscovery
```

If you already cloned without submodules:

```bash
git submodule update --init --recursive
```

## Exploit Database (`expdb/`)

This project includes [RndU53r/expdb](https://github.com/RndU53r/expdb) as a **git submodule** at `expdb/`. It is a combined mirror of the official [Exploit-DB](https://www.exploit-db.com/) repositories plus supplemental CVE PoC collections under `external/`.

Use it to correlate discovered SAP services with known exploits and CVE-related PoCs — for example, with the bundled [SearchSploit](https://www.exploit-db.com/searchsploit) utility:

```bash
./expdb/searchsploit sap
./expdb/searchsploit --cve 2025-XXXX
```

> [!NOTE]
> The `expdb/` submodule is large (multi-GB). It is **not** copied into the container image by default. Initialize it locally when you need exploit intelligence alongside scan results.

To update the submodule to the latest upstream:

```bash
git submodule update --remote expdb
```