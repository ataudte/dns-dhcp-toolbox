# dns-dhcp-toolbox

A toolbox of links for day-to-day core network services work: checks, diagnostics, references, and security tooling.

This repository is a curated list of external resources commonly used when working with DNS, DHCP, DNSSEC, email, and IPv6.

## Contents

- [DHCP Foundations and Operations](#dhcp-foundations-and-operations)
- [DNS References and Tooling](#dns-references-and-tooling)
- [DNS Testing and Diagnostics](#dns-testing-and-diagnostics)
- [DNSSEC Validation and Visibility](#dnssec-validation-and-visibility)
- [Email Authentication and Hygiene](#email-authentication-and-hygiene)
- [IPv6 Adoption and Tooling](#ipv6-adoption-and-tooling)
- [General Network and Security Utilities](#general-network-and-security-utilities)

---

## DHCP Foundations and Operations

<details>
  <summary>DHCP Parameters (IANA)</summary>

Authoritative registry of DHCP and BOOTP option codes maintained by IANA.

[DHCP Parameters (IANA)](https://www.iana.org/assignments/bootp-dhcp-parameters/bootp-dhcp-parameters.xhtml)
</details>

<details>
  <summary>Kea Documentation</summary>

Official documentation for ISC Kea DHCP, covering configuration, HA, hooks, and APIs.

[Kea Documentation](https://kea.readthedocs.io/en/latest/)
</details>

<details>
  <summary>Kea Migration Assistant (KeaMA)</summary>

ISC tool to migrate configurations from ISC DHCP to Kea DHCP.

[Kea Migration Assistant (KeaMA)](https://dhcp.isc.org/)
</details>

---

## DNS References and Tooling

<details>
  <summary>Acronyms and Terms</summary>

Glossary of ICANN-related terminology and abbreviations.

[ICANN Acronyms and Terms](https://www.icann.org/en/icann-acronyms-and-terms)
</details>

<details>
  <summary>BIND 9 Administrator Reference</summary>

Official administration and configuration guide for BIND 9.

[BIND 9 Administrator Reference](https://bind9.readthedocs.io/)
</details>

<details>
  <summary>Daily Added gTLD Domains</summary>

Daily data on newly added generic top-level domains.

[Daily Added gTLD Domains](https://dnpedia.com/domains/dailydata.php)
</details>

<details>
  <summary>DNS Abuse Techniques Matrix</summary>

Overview of DNS abuse techniques and mitigation approaches.

[DNS Abuse Techniques Matrix](https://firstdotorg.github.io/dns-abuse-sig/#__tabbed_1_1)
</details>

<details>
  <summary>DNS Museum</summary>

Collection of unusual DNS experiments, tools, tunnelling examples, and creative uses of DNS.

[DNS Museum](https://dns.museum/)
</details>

<details>
  <summary>DNS over HTTPS Wiki (curl)</summary>

Technical documentation on DNS over HTTPS support in curl.

[DNS over HTTPS Wiki (curl)](https://github.com/curl/curl/wiki/DNS-over-HTTPS)
</details>

<details>
  <summary>DNS Privacy Public Resolvers</summary>

List of public DNS resolvers supporting encrypted DNS.

[DNS Privacy Public Resolvers](https://dnsprivacy.org/wiki/display/DP/DNS+Privacy+Public+Resolvers)
</details>

<details>
  <summary>DNS Profile Generator</summary>

Generates Apple configuration profiles (`.mobileconfig`) to enable encrypted DNS.

[DNS Profile Generator](https://upset.dev/dns-profile-generator/)
</details>

<details>
  <summary>DNS Resolver Guide</summary>

Interactive guide for choosing a public DNS resolver based on privacy, filtering, DNSSEC, IPv6, encrypted DNS transports, jurisdiction, logging, ECS behavior, and latency.

[DNS Resolver Guide](https://evilbit.de/dns-resolver-guide.html)
</details>

<details>
  <summary>DNS RFC Index</summary>

Index of DNS-related RFCs for quick lookup.

[DNS RFC Index](https://www.statdns.com/rfc/)
</details>

<details>
  <summary>DNS Stamp Calculator</summary>

Tool for generating DNS stamp strings for encrypted DNS resolvers.

[DNS Stamp Calculator](https://dnscrypt.info/stamps/)
</details>

<details>
  <summary>DNS Toys</summary>

Collection of interactive DNS tools and visualizations.

[DNS Toys](https://www.dns.toys/)
</details>

<details>
  <summary>DNS Zone Stats</summary>

Statistics on top-level domain zone sizes and growth.

[DNS Zone Stats](https://www.netmeister.org/tldstats/)
</details>

<details>
  <summary>DNS-related RFCs</summary>

Informal list of RFCs that relate to the DNS.

[DNS-related RFCs](https://rfc-annotations.research.icann.org/)
</details>

<details>
  <summary>DNSsexy</summary>

Aggregates news and posts from DNS-related blogs.

[DNSsexy](https://dnssexy.net/)
</details>

<details>
  <summary>Encrypted DNS Overview</summary>

Explanation of encrypted DNS mechanisms and operational implications.

[Encrypted DNS Overview](https://419.consulting/encrypted-dns)
</details>

<details>
  <summary>ioc2rpz</summary>

Converts threat intelligence indicators into DNS RPZ format.

[ioc2rpz](https://ioc2rpz.net/)
</details>

<details>
  <summary>ISC DNS Tools</summary>

Collection of DNS-related tools provided by ISC.

[ISC DNS Tools](https://www.isc.org/dns-tools/)
</details>

<details>
  <summary>Public DNS Resolver Directory</summary>

Directory of public DNS resolvers worldwide.

[Public DNS Resolver Directory](https://publicdns.xyz/)
</details>

<details>
  <summary>Reverse DNS Map</summary>

Visualization of reverse DNS delegation data.

[Reverse DNS Map](https://reversedns.space/)
</details>

<details>
  <summary>Tranco</summary>

Research-oriented domain popularity rankings with reproducible lists for Internet measurement and security research.

[Tranco](https://tranco-list.eu/)
</details>

<details>
  <summary>Zytrax DNS Book</summary>

Vendor-neutral, in-depth reference on DNS concepts and operation.

[Zytrax DNS Book](http://www.zytrax.com/books/dns/)
</details>

---

## DNS Testing and Diagnostics

<details>
  <summary>APNIC Labs Measurements</summary>

Global measurements covering DNS, IPv6, and DNSSEC behavior.

[APNIC Labs Measurements](https://labs.apnic.net/measurements/)
</details>

<details>
  <summary>Check My DNS</summary>

Web-based DNS testing and diagnostics service operated by [DNS-OARC](https://www.dns-oarc.net/).

[Check My DNS](https://cmdns2.dev.dns-oarc.net/)
</details>

<details>
  <summary>Check Open Resolver</summary>

Tests whether a DNS server is configured as an open resolver.

[Check Open Resolver](https://checkopenresolver.in/)
</details>

<details>
  <summary>Cloudflare 1.1.1.1 Purge Cache</summary>

Refreshes cached DNS records in Cloudflare's 1.1.1.1 public resolver.

[Cloudflare 1.1.1.1 Purge Cache](https://one.one.one.one/purge-cache/)
</details>

<details>
  <summary>Cloudflare Radar</summary>

Internet-wide visibility into traffic, DNS, and protocol trends.

[Cloudflare Radar](https://radar.cloudflare.com/)
</details>

<details>
  <summary>dig GUI</summary>

Web-based graphical interface for DNS queries.

[dig GUI](https://www.diggui.com/)
</details>

<details>
  <summary>DNS Checker</summary>

Checks DNS propagation from multiple locations worldwide.

[DNS Checker](https://dnschecker.org/)
</details>

<details>
  <summary>DNS Dumpster</summary>

DNS reconnaissance and infrastructure discovery tool.

[DNS Dumpster](https://dnsdumpster.com/)
</details>

<details>
  <summary>DNS Inspect</summary>

DNS configuration inspection and analysis tool.

[DNS Inspect](https://dnsinspect.com/)
</details>

<details>
  <summary>DNS Leak Test</summary>

Checks whether your DNS queries are leaking to unintended resolvers.

[DNS Leak Test](https://www.dnsleaktest.com/)
</details>

<details>
  <summary>DNS Protocol Test Cases</summary>

Public DNS zones and interactive checks for resolver behavior, DNSSEC, and protocol features.

[DNS Protocol Test Cases](https://dnstest.dev/)
</details>

<details>
  <summary>DNS Scanner</summary>

Comprehensive DNS server health, protocol compliance, DNSSEC, encrypted transport, and security assessment tool.

[DNS Scanner](https://dnsscanner.net/)
</details>

<details>
  <summary>DNS Speed Test</summary>

Compares performance of DNS resolvers.

[DNS Speed Test](https://dnsspeedtest.online/)
</details>

<details>
  <summary>DNS Spy</summary>

DNS exposure and configuration scanning tool.

[DNS Spy](https://dnsspy.io/scan)
</details>

<details>
  <summary>DNS Spy Propagation Checker</summary>

Checks DNS record propagation using resolvers in multiple locations.

[DNS Spy Propagation Checker](https://dnsspy.io/dns-tools/dns-propagation-checker)
</details>

<details>
  <summary>DNSAudit.io</summary>

DNS configuration and security assessment tool.

[DNSAudit.io](https://dnsaudit.io/)
</details>

<details>
  <summary>DNSDiag</summary>

DNS measurement, troubleshooting, and security auditing toolset (dnsping, dnstraceroute, dnseval).

[DNSDiag](https://dnsdiag.org/)
</details>

<details>
  <summary>dnstwist</summary>

Generates and checks lookalike domain names to help identify phishing and typosquatting.

[dnstwist](https://dnstwist.it/)
</details>

<details>
  <summary>DoH Bench (Hasso Plattner Institute)</summary>

Measures and compares public DNS-over-HTTPS resolvers from the browser.

[DoH Bench (Hasso Plattner Institute)](https://dns.diic-hpi.org/)
</details>

<details>
  <summary>Domain Rankings</summary>

Domain popularity rankings based on Cloudflare data.

[Domain Rankings](https://radar.cloudflare.com/domains)
</details>

<details>
  <summary>getdns Query Tool</summary>

Web interface for DNS queries using the getdns API.

[getdns Query Tool](https://getdnsapi.net/query/)
</details>

<details>
  <summary>Global DNS Testing Tool</summary>

Checks DNS resolution from multiple geographic locations.

[Global DNS Testing Tool](https://www.whatsmydns.net/)
</details>

<details>
  <summary>Have I Been Squatted?</summary>

Checks for potential domain squatting risks.

[Have I Been Squatted?](https://haveibeensquatted.com/)
</details>

<details>
  <summary>Interactive DNS Resolution</summary>

Educational visualization of the DNS resolution process.

[Interactive DNS Resolution](https://howcomputer.works/learndns/)
</details>

<details>
  <summary>intoDNS</summary>

DNS health and delegation checker.

[intoDNS](https://intodns.com/)
</details>

<details>
  <summary>Transitive Trust</summary>

Visualizes DNS dependency and trust relationships.

[Transitive Trust](https://trans-trust.verisignlabs.com/)
</details>

<details>
  <summary>ViewDNS</summary>

Collection of DNS and IP lookup tools.

[ViewDNS](https://viewdns.info/)
</details>

<details>
  <summary>What Is My DNS Server?</summary>

Checks which DNS servers your device is actually using and shows the server owner and country.

[What Is My DNS Server?](https://www.top10vpn.com/tools/what-is-my-dns-server/)
</details>

<details>
  <summary>Zonemaster</summary>

DNS delegation and standards compliance testing tool.

[Zonemaster](https://zonemaster.net/en/)
</details>

---

## DNSSEC Validation and Visibility

<details>
  <summary>DNSSEC Analyzer</summary>

Analyzes DNSSEC trust chains and validation behavior.

[DNSSEC Analyzer](https://dnssec-analyzer.verisignlabs.com/)
</details>

<details>
  <summary>DNSSEC Deployment Maps</summary>

Global DNSSEC deployment maps and TLD deployment status.

[DNSSEC Deployment Maps](https://maps.dnssec.gmu.edu/)
</details>

<details>
  <summary>DNSSEC Deployment Report</summary>

DNSSEC deployment statistics by TLD (signed domains, coverage, and related deployment data).

[DNSSEC Deployment Report](https://rick.eng.br/dnssecstat/)
</details>

<details>
  <summary>DNSSEC Deployment Statistics</summary>

Results of continuous DNS scanning to measure DNSSEC and DANE growth over time, with trend graphs and per-TLD views.

[DNSSEC Deployment Statistics](https://stats.dnssec-tools.org/)
</details>

<details>
  <summary>DNSSEC or Not</summary>

Simple DNSSEC validation check for domains.

[DNSSEC or Not](http://www.dnssec-or-not.com/)
</details>

<details>
  <summary>DNSSEC Resolver Test</summary>

Tests DNSSEC validation behavior of resolvers.

[DNSSEC Resolver Test](https://wander.science/projects/dns/dnssec-resolver-test/)
</details>

<details>
  <summary>DNSSEC World Map</summary>

Visualizes global DNSSEC deployment and validation rates.

[DNSSEC World Map](https://stats.labs.apnic.net/dnssec)
</details>

<details>
  <summary>DNSViz</summary>

Advanced DNS and DNSSEC visualization and analysis platform.

[DNSViz](https://dnsviz.net/)
</details>

<details>
  <summary>EDNS Compliance Tester</summary>

Tests authoritative servers for EDNS behavior and compliance.

[EDNS Compliance Tester](https://ednscomp.isc.org/ednscomp/)
</details>

<details>
  <summary>ICANN ITHI Metric M11</summary>

ICANN ITHI metric tracking DNSSEC deployment in TLDs and SLDs, including DNSSEC algorithm usage breakdown.

[ICANN ITHI Metric M11](https://ithi.research.icann.org/graph-m11.html)
</details>

<details>
  <summary>State of DNSSEC</summary>

Annual report on DNSSEC adoption, based on large-scale domain analysis and breakdowns by geography and registrars.

[State of DNSSEC](https://state-of-dnssec.whisper.security/)
</details>

---

## Email Authentication and Hygiene

<details>
  <summary>DMARC Assistant</summary>

Guided creation and validation of DMARC records.

[DMARC Assistant](https://www.kitterman.com/dmarc/assistant.html)
</details>

<details>
  <summary>DMARC Record Checker</summary>

Validates existing DMARC records.

[DMARC Record Checker](https://www.dmarcanalyzer.com/dmarc/dmarc-record-check/)
</details>

<details>
  <summary>Email Checker</summary>

Checks email address format, domain records, and mailbox availability where supported.

[Email Checker](https://email-checker.net/check)
</details>

<details>
  <summary>Lite14 Mail Tester</summary>

Checks individual or small batches of email addresses using MX and SMTP checks.

[Lite14 Mail Tester](https://www.lite14.us/verifyemailaddress/mailtester.php)
</details>

<details>
  <summary>Mailhardener Tools</summary>

Email authentication and reporting analysis tools.

[Mailhardener Tools](https://www.mailhardener.com/tools/)
</details>

<details>
  <summary>MXToolbox Domain Health Check</summary>

Aggregated checks for MX, SPF, DKIM, DMARC, and reputation.

[MXToolbox Domain Health Check](https://mxtoolbox.com/domain/)
</details>

<details>
  <summary>Sendmarc Domain Score</summary>

Evaluates email domain security posture.

[Sendmarc Domain Score](https://tools.sendmarc.com/)
</details>

<details>
  <summary>Verifalia Email Validator</summary>

Checks email address formatting and deliverability.

[Verifalia Email Validator](https://verifalia.com/validate-email)
</details>

<details>
  <summary>VerifyEmailAddress.org</summary>

Email address verification service with syntax and domain mail-record checks.

[VerifyEmailAddress.org](https://www.verifyemailaddress.org/)
</details>

---

## IPv6 Adoption and Tooling

<details>
  <summary>Cisco IPv6 Lab</summary>

IPv6 testing and validation platform.

[Cisco IPv6 Lab](https://6lab.cisco.com/)
</details>

<details>
  <summary>Google IPv6 Statistics</summary>

Country-level IPv6 adoption statistics.

[Google IPv6 Statistics](https://www.google.com/intl/en/ipv6/statistics.html)
</details>

<details>
  <summary>HexaBuild Resources</summary>

IPv6 deployment resources, training information, and reference material.

[HexaBuild Resources](https://hexabuild.io/#resources)
</details>

<details>
  <summary>IPv6 Army</summary>

Advocacy and information site for IPv6 deployment.

[IPv6 Army](https://ipv6.army/)
</details>

<details>
  <summary>IPv6 Compatibility Checker</summary>

Tests client IPv6 connectivity and capability.

[IPv6 Compatibility Checker](https://ipv6compatibility.com/)
</details>

<details>
  <summary>IPv6 for Leaders</summary>

Training and briefing materials for managers, executives, and board members making IPv6 adoption decisions.

[IPv6 for Leaders](https://github.com/IEISI-ORG/ipv6_leaders)
</details>

<details>
  <summary>IPv6 GUA Utilization</summary>

Statistics on IPv6 address utilization.

[IPv6 GUA Utilization](https://stats.ipv6enabled.net/)
</details>

<details>
  <summary>IPv6 Resources (GitLab)</summary>

Bookmarked IPv6 resource list on GitLab.

[IPv6 Resources (GitLab)](https://gitlab.com/jenslink/ipv6-resources/-/blob/main/resources.md)
</details>

<details>
  <summary>IPv6 Subnet Trainer</summary>

Interactive exercises for IPv6 addressing, prefix boundaries, and subnetting.

[IPv6 Subnet Trainer](https://routerjockey.com/tools/ipv6-trainer/)
</details>

<details>
  <summary>IPv6 Textbook</summary>

Collaborative, open-source textbook providing a practical introduction to IPv6.

[IPv6 Textbook](https://ipv6textbook.com/)
</details>

<details>
  <summary>IPv6 Tools</summary>

Collection of IPv6-related tools and resources.

[IPv6 Tools](http://www.ipamworldwide.com/libraries/toolmenu.html)
</details>

---

## General Network and Security Utilities

<details>
  <summary>ATT&CK Navigator</summary>

Visualization tool for the MITRE ATT&CK framework.

[ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
</details>

<details>
  <summary>CyberChef</summary>

Data analysis and decoding tool.

[CyberChef](https://gchq.github.io/CyberChef/)
</details>

<details>
  <summary>Down for Everyone or Just Me</summary>

Checks website availability from multiple locations.

[Down for Everyone or Just Me](https://downforeveryoneorjustme.com/)
</details>

<details>
  <summary>Google Safe Browsing Site Status</summary>

Looks up whether Google Safe Browsing currently identifies a website as unsafe.

[Google Safe Browsing Site Status](https://transparencyreport.google.com/safe-browsing/search)
</details>

<details>
  <summary>Hardenize</summary>

Automated security assessment of domains and services.

[Hardenize](https://www.hardenize.com/)
</details>

<details>
  <summary>Hex Tools</summary>

Online hexadecimal conversion and analysis tools.

[Hex Tools](https://onlinehextools.com/)
</details>

<details>
  <summary>IP Reputation</summary>

IP address reputation lookup.

[IP Reputation](https://reputation.noc.org/)
</details>

<details>
  <summary>Locate My IP</summary>

Shows IP-based geolocation information.

[Locate My IP](https://www.maxmind.com/en/locate-my-ip-address)
</details>

<details>
  <summary>MAC Address Lookup</summary>

Looks up vendor information for MAC addresses.

[MAC Address Lookup](https://maclookup.app/)
</details>

<details>
  <summary>Network Automation Landscape</summary>

Visual directory of network automation tools, platforms, libraries, and related projects.

[Network Automation Landscape](https://steinzi.com/network-automation-landscape/)
</details>

<details>
  <summary>Norton Safe Web</summary>

Website reputation and safety lookup service.

[Norton Safe Web](https://safeweb.norton.com/)
</details>

<details>
  <summary>Shodan</summary>

Search engine for Internet-exposed devices and services.

[Shodan](https://www.shodan.io/)
</details>

<details>
  <summary>SSL Server Test</summary>

Analyzes TLS configuration of servers.

[SSL Server Test](https://www.ssllabs.com/ssltest/analyze.html)
</details>

<details>
  <summary>TCP/IP Guide</summary>

Reference documentation on TCP/IP networking.

[TCP/IP Guide](http://www.tcpipguide.com/free/index.htm)
</details>

<details>
  <summary>Test Internet Standards</summary>

Tests compliance with modern Internet standards.

[Test Internet Standards](https://internet.nl/)
</details>

<details>
  <summary>urlscan.io</summary>

Website scanning and search platform for investigating URLs, phishing, and web infrastructure.

[urlscan.io](https://urlscan.io/)
</details>

<details>
  <summary>URLVoid</summary>

Website reputation and blacklist check.

[URLVoid](https://www.urlvoid.com/)
</details>

<details>
  <summary>VirusTotal</summary>

Multi-engine analysis for domains, URLs, and files.

[VirusTotal](https://www.virustotal.com/)
</details>

<details>
  <summary>Wireshark Display Filters</summary>

Reference for Wireshark display filter syntax.

[Wireshark Display Filters](https://www.wireshark.org/docs/dfref/)
</details>

---
