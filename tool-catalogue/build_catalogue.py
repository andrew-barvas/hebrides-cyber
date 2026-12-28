"""Builds catalogue.json: a reference list of the software in enaqx/awesome-pentest.

Every entry carries name, category, link and a one-line neutral description.
Defensive and analysis tools also carry a blue-team profile (what it is good for
in defence or incident response, and the data it works with). Entries used by
the Hebrides Cyber scanner are flagged with where they are wired in.
"""

import json
from pathlib import Path

ENTRIES = []


def S(section, subsection, items):
    for name, url, desc in items:
        ENTRIES.append({"name": name, "url": url, "section": section,
                        "subsection": subsection, "description": desc})


S("Android Utilities", "", [
    ("cSploit", "https://github.com/cSploit/android", "Android security toolkit for network assessment work."),
    ("Fing", "https://www.fing.com/products/fing-app/", "Network inventory app that identifies devices on a local network."),
    ("NullKia", "https://github.com/bad-antics/nullkia", "Mobile device security research framework covering firmware and hardware."),
    ("MPT", "https://github.com/ByteSnipers/mobile-pentest-toolkit", "Toolkit that streamlines Android security assessment tasks."),
])
S("Anonymity Tools", "", [
    ("I2P", "https://geti2p.net/", "Anonymous overlay network, the Invisible Internet Project."),
    ("Metadata Anonymization Toolkit (MAT)", "https://0xacab.org/jvoisin/mat2", "Python utility that removes metadata from common file formats."),
    ("What Every Browser Knows About You", "http://webkay.robinlinus.com/", "Web page that shows what a browser reveals about its user."),
])
S("Anonymity Tools", "Tor Tools", [
    ("Nipe", "https://github.com/GouveaHeitor/nipe", "Script that routes a host's traffic through Tor."),
    ("OnionScan", "https://onionscan.org/", "Research tool that looks for operational-security mistakes on Tor hidden services."),
    ("Tails", "https://tails.boum.org/", "Privacy-focused live operating system."),
    ("Tor", "https://www.torproject.org/", "Onion-routed overlay network and the software that runs it."),
    ("dos-over-tor", "https://github.com/skizap/dos-over-tor", "Proof-of-concept stress-testing tool."),
    ("kalitorify", "https://github.com/brainfuckSec/kalitorify", "Transparent Tor proxy setup for Kali Linux."),
])
S("Anti-virus Evasion Tools", "", [
    ("AntiVirus Evasion Tool (AVET)", "https://github.com/govolution/avet", "Research tool for testing antivirus detection of Windows executables."),
    ("CarbonCopy", "https://github.com/paranoidninja/CarbonCopy", "Research tool concerning code-signing certificate trust."),
    ("Hyperion", "http://nullsecurity.net/tools/binary.html", "Runtime encryptor for 32-bit Windows executables."),
    ("Shellter", "https://www.shellterproject.com/", "Commercial tool for testing endpoint protection against modified executables."),
    ("UniByAv", "https://github.com/Mr-Un1k0d3r/UniByAv", "Simple obfuscation research tool."),
    ("Veil", "https://www.veil-framework.com/", "Framework for testing antivirus detection coverage."),
    ("peCloakCapstone", "https://github.com/v-p-b/peCloakCapstone", "Multi-platform fork of the peCloak antivirus research tool."),
    ("Amber", "https://github.com/EgeBalci/amber", "Reflective PE packer."),
])
S("CTF Tools", "", [
    ("CTF Field Guide", "https://trailofbits.github.io/ctf/", "Trail of Bits guide to capture-the-flag competitions."),
    ("Ciphey", "https://github.com/ciphey/ciphey", "Automated decoding tool for CTF-style cipher and encoding puzzles."),
    ("RsaCtfTool", "https://github.com/Ganapati/RsaCtfTool", "Utility for weak-RSA challenges in CTF competitions."),
    ("ctf-tools", "https://github.com/zardus/ctf-tools", "Install scripts for a collection of security research tools."),
    ("shellpop", "https://github.com/0x00-0x00/shellpop", "Command generator used in CTF and assessment work."),
])
S("Cloud Platform Attack Tools", "", [
    ("Cloud Container Attack Tool (CCAT)", "https://rhinosecuritylabs.com/aws/cloud-container-attack-tool/", "Tool for testing the security of container environments."),
    ("CloudHunter", "https://github.com/belane/CloudHunter", "Tool that checks cloud storage buckets for permission problems."),
    ("Cloudsplaining", "https://cloudsplaining.readthedocs.io/", "Reviews AWS IAM policies for least-privilege violations and reports them."),
    ("Endgame", "https://endgame.readthedocs.io/", "AWS resource-policy security testing tool."),
    ("GCPBucketBrute", "https://github.com/RhinoSecurityLabs/GCPBucketBrute", "Google Cloud Storage bucket permission assessment script."),
])
S("Collaboration Tools", "", [
    ("Dradis", "https://dradis.com/", "Open-source reporting and collaboration platform for security teams."),
    ("Hexway Hive", "https://hexway.io/hive/", "Commercial collaboration and reporting platform for assessment teams."),
    ("Lair", "https://github.com/lair-framework/lair/wiki", "Collaboration web application for assessment teams, built with Meteor."),
    ("Pentest Collaboration Framework (PCF)", "https://gitlab.com/invuls/pentest-projects/pcf", "Open-source toolkit for team-based assessment project management."),
    ("Reconmap", "https://reconmap.com/", "Open-source collaboration platform for security professionals."),
    ("RedELK", "https://github.com/outflanknl/RedELK", "Logging and alerting stack for red-team infrastructure."),
])
S("Exfiltration Tools", "", [
    ("DET", "https://github.com/sensepost/DET", "Proof-of-concept data-transfer research tool."),
    ("Iodine", "https://code.kryo.se/iodine/", "IPv4-over-DNS tunnelling software."),
    ("TrevorC2", "https://github.com/trustedsec/trevorc2", "Client/server research tool that uses web traffic as a channel."),
    ("dnscat2", "https://github.com/iagox86/dnscat2", "DNS-based tunnelling tool."),
    ("pwnat", "https://github.com/samyk/pwnat", "NAT traversal research tool."),
    ("tgcd", "http://tgcd.sourceforge.net/", "Unix utility that extends access to TCP/IP services across network boundaries."),
    ("QueenSono", "https://github.com/ariary/QueenSono", "ICMP-based data-transfer research tool."),
])
S("Exploit Development Tools", "", [
    ("H26Forge", "https://github.com/h26forge/h26forge", "Research infrastructure for analysing and generating non-compliant video files."),
    ("Magic Unicorn", "https://github.com/trustedsec/unicorn", "Payload generation research tool."),
    ("Pwntools", "https://github.com/Gallopsled/pwntools", "Python framework widely used in CTF competitions."),
    ("Wordpress Exploit Framework", "https://github.com/rastating/wordpress-exploit-framework", "Ruby framework for WordPress security testing."),
    ("peda", "https://github.com/longld/peda", "Python extension that adds analysis views to GDB."),
])
S("File Format Analysis Tools", "", [
    ("ExifTool", "https://www.sno.phy.queensu.ca/~phil/exiftool/", "Perl library and command-line tool for reading and editing file metadata."),
    ("Hachoir", "https://hachoir.readthedocs.io/", "Python library that parses binary streams into fields and extracts metadata."),
    ("Kaitai Struct", "http://kaitai.io/", "Declarative language for describing file formats and generating parsers."),
    ("peepdf", "https://eternal-todo.com/tools/peepdf-pdf-analysis-tool", "Python tool for examining PDF files for malicious content."),
    ("Veles", "https://codisec.com/veles/", "Binary data visualisation and analysis tool."),
])
S("GNU/Linux Utilities", "", [
    ("Hwacha", "https://github.com/n00py/Hwacha", "Multi-host SSH automation tool."),
    ("Linux Exploit Suggester", "https://github.com/PenturaLabs/Linux_Exploit_Suggester", "Reports known vulnerabilities that may apply to a Linux kernel version."),
    ("Lynis", "https://cisofy.com/lynis/", "Security auditing and hardening tool for Unix-based systems."),
    ("checksec.sh", "https://www.trapkit.de/tools/checksec.html", "Script that reports which binary and kernel hardening features are enabled."),
])
S("Hash Cracking Tools", "", [
    ("BruteForce Wallet", "https://github.com/glv2/bruteforce-wallet", "Password recovery tool for encrypted wallet files."),
    ("CeWL", "https://digi.ninja/projects/cewl.php", "Builds custom wordlists from the text of a website."),
    ("duplicut", "https://github.com/nil0x42/duplicut", "Removes duplicate lines from very large wordlists while keeping order."),
    ("GoCrack", "https://github.com/fireeye/gocrack", "Web front end for managing distributed password-audit jobs."),
    ("Hashcat", "http://hashcat.net/hashcat/", "GPU-accelerated password recovery and auditing tool."),
    ("hate_crack", "https://github.com/trustedsec/hate_crack", "Automation wrapper around Hashcat."),
    ("JWT Cracker", "https://github.com/lmammino/jwt-cracker", "Tool for testing the strength of HS256 JWT secrets."),
    ("John the Ripper", "http://www.openwall.com/john/", "Long-established password strength auditing tool."),
    ("Rar Crack", "http://rarcrack.sourceforge.net", "Password recovery tool for RAR archives."),
])
S("Hex Editors", "", [
    ("Bless", "https://github.com/bwrsandman/Bless", "Cross-platform graphical hex editor written in Gtk#."),
    ("Frhed", "http://frhed.sourceforge.net/", "Binary file editor for Windows."),
    ("Hex Fiend", "http://ridiculousfish.com/hexfiend/", "Fast open-source hex editor for macOS with binary diffing."),
    ("HexEdit.js", "https://hexed.it", "Browser-based hex editor."),
    ("Hexinator", "https://hexinator.com/", "Commercial hex editor with structure templates."),
    ("hexedit", "https://github.com/pixel/hexedit", "Simple console hex editor."),
    ("wxHexEditor", "http://www.wxhexeditor.org/", "Free GUI hex editor for Linux, macOS and Windows."),
])
S("Industrial Control and SCADA Systems", "", [
    ("Industrial Exploitation Framework (ISF)", "https://github.com/dark-lbp/isf", "Security testing framework for industrial control systems."),
    ("s7scan", "https://github.com/klsecservices/s7scan", "Discovery tool for Siemens S7 PLCs."),
    ("OpalOPC", "https://opalopc.com/", "Commercial OPC UA vulnerability assessment tool."),
])
S("macOS Utilities", "", [
    ("Bella", "https://github.com/kdaoudieh/Bella", "Python remote-administration research tool for macOS."),
    ("EvilOSX", "https://github.com/Marten4n6/EvilOSX", "Remote-administration research tool for macOS."),
])
S("Multi-paradigm Frameworks", "", [
    ("Armitage", "http://fastandeasyhacking.com/", "Java GUI front end for the Metasploit Framework."),
    ("AutoSploit", "https://github.com/NullArray/AutoSploit", "Automation wrapper around Metasploit and Shodan."),
    ("Decker", "https://github.com/stevenaldinger/decker", "Declarative orchestration framework for chaining assessment tools."),
    ("Faraday", "https://github.com/infobyte/faraday", "Multi-user platform for managing security assessments and findings."),
    ("Metasploit", "https://www.metasploit.com/", "Widely used framework for vulnerability verification and assessment."),
    ("Pupy", "https://github.com/n1nj4sec/pupy", "Cross-platform remote-administration research tool."),
    ("Ronin", "https://ronin-rb.dev", "Open-source Ruby toolkit for security research and development."),
])
S("Network Tools", "", [
    ("CrackMapExec", "https://github.com/byt3bl33d3r/CrackMapExec", "Multi-purpose Windows network assessment tool."),
    ("IKEForce", "https://github.com/SpiderLabs/ikeforce", "IPsec VPN security testing tool."),
    ("Intercepter-NG", "http://sniff.su/", "Multifunction network toolkit."),
    ("Legion", "https://github.com/GoVanguard/legion", "Graphical semi-automated network assessment framework, forked from SPARTA."),
    ("Ncrack", "https://nmap.org/ncrack/", "Network authentication auditing tool from the Nmap project."),
    ("Praeda", "http://h.foofus.net/?page_id=218", "Multi-function printer assessment tool."),
    ("Printer Exploitation Toolkit (PRET)", "https://github.com/RUB-NDS/PRET", "Printer security research toolkit."),
    ("SPARTA", "https://sparta.secforce.com/", "Graphical front end for network scanning and enumeration tools."),
    ("SigPloit", "https://github.com/SigPloiter/SigPloit", "Research framework for telecom signalling protocol security."),
    ("Smart Install Exploitation Tool (SIET)", "https://github.com/Sab0tag3d/SIET", "Tool for assessing Cisco Smart Install exposure."),
    ("THC Hydra", "https://github.com/vanhauser-thc/thc-hydra", "Network login auditing tool supporting many protocols."),
    ("Tsunami", "https://github.com/google/tsunami-security-scanner", "Google's plugin-based network security scanner."),
    ("Zarp", "https://github.com/hatRiot/zarp", "Local network security testing tool."),
    ("dnstwist", "https://github.com/elceef/dnstwist", "Domain permutation engine for spotting typosquatting and phishing domains."),
    ("dsniff", "https://www.monkey.org/~dugsong/dsniff/", "Collection of network auditing tools."),
    ("impacket", "https://github.com/CoreSecurity/impacket", "Python classes for working with network protocols."),
    ("pivotsuite", "https://github.com/RedTeamOperations/PivotSuite", "Portable network pivoting toolkit."),
    ("routersploit", "https://github.com/reverse-shell/routersploit", "Security testing framework for embedded devices."),
    ("rshijack", "https://github.com/kpcyrd/rshijack", "Rust TCP session research tool."),
])
S("Network Tools", "DDoS Tools", [
    ("Anevicon", "https://github.com/rozgo/anevicon", "UDP load generator written in Rust."),
    ("D(HE)ater", "https://github.com/Balasys/dheater", "Research tool on the cost of Diffie-Hellman key exchange."),
    ("HOIC", "https://sourceforge.net/projects/high-orbit-ion-cannon/", "Legacy network stress tool."),
    ("Low Orbit Ion Canon (LOIC)", "https://github.com/NewEraCracker/LOIC", "Legacy open-source network stress tool for Windows."),
    ("Memcrashed", "https://github.com/649/Memcrashed-DDoS-Exploit", "Proof of concept relating to exposed Memcached servers."),
    ("SlowLoris", "https://github.com/gkbrk/slowloris", "Proof of concept for slow HTTP connection exhaustion."),
    ("T50", "https://gitlab.com/fredericopissarra/t50/", "Network stress-testing tool."),
    ("UFONet", "https://github.com/epsylon/ufonet", "Layer 7 stress-testing research tool."),
])
S("Network Tools", "Network Reconnaissance Tools", [
    ("ACLight", "https://github.com/cyberark/ACLight", "CyberArk script for discovering privileged accounts, including shadow admins."),
    ("AQUATONE", "https://github.com/michenriksen/aquatone", "Subdomain discovery and reporting tool."),
    ("CloudFail", "https://github.com/m0rtem/CloudFail", "Tool that checks whether a Cloudflare-fronted origin is exposed."),
    ("DNSDumpster", "https://dnsdumpster.com/", "Online DNS research service."),
    ("Mass Scan", "https://github.com/robertdavidgraham/masscan", "High-speed asynchronous TCP port scanner."),
    ("OWASP Amass", "https://github.com/OWASP/Amass", "OWASP attack-surface mapping and subdomain discovery tool."),
    ("ScanCannon", "https://github.com/johnnyxmas/ScanCannon", "Bash wrapper combining masscan and nmap."),
    ("XRay", "https://github.com/evilsocket/xray", "Network and subdomain discovery automation tool."),
    ("dnsenum", "https://github.com/fwaeytens/dnsenum/", "Perl script for DNS information gathering."),
    ("dnsmap", "https://github.com/makefu/dnsmap/", "DNS network mapper."),
    ("dnsrecon", "https://github.com/darkoperator/dnsrecon/", "DNS enumeration script."),
    ("dnstracer", "http://www.mavetju.org/unix/dnstracer.php", "Traces the chain of DNS servers behind an answer."),
    ("fierce", "https://github.com/mschwager/fierce", "Python 3 DNS reconnaissance tool."),
    ("netdiscover", "https://github.com/netdiscover-scanner/netdiscover", "ARP-based network address discovery tool."),
    ("nmap", "https://nmap.org/", "Free network scanner for exploration and security audits."),
    ("passivedns-client", "https://github.com/chrislee35/passivedns-client", "Library and client for querying passive DNS providers."),
    ("passivedns", "https://github.com/gamelinux/passivedns", "Sensor that records DNS replies for a passive DNS database."),
    ("RustScan", "https://github.com/rustscan/rustscan", "Fast port scanner that hands results to nmap."),
    ("scanless", "https://github.com/vesche/scanless", "Front end to online port-scan services."),
    ("smbmap", "https://github.com/ShawnDEvans/smbmap", "SMB share enumeration tool."),
    ("subbrute", "https://github.com/TheRook/subbrute", "DNS and subdomain enumeration tool."),
    ("zmap", "https://zmap.io/", "Internet-wide network survey scanner used in research."),
    ("Have I Been Squatted", "https://haveibeensquatted.com", "Typosquatting detection service for your own domains."),
    ("Subfinder", "https://github.com/projectdiscovery/subfinder", "Passive subdomain enumeration tool."),
    ("Naabu", "https://github.com/projectdiscovery/naabu", "Port scanner written in Go."),
    ("Katana", "https://github.com/projectdiscovery/katana", "Web crawling and spidering framework."),
])
S("Network Tools", "Protocol Analyzers and Sniffers", [
    ("Debookee", "http://www.iwaxx.com/debookee/", "Network traffic analyser for macOS."),
    ("Dshell", "https://github.com/USArmyResearchLab/Dshell", "Network forensic analysis framework from the US Army Research Lab."),
    ("Netzob", "https://github.com/netzob/netzob", "Protocol reverse-engineering and modelling tool."),
    ("Wireshark", "https://www.wireshark.org/", "Widely used cross-platform network protocol analyser."),
    ("netsniff-ng", "https://github.com/netsniff-ng/netsniff-ng", "High-performance Linux networking toolkit for capture and analysis."),
    ("sniffglue", "https://github.com/kpcyrd/sniffglue", "Sandboxed multithreaded packet sniffer."),
    ("tcpdump/libpcap", "http://www.tcpdump.org/", "Standard command-line packet capture tool and library."),
    ("Sniffnet", "https://github.com/GyulyVGC/sniffnet", "Desktop app for monitoring a computer's network traffic."),
])
S("Network Tools", "Network Traffic Replay and Editing Tools", [
    ("snort", "https://github.com/snort3/snort3", "Open-source intrusion prevention system."),
    ("TraceWrangler", "https://www.tracewrangler.com/", "Toolkit for editing, merging and anonymising pcap and pcapng files."),
    ("WireEdit", "https://wireedit.com/", "WYSIWYG pcap editor."),
    ("bittwist", "http://bittwist.sourceforge.net/", "libpcap-based traffic generator for testing firewalls and IDS."),
    ("hping3", "https://github.com/antirez/hping", "Custom TCP/IP packet tool used in network testing."),
    ("pig", "https://github.com/rafael-santiago/pig", "Linux packet crafting tool."),
    ("scapy", "https://github.com/secdev/scapy", "Python packet manipulation library and interactive shell."),
    ("tcpreplay", "https://tcpreplay.appneta.com/", "Utilities for editing and replaying captured traffic, often used to test IDS."),
])
S("Network Tools", "Proxies and Machine-in-the-Middle (MITM) Tools", [
    ("BetterCAP", "https://www.bettercap.org/", "Modular network security framework."),
    ("Ettercap", "http://www.ettercap-project.org", "Long-established LAN security suite."),
    ("Habu", "https://github.com/portantier/habu", "Python network security utility collection."),
    ("Lambda-Proxy", "https://github.com/puresec/lambda-proxy", "Utility for testing AWS Lambda functions for injection flaws."),
    ("MITMf", "https://github.com/byt3bl33d3r/MITMf", "Legacy network interception framework."),
    ("Morpheus", "https://github.com/r00t-3xp10it/morpheus", "Automation wrapper around Ettercap."),
    ("SSH MITM", "https://github.com/jtesta/ssh-mitm", "SSH interception research tool."),
    ("dnschef", "https://github.com/iphelix/dnschef", "Configurable DNS proxy for testing."),
    ("evilgrade", "https://github.com/infobyte/evilgrade", "Framework for testing software update mechanisms."),
    ("mallory", "https://github.com/justmao945/mallory", "HTTP/HTTPS proxy over SSH."),
    ("oregano", "https://github.com/nametoolong/oregano", "Python Tor proxy research module."),
    ("sylkie", "https://dlrobertson.github.io/sylkie/", "IPv6 Neighbor Discovery security testing tool."),
    ("PETEP", "https://github.com/Warxim/petep", "Extensible TCP/UDP proxy with a GUI for traffic analysis."),
    ("friTap", "https://github.com/fkie-cad/friTap", "Frida-based TLS key extraction tool for traffic analysis."),
])
S("Network Tools", "Transport Layer Security Tools", [
    ("CryptoLyzer", "https://gitlab.com/coroner/cryptolyzer", "Python library and CLI that analyses server TLS, SSH and HTTP security settings."),
    ("SSLyze", "https://github.com/nabla-c0d3/sslyze", "TLS configuration analyser for finding misconfigurations."),
    ("crackpkcs12", "https://github.com/crackpkcs12/crackpkcs12", "Password recovery tool for PKCS#12 files."),
    ("testssl.sh", "https://github.com/drwetter/testssl.sh", "Command-line checker for a server's TLS protocols, ciphers and known flaws."),
    ("tls_prober", "https://github.com/WestpointLtd/tls_prober", "Fingerprints a server's TLS implementation."),
    ("tlsmate", "https://gitlab.com/guballa/tlsmate", "Framework for TLS test cases, with a server scanner plugin."),
])
S("Network Tools", "Secure Shell Tools", [
    ("ssh-audit", "https://github.com/jtesta/ssh-audit", "SSH server and client configuration auditor."),
])
S("Network Tools", "Wireless Network Tools", [
    ("Aircrack-ng", "http://www.aircrack-ng.org/", "Suite of tools for auditing wireless networks."),
    ("Airgeddon", "https://github.com/v1s1t0r1sh3r3/airgeddon", "Bash script for wireless network auditing."),
    ("BoopSuite", "https://github.com/MisterBianco/BoopSuite", "Python wireless auditing suite."),
    ("Bully", "http://git.kali.org/gitweb/?p=packages/bully.git;a=summary", "WPS security testing tool written in C."),
    ("Cowpatty", "https://github.com/joswr1ght/cowpatty", "WPA-PSK passphrase strength testing tool."),
    ("Fluxion", "https://github.com/FluxionNetwork/fluxion", "Wireless social-engineering research suite."),
    ("KRACK Detector", "https://github.com/securingsam/krackdetector", "Detects KRACK attacks against a network."),
    ("Kismet", "https://kismetwireless.net/", "Wireless network detector, sniffer and IDS."),
    ("PSKracker", "https://github.com/soxrok2212/PSKracker", "Collection of research on vendor default Wi-Fi key algorithms."),
    ("Reaver", "https://code.google.com/archive/p/reaver-wps", "WPS security testing tool."),
    ("WiFi Pineapple", "https://www.wifipineapple.com/", "Commercial wireless auditing platform."),
    ("WiFi-Pumpkin3", "https://github.com/P0cL4bs/wifipumpkin3", "Rogue access point research framework."),
    ("Wifite", "https://github.com/derv82/wifite", "Automated wireless auditing tool."),
    ("infernal-twin", "https://github.com/entropy1337/infernal-twin", "Automated wireless auditing tool."),
    ("krackattacks-scripts", "https://github.com/vanhoefm/krackattacks-scripts", "Research scripts that test devices for the KRACK vulnerabilities."),
    ("pwnagotchi", "https://github.com/evilsocket/pwnagotchi", "Reinforcement-learning Wi-Fi research gadget built on BetterCAP."),
    ("wifi-arsenal", "https://github.com/0x90/wifi-arsenal", "Collection of Wi-Fi security resources."),
])
S("Network Vulnerability Scanners", "", [
    ("celerystalk", "https://github.com/sethsec/celerystalk", "Asynchronous orchestration for enumeration and vulnerability scanning."),
    ("kube-hunter", "https://kube-hunter.aquasec.com/", "Aqua Security tool that looks for security issues in Kubernetes clusters."),
    ("Nessus", "https://www.tenable.com/products/nessus-vulnerability-scanner", "Commercial vulnerability, configuration and compliance assessment platform from Tenable."),
    ("Netsparker Application Security Scanner", "https://www.netsparker.com/pricing/", "Commercial web application security scanner."),
    ("Nexpose", "https://www.rapid7.com/products/nexpose/", "Commercial vulnerability and risk management engine from Rapid7."),
    ("OpenVAS", "http://www.openvas.org/", "Open-source vulnerability assessment system."),
    ("Vuls", "https://github.com/future-architect/vuls", "Agentless vulnerability scanner for Linux and FreeBSD."),
])
S("Network Vulnerability Scanners", "Web Vulnerability Scanners", [
    ("ACSTIS", "https://github.com/tijme/angularjs-csti-scanner", "Detects client-side template injection in AngularJS applications."),
    ("Arachni", "http://www.arachni-scanner.com/", "Scriptable web application security scanner."),
    ("JCS", "https://github.com/TheM4hd1/JCS", "Joomla component vulnerability scanner."),
    ("Nikto", "https://github.com/sullo/nikto", "Web server scanner for dangerous files and outdated software."),
    ("SQLmate", "https://github.com/UltimateHackers/sqlmate", "Companion tool to sqlmap for finding SQL injection candidates."),
    ("SecApps", "https://secapps.com/", "In-browser web application security testing suite."),
    ("WPScan", "https://wpscan.org/", "WordPress vulnerability scanner."),
    ("Wapiti", "http://wapiti.sourceforge.net/", "Black-box web application vulnerability scanner."),
    ("WebReaver", "https://www.webreaver.com/", "Commercial graphical web scanner for macOS."),
    ("cms-explorer", "https://code.google.com/archive/p/cms-explorer/", "Identifies modules, plugins and themes on CMS-based sites."),
    ("joomscan", "https://www.owasp.org/index.php/Category:OWASP_Joomla_Vulnerability_Scanner_Project", "OWASP Joomla vulnerability scanner."),
    ("skipfish", "https://www.kali.org/tools/skipfish/", "Active web application security reconnaissance tool."),
    ("w3af", "https://github.com/andresriancho/w3af", "Web application audit framework."),
    ("WAFtester", "https://github.com/waftester/waftester", "CLI for fingerprinting WAF products and benchmarking rule coverage."),
    ("nuclei", "https://github.com/projectdiscovery/nuclei", "Template-driven vulnerability scanner using a YAML DSL."),
    ("Lonkero", "https://github.com/bountyyfi/lonkero", "Rust web vulnerability scanner."),
    ("jiraffe", "https://github.com/0x48piraj/jiraffe", "Misconfiguration and CVE scanner for Atlassian Jira."),
    ("Dalfox", "https://github.com/hahwul/dalfox", "Parameter analysis and XSS scanner."),
    ("Ghauri", "https://github.com/r0oth3x49/ghauri", "SQL injection detection tool."),
])
S("Open Sources Intelligence (OSINT)", "", [
    ("DataSploit", "https://github.com/upgoingstar/datasploit", "OSINT visualiser built on several public data services."),
    ("Depix", "https://github.com/beurtschipper/Depix", "Research showing that pixelated text in screenshots can be recovered."),
    ("GyoiThon", "https://github.com/gyoisamurai/GyoiThon", "Machine-learning-assisted intelligence-gathering tool."),
    ("Intrigue", "http://intrigue.io", "Attack-surface discovery framework with API, UI and CLI."),
    ("Maltego", "http://www.maltego.com/", "Commercial link-analysis platform for OSINT and investigations."),
    ("PacketTotal", "https://packettotal.com/", "Free online pcap analysis using Zeek and Suricata."),
    ("Skiptracer", "https://github.com/xillwillx/skiptracer", "OSINT web-scraping framework."),
    ("Sn1per", "https://github.com/1N3/Sn1per", "Automated reconnaissance scanner."),
    ("Spiderfoot", "http://www.spiderfoot.net/", "Multi-source OSINT automation tool with a web UI."),
    ("creepy", "https://github.com/ilektrojohn/creepy", "Geolocation OSINT tool."),
    ("gOSINT", "https://github.com/Nhoya/gOSINT", "Modular OSINT tool."),
    ("image-match", "https://github.com/ascribe/image-match", "Library for searching very large image collections for near-duplicates."),
    ("recon-ng", "https://github.com/lanmaster53/recon-ng", "Python web reconnaissance framework."),
    ("sn0int", "https://github.com/kpcyrd/sn0int", "Semi-automatic OSINT framework and package manager."),
    ("Keyscope", "https://github.com/SpectralOps/keyscope", "Checks whether discovered secrets are still active with SaaS vendors."),
    ("Facebook Friend List Scraper", "https://github.com/narkopolo/fb_friend_list_scraper", "Facebook friend-list scraping tool."),
    ("wayparam", "https://github.com/aleff-github/wayparam", "Discovers undocumented parameters and endpoints of web applications."),
])
S("Open Sources Intelligence (OSINT)", "Data Broker and Search Engine Services", [
    ("Hunter.io", "https://hunter.io/", "Commercial service that finds an organisation's published email addresses."),
    ("Leaker", "https://github.com/vflame6/leaker", "CLI that searches breach-data services."),
    ("Threat Crowd", "https://www.threatcrowd.org/", "Search engine for threat intelligence."),
    ("Virus Total", "https://www.virustotal.com/", "Free multi-engine analysis service for suspicious files and URLs."),
    ("surfraw", "https://github.com/kisom/surfraw", "Command-line interface to many web search engines."),
])
S("Open Sources Intelligence (OSINT)", "Dorking tools", [
    ("BinGoo", "https://github.com/Hood3dRob1n/BinGoo", "Bash search-engine query tool."),
    ("dorkbot", "https://github.com/utiso/dorkbot", "Tool that scans search results for vulnerabilities."),
    ("github-dorks", "https://github.com/techgaun/github-dorks", "Checks GitHub repositories and organisations for leaked sensitive data."),
    ("GooDork", "https://github.com/k3170makan/GooDork", "Command-line search-engine query tool."),
    ("Google Hacking Database", "https://www.exploit-db.com/google-hacking-database/", "Exploit-DB's database of search queries that reveal exposed data."),
    ("dork-cli", "https://github.com/jgor/dork-cli", "Command-line search-engine query tool."),
    ("dorks", "https://github.com/USSCltd/dorks", "Automation for the Google Hacking Database."),
    ("fast-recon", "https://github.com/DanMcInerney/fast-recon", "Search-engine reconnaissance against a domain."),
    ("pagodo", "https://github.com/opsdisk/pagodo", "Automation for the Google Hacking Database."),
    ("snitch", "https://github.com/Smaash/snitch", "Search-engine information gathering tool."),
])
S("Open Sources Intelligence (OSINT)", "Email search and analysis tools", [
    ("SimplyEmail", "https://github.com/SimplySecurity/SimplyEmail", "Email address reconnaissance tool."),
    ("WhatBreach", "https://github.com/Ekultek/WhatBreach", "Checks which known breaches an email address appears in."),
])
S("Open Sources Intelligence (OSINT)", "Metadata harvesting and analysis", [
    ("FOCA (Fingerprinting Organizations with Collected Archives)", "https://www.elevenpaths.com/labstools/foca/", "Finds an organisation's public documents and analyses their metadata."),
    ("metagoofil", "https://github.com/laramies/metagoofil", "Metadata harvester for public documents."),
    ("theHarvester", "https://github.com/laramies/theHarvester", "Gathers emails, subdomains and names from public sources."),
])
S("Open Sources Intelligence (OSINT)", "Network device discovery tools", [
    ("Censys", "https://www.censys.io/", "Internet-wide host and certificate search engine."),
    ("Shodan", "https://www.shodan.io/", "Search engine for internet-connected devices."),
    ("ZoomEye", "https://www.zoomeye.org/", "Search engine for internet-connected devices and services."),
])
S("Open Sources Intelligence (OSINT)", "Source code repository searching tools", [
    ("vcsmap", "https://github.com/melvinsh/vcsmap", "Scans public version-control systems for sensitive information."),
    ("Yar", "https://github.com/Furduhlutur/yar", "Searches git commit history for secrets and tokens."),
])
S("Open Sources Intelligence (OSINT)", "Web application and resource analysis tools", [
    ("BlindElephant", "http://blindelephant.sourceforge.net/", "Web application fingerprinter."),
    ("EyeWitness", "https://github.com/ChrisTruncer/EyeWitness", "Screenshots websites and reports server header information."),
    ("GraphQL Voyager", "https://graphql-kit.com/graphql-voyager/", "Visualises a GraphQL API's schema as an interactive graph."),
    ("VHostScan", "https://github.com/codingo/VHostScan", "Virtual host discovery tool."),
    ("Wappalyzer", "https://www.wappalyzer.com/", "Identifies the technologies a website uses."),
    ("WhatWaf", "https://github.com/Ekultek/WhatWaf", "Detects web application firewalls and protection systems."),
    ("WhatWeb", "https://github.com/urbanadventurer/WhatWeb", "Website fingerprinting tool."),
    ("wafw00f", "https://github.com/EnableSecurity/wafw00f", "Identifies and fingerprints web application firewall products."),
    ("webscreenshot", "https://github.com/maaaaz/webscreenshot", "Screenshots a list of websites."),
])
S("Operating System Distributions", "", [
    ("Android Tamer", "https://androidtamer.com/", "Distribution for Android security professionals."),
    ("ArchStrike", "https://archstrike.org/", "Arch Linux repository for security professionals."),
    ("AttifyOS", "https://github.com/adi0x90/attifyos", "Linux distribution for IoT security assessments."),
    ("BlackArch", "https://www.blackarch.org/", "Arch-based distribution for security researchers."),
    ("Buscador", "https://inteltechniques.com/buscador/", "Linux virtual machine preconfigured for online investigators."),
    ("Kali", "https://www.kali.org/", "Debian-based distribution for security testing and digital forensics."),
    ("Network Security Toolkit (NST)", "http://networksecuritytoolkit.org/", "Fedora-based live OS bundling network security applications."),
    ("Parrot", "https://parrotlinux.org/", "Security-focused distribution similar to Kali."),
    ("NullSec Linux", "https://github.com/bad-antics/nullsec-linux", "Debian-based security distribution with specialised editions."),
    ("PentestBox", "https://pentestbox.org/", "Portable security testing environment for Windows."),
    ("The Pentesters Framework", "https://github.com/trustedsec/ptf", "Curated tool collection organised around PTES."),
])
S("Physical Access Tools", "", [
    ("AT Commands", "https://atcommands.org/", "Research on Android devices' exposure through USB AT commands."),
    ("Hak5", "https://shop.hak5.org/", "Commercial shop for security testing hardware."),
    ("PCILeech", "https://github.com/ufrisk/pcileech", "DMA memory research tool using PCIe hardware."),
    ("Poisontap", "https://samy.pl/poisontap/", "Research demonstration of USB attacks on locked computers."),
    ("Proxmark3", "https://proxmark3.com/", "RFID/NFC research and analysis hardware."),
    ("Thunderclap", "https://thunderclap.io/", "Research platform for auditing DMA-capable peripheral ports."),
])
S("Privilege Escalation Tools", "", [
    ("Active Directory and Privilege Escalation (ADAPE)", "https://github.com/hausec/ADAPE-Script", "Script that checks Active Directory for security misconfigurations."),
    ("GTFOBins", "https://gtfobins.github.io/", "Curated reference of Unix binaries that can be misused when misconfigured."),
    ("LOLBAS (Living Off The Land Binaries and Scripts)", "https://lolbas-project.github.io/", "Reference of Windows binaries and scripts with dual-use behaviour."),
    ("LinEnum", "https://github.com/rebootuser/LinEnum", "Local Linux configuration enumeration script."),
    ("Postenum", "https://github.com/mbahadou/postenum", "Local Linux configuration enumeration script."),
    ("unix-privesc-check", "https://github.com/pentestmonkey/unix-privesc-check", "Script that checks Unix systems for common local misconfigurations."),
    ("mcafee-xpass", "https://github.com/SujalMeghwal/mcafee-xpass", "Research on weakly protected passwords in McAfee configuration files."),
    ("pspy", "https://github.com/DominicBreuker/pspy", "Unprivileged Linux process monitor."),
])
S("Privilege Escalation Tools", "Password Spraying Tools", [
    ("DomainPasswordSpray", "https://github.com/dafthack/DomainPasswordSpray", "PowerShell domain password-policy testing tool."),
    ("SprayingToolkit", "https://github.com/byt3bl33d3r/SprayingToolkit", "Password-policy testing scripts for Microsoft online services."),
])
S("Reverse Engineering", "Reverse Engineering Tools", [
    ("angr", "https://angr.io/", "Platform-agnostic binary analysis framework."),
    ("Capstone", "http://www.capstone-engine.org/", "Lightweight multi-architecture disassembly framework."),
    ("Detect It Easy(DiE)", "https://github.com/horsicq/Detect-It-Easy", "Identifies file types, compilers and packers."),
    ("Evan's Debugger", "http://www.codef00.com/projects#debugger", "OllyDbg-style debugger for Linux."),
    ("Frida", "https://www.frida.re/", "Dynamic instrumentation toolkit for developers and researchers."),
    ("Fridax", "https://github.com/NorthwaveNL/fridax", "Frida-based inspection for Xamarin mobile apps."),
    ("Ghidra", "https://www.ghidra-sre.org/", "NSA's open-source software reverse engineering suite."),
    ("Immunity Debugger", "https://immunityinc.com/products/debugger/", "Windows debugger used in malware analysis."),
    ("Interactive Disassembler (IDA Pro)", "https://www.hex-rays.com/products/ida/", "Commercial multi-processor disassembler and debugger; a free edition exists."),
    ("Medusa", "https://github.com/wisk/medusa", "Open-source interactive disassembler."),
    ("OllyDbg", "http://www.ollydbg.de/", "x86 debugger for Windows binaries."),
    ("PyREBox", "https://github.com/Cisco-Talos/pyrebox", "Cisco Talos's Python-scriptable reverse engineering sandbox."),
    ("Radare2", "http://rada.re/r/index.html", "Open-source cross-platform reverse engineering framework."),
    ("UEFITool", "https://github.com/LongSoft/UEFITool", "UEFI firmware image viewer and editor."),
    ("Voltron", "https://github.com/snare/voltron", "Extensible debugger UI toolkit."),
    ("WDK/WinDbg", "https://docs.microsoft.com/en-us/windows-hardware/drivers/debugger/debugger-download-tools", "Windows Driver Kit and Microsoft's WinDbg debugger."),
    ("binwalk", "https://github.com/devttys0/binwalk", "Firmware image analysis and extraction tool."),
    ("boxxy", "https://github.com/kpcyrd/boxxy-rs", "Linkable sandbox explorer."),
    ("dnSpy", "https://github.com/0xd4d/dnSpy", ".NET assembly debugger and decompiler."),
    ("plasma", "https://github.com/joelpx/plasma", "Interactive disassembler for x86, ARM and MIPS with pseudo-code output."),
    ("pwndbg", "https://github.com/pwndbg/pwndbg", "GDB plugin for low-level debugging."),
    ("rVMI", "https://github.com/fireeye/rVMI", "Debugger for userspace, kernel and pre-boot code via VM introspection."),
    ("x64dbg", "http://x64dbg.com/", "Open-source x64/x32 debugger for Windows."),
    ("Cutter", "https://cutter.re/", "Open-source reverse engineering platform powered by Rizin."),
    ("rizin", "https://rizin.re/", "Open-source reverse engineering framework, forked from radare2."),
    ("ImHex", "https://github.com/WerWolv/ImHex", "Feature-rich hex editor for reverse engineers."),
    ("Brida", "https://github.com/federicodotta/Brida", "Burp Suite extension bridging to Frida for mobile app testing."),
])
S("Side-channel Tools", "", [
    ("ChipWhisperer", "http://chipwhisperer.com", "Open-source hardware toolchain for side-channel and fault research."),
    ("SGX-Step", "https://github.com/jovanbulck/sgx-step", "Research framework for side-channel studies of Intel SGX."),
    ("TRRespass", "https://github.com/vusec/trrespass", "Rowhammer research suite for DDR3 and DDR4 memory."),
])
S("Social Engineering", "Social Engineering Tools", [
    ("Catphish", "https://github.com/ring0lab/catphish", "Ruby tool for phishing simulations and lookalike-domain research."),
    ("Evilginx2", "https://github.com/kgretzky/evilginx2", "Reverse-proxy phishing research framework."),
    ("FiercePhish", "https://github.com/Raikia/FiercePhish", "Phishing simulation management framework."),
    ("GitPhish", "https://github.com/praetorian-inc/GitPhish", "Security assessment tool for GitHub device-code phishing."),
    ("Gophish", "https://getgophish.com", "Open-source phishing simulation framework for awareness training."),
    ("King Phisher", "https://github.com/securestate/king-phisher", "Phishing campaign simulation toolkit."),
    ("Modlishka", "https://github.com/drk1wi/Modlishka", "Reverse-proxy phishing research tool."),
    ("ReelPhish", "https://github.com/fireeye/ReelPhish", "Research tool on real-time two-factor phishing."),
    ("Social Engineer Toolkit (SET)", "https://github.com/trustedsec/social-engineer-toolkit", "Open-source framework for social engineering assessments."),
    ("SocialFish", "https://github.com/UndeadSec/SocialFish", "Social media phishing simulation framework."),
    ("phishery", "https://github.com/ryhanson/phishery", "Basic Auth phishing research tool."),
    ("wifiphisher", "https://github.com/sophron/wifiphisher", "Wi-Fi phishing simulation framework."),
])
S("Static Analyzers", "", [
    ("Brakeman", "https://github.com/presidentbeef/brakeman", "Static security scanner for Ruby on Rails applications."),
    ("FindBugs", "http://findbugs.sourceforge.net/", "Static analyser for bugs in Java code."),
    ("Progpilot", "https://github.com/designsecurity/progpilot", "Static security analysis for PHP."),
    ("RegEx-DoS", "https://github.com/jagracey/RegEx-DoS", "Finds regular expressions in source code that are vulnerable to ReDoS."),
    ("bandit", "https://pypi.python.org/pypi/bandit/", "Security-focused static analyser for Python."),
    ("cppcheck", "http://cppcheck.sourceforge.net/", "Extensible static analyser for C and C++."),
    ("sobelow", "https://github.com/nccgroup/sobelow", "Security static analysis for the Phoenix framework."),
    ("cwe_checker", "https://github.com/fkie-cad/cwe_checker", "Detects CWE classes in compiled binaries and firmware."),
    ("Agentic Radar", "https://github.com/splx-ai/agentic-radar", "Security scanner for agentic AI workflows."),
])
S("Steganography Tools", "", [
    ("Cloakify", "https://github.com/TryCatchHCF/Cloakify", "Text steganography research toolkit."),
    ("StegOnline", "https://stegonline.georgeom.net/", "Web-based steganography analysis tool, a port of StegSolve."),
    ("StegCracker", "https://github.com/Paradoxis/StegCracker", "Recovers data hidden in files with steganography."),
])
S("Web Exploitation", "", [
    ("FuzzDB", "https://github.com/fuzzdb-project/fuzzdb", "Dictionary of test patterns for application fault injection."),
    ("Offensive Web Testing Framework (OWTF)", "https://www.owasp.org/index.php/OWASP_OWTF", "OWASP framework for web testing based on the OWASP Testing Guide."),
    ("Raccoon", "https://github.com/evyatarmeged/Raccoon", "Reconnaissance and vulnerability scanning tool."),
    ("WPSploit", "https://github.com/espreto/wpsploit", "Metasploit modules for WordPress testing."),
    ("autochrome", "https://www.nccgroup.trust/us/about-us/newsroom-and-events/blog/2017/march/autochrome/", "Chrome profile preconfigured for web application testing."),
    ("authoscope", "https://github.com/kpcyrd/authoscope", "Scriptable authentication testing tool."),
    ("gobuster", "https://github.com/OJ/gobuster", "Content discovery tool for web paths and DNS names."),
    ("sslstrip2", "https://github.com/LeonardoNve/sslstrip2", "Research demonstration relating to HSTS."),
    ("sslstrip", "https://www.thoughtcrime.org/software/sslstrip/", "Demonstration of HTTPS downgrade attacks, which motivated HSTS."),
])
S("Web Exploitation", "Intercepting Web proxies", [
    ("Burp Suite", "https://portswigger.net/burp/", "Integrated platform for web application security testing."),
    ("Fiddler", "https://www.telerik.com/fiddler", "Cross-platform web debugging proxy."),
    ("OWASP Zed Attack Proxy (ZAP)", "https://www.zaproxy.org/", "OWASP's open-source web application security scanner and proxy."),
    ("mitmproxy", "https://mitmproxy.org/", "TLS-capable intercepting HTTP proxy for testers and developers."),
])
S("Web Exploitation", "Web file inclusion tools", [
    ("Kadimus", "https://github.com/P0cL4bs/Kadimus", "File-inclusion vulnerability testing tool."),
    ("LFISuite", "https://github.com/D35m0nd142/LFISuite", "File-inclusion vulnerability testing tool."),
    ("fimap", "https://github.com/kurobeats/fimap", "File-inclusion vulnerability testing tool."),
    ("liffy", "https://github.com/hvqzao/liffy", "File-inclusion vulnerability testing tool."),
])
S("Web Exploitation", "Web injection tools", [
    ("Commix", "https://github.com/commixproject/commix", "Command injection detection tool."),
    ("NoSQLmap", "https://github.com/codingo/NoSQLMap", "NoSQL injection testing tool."),
    ("SQLmap", "http://sqlmap.org/", "SQL injection detection tool."),
    ("tplmap", "https://github.com/epinna/tplmap", "Server-side template injection testing tool."),
])
S("Web Exploitation", "Web path discovery and bruteforcing tools", [
    ("DotDotPwn", "https://dotdotpwn.blogspot.com/", "Directory traversal fuzzer."),
    ("dirsearch", "https://github.com/maurosoria/dirsearch", "Web path scanner."),
    ("recursebuster", "https://github.com/c-sto/recursebuster", "Recursive web content discovery tool."),
])
S("Web Exploitation", "Web shells and C2 frameworks", [
    ("Browser Exploitation Framework (BeEF)", "https://github.com/beefproject/beef", "Framework for assessing web browser security."),
    ("DAws", "https://github.com/dotcppfile/DAws", "Web shell research project."),
    ("Merlin", "https://github.com/Ne0nd0g/merlin", "Cross-platform adversary-emulation framework written in Go."),
    ("PhpSploit", "https://github.com/nil0x42/phpsploit", "PHP-based adversary-emulation framework."),
    ("Reverse Shell as a Service", "https://github.com/lukechilds/reverse-shell", "Research project for Unix-like systems."),
    ("SharPyShell", "https://github.com/antonioCoco/SharPyShell", "ASP.NET web shell research project."),
    ("weevely3", "https://github.com/epinna/weevely3", "PHP web shell research project."),
])
S("Web Exploitation", "Web-accessible source code ripping tools", [
    ("DVCS Ripper", "https://github.com/kost/dvcs-ripper", "Checks web servers for exposed version-control directories."),
    ("GitTools", "https://github.com/internetwache/GitTools", "Finds web-exposed .git repositories."),
    ("git-dumper", "https://github.com/arthaud/git-dumper", "Retrieves an exposed git repository from a website."),
    ("git-scanner", "https://github.com/HightechSec/git-scanner", "Checks websites for publicly exposed .git repositories."),
])
S("Windows Utilities", "", [
    ("Bloodhound", "https://github.com/adaptivethreat/Bloodhound/wiki", "Graphical explorer for Active Directory relationships and attack paths."),
    ("Commando VM", "https://github.com/fireeye/commando-vm", "Automated install of a Windows security testing environment."),
    ("Covenant", "https://github.com/cobbr/Covenant", "ASP.NET Core collaborative adversary-emulation platform."),
    ("ctftool", "https://github.com/taviso/ctftool", "Research tool for the Windows Collaborative Translation Framework."),
    ("DeathStar", "https://github.com/byt3bl33d3r/DeathStar", "Automation script for the Empire framework."),
    ("Empire", "https://github.com/BC-SECURITY/Empire", "Adversary-emulation framework."),
    ("Fibratus", "https://github.com/rabbitstack/fibratus", "Windows kernel tracing and exploration tool."),
    ("Inveigh", "https://github.com/Kevin-Robertson/Inveigh", "Windows name-resolution protocol security testing tool."),
    ("LaZagne", "https://github.com/AlessandroZ/LaZagne", "Credential recovery research project."),
    ("MailSniper", "https://github.com/dafthack/MailSniper", "Microsoft Exchange assessment tool."),
    ("PowerSploit", "https://github.com/PowerShellMafia/PowerSploit", "PowerShell assessment module collection (archived)."),
    ("RID_ENUM", "https://github.com/trustedsec/ridenum", "Windows domain user enumeration script."),
    ("Responder", "https://github.com/SpiderLabs/Responder", "LLMNR, NBT-NS and mDNS security testing tool."),
    ("Rubeus", "https://github.com/GhostPack/Rubeus", "Kerberos research toolset."),
    ("Ruler", "https://github.com/sensepost/ruler", "Microsoft Exchange and Outlook security assessment tool."),
    ("SCOMDecrypt", "https://github.com/nccgroup/SCOMDecrypt", "Research on credential storage in Microsoft SCOM."),
    ("Sysinternals Suite", "https://docs.microsoft.com/en-us/sysinternals/downloads/sysinternals-suite", "Microsoft's Windows troubleshooting and diagnostics utilities."),
    ("Windows Credentials Editor", "https://www.ampliasecurity.com/research/windows-credentials-editor/", "Windows logon session research tool."),
    ("Windows Exploit Suggester", "https://github.com/GDSSecurity/Windows-Exploit-Suggester", "Compares a Windows patch level against known vulnerabilities."),
    ("mimikatz", "http://blog.gentilkiwi.com/mimikatz", "Windows credential security research tool."),
    ("redsnarf", "https://github.com/nccgroup/redsnarf", "Windows credential assessment tool."),
    ("wePWNise", "https://labs.mwrinfosecurity.com/tools/wepwnise/", "Research tool for testing Office application controls."),
    ("WinPwn", "https://github.com/SecureThisShit/WinPwn", "Internal Windows assessment script collection."),
])

# Blue-team profiles: (defensive_category, blue_team_use, works_with)
HEX = ("Binary inspection", "Inspect suspicious files byte by byte during triage, confirm magic bytes and embedded strings, and compare samples.", "Files, disk images, memory dumps")
RE = ("Reverse engineering", "Malware analysis, vulnerability research on your own software, and understanding what an unknown binary does.", "Executables, libraries, firmware, memory dumps")
DBG = ("Debugging", "Step through suspicious or crashing code during malware analysis or incident response.", "Running processes, executables, crash dumps")
SAST = ("Static code analysis", "Find security bugs in your own code before release; fits CI pipelines and code review.", "Source code repositories, CI pipelines")
PCAP = ("Traffic analysis", "Investigate incidents, troubleshoot networks and verify detections against real traffic.", "Packet captures (pcap/pcapng), live network interfaces")
TLS = ("Configuration auditing", "Check your own servers for weak protocols and ciphers and track hardening over time.", "Your own TLS/SSH endpoints")
VM = ("Vulnerability management", "Find missing patches and misconfigurations across your own estate and track remediation.", "Your own hosts, services and asset inventory")

PROFILES = {
    **{n: HEX for n in ["Bless", "Frhed", "Hex Fiend", "HexEdit.js", "Hexinator", "hexedit", "wxHexEditor", "ImHex"]},
    **{n: RE for n in ["angr", "Ghidra", "Interactive Disassembler (IDA Pro)", "Medusa", "Radare2", "Cutter", "rizin", "plasma"]},
    **{n: DBG for n in ["Evan's Debugger", "Immunity Debugger", "OllyDbg", "x64dbg", "WDK/WinDbg", "pwndbg", "Voltron", "peda"]},
    **{n: SAST for n in ["Brakeman", "FindBugs", "Progpilot", "bandit", "cppcheck", "sobelow"]},
    **{n: TLS for n in ["SSLyze", "testssl.sh", "CryptoLyzer", "ssh-audit", "tlsmate"]},
    **{n: VM for n in ["Nessus", "OpenVAS", "Nexpose", "Vuls"]},
    **{n: PCAP for n in ["Wireshark", "tcpdump/libpcap", "netsniff-ng", "sniffglue", "Debookee", "Sniffnet"]},
    "Capstone": ("Disassembly engine", "Building block for in-house malware triage and detection tooling.", "Machine code across many architectures"),
    "Detect It Easy(DiE)": ("File triage", "First-pass triage of suspicious samples: file type, compiler, packer.", "Executables and archives"),
    "Frida": ("Dynamic instrumentation", "Observe how your own or a suspicious app behaves at runtime, especially on mobile.", "Running processes on desktop and mobile"),
    "Fridax": ("Dynamic instrumentation", "Inspect Xamarin apps during mobile app security reviews.", "Xamarin iOS/Android apps"),
    "Brida": ("Dynamic instrumentation", "Mobile app security reviews that need to see app logic alongside traffic.", "Mobile apps, Burp Suite"),
    "PyREBox": ("Sandbox analysis", "Scripted whole-system malware analysis in an emulated sandbox.", "Malware samples in QEMU guests"),
    "UEFITool": ("Firmware analysis", "Inspect UEFI images for unexpected modules during firmware integrity checks.", "UEFI firmware images"),
    "binwalk": ("Firmware analysis", "Unpack and inspect firmware from devices you own or are assessing.", "Firmware images"),
    "boxxy": ("Sandbox analysis", "Explore and verify sandbox restrictions in your own software.", "Sandboxed processes"),
    "dnSpy": ("Reverse engineering", "Analyse suspicious .NET malware and audit .NET applications.", ".NET assemblies"),
    "rVMI": ("Memory introspection", "Deep malware analysis across user space, kernel and boot.", "Virtual machine memory"),
    "ExifTool": ("Metadata analysis", "Check documents and images for leaked metadata before publishing; forensic timelines.", "Images, documents, media files"),
    "Hachoir": ("File format analysis", "Parse unusual or malformed files during forensic investigation.", "Binary files"),
    "Kaitai Struct": ("File format analysis", "Write reliable parsers for proprietary formats seen in investigations.", "File formats, network protocols"),
    "peepdf": ("Document triage", "Triage suspicious PDF attachments for scripts and embedded objects.", "PDF files"),
    "Veles": ("Binary visualisation", "Spot encrypted, compressed or embedded regions in unknown files.", "Binary files"),
    "RegEx-DoS": ("Static code analysis", "Find ReDoS-prone regular expressions in your own JavaScript.", "Source code"),
    "cwe_checker": ("Binary static analysis", "Check compiled binaries and firmware you ship or buy for common weakness classes.", "ELF binaries, firmware"),
    "Agentic Radar": ("AI workflow analysis", "Map and review the tools and risks in your own agentic AI workflows.", "Agent workflow source code"),
    "Dshell": ("Network forensics", "Extract sessions and artefacts from captures during incident response.", "Packet captures"),
    "snort": ("Intrusion detection", "Detect and block known malicious traffic with signature rules.", "Live network traffic, pcaps"),
    "TraceWrangler": ("Capture handling", "Anonymise and merge captures before sharing them with vendors or peers.", "pcap/pcapng files"),
    "WireEdit": ("Capture handling", "Edit captures to build test cases for detection rules.", "pcap files"),
    "tcpreplay": ("Detection testing", "Replay known traffic to check that IDS rules fire as expected.", "pcap files, test network interfaces"),
    "passivedns": ("DNS monitoring", "Build a passive DNS history for investigations on your own network.", "DNS traffic on your network"),
    "passivedns-client": ("Threat intelligence", "Look up the DNS history of indicators during investigations.", "Passive DNS provider APIs"),
    "Kismet": ("Wireless monitoring", "Detect rogue access points and wireless anomalies on your premises.", "Wi-Fi, Bluetooth and other radio data"),
    "KRACK Detector": ("Wireless monitoring", "Detect KRACK attempts against your Wi-Fi clients.", "Wi-Fi traffic"),
    "Lynis": ("Host hardening audit", "Audit Unix hosts against hardening guidance and track the score.", "Your own Linux/Unix hosts"),
    "checksec.sh": ("Host hardening audit", "Check which exploit mitigations your binaries and kernel have.", "ELF binaries, kernel configuration"),
    "Sysinternals Suite": ("Endpoint investigation", "Live triage of Windows hosts: processes, autoruns, handles, network.", "Windows hosts; Sysmon logs"),
    "Fibratus": ("Endpoint monitoring", "Trace Windows kernel events and alert on suspicious behaviour.", "Windows kernel event tracing"),
    "PacketTotal": ("Traffic analysis", "Quick second opinion on a capture using Zeek and Suricata.", "pcap uploads"),
    "Virus Total": ("Threat intelligence", "Check suspicious files, URLs and domains against many engines.", "File hashes, URLs, domains, IPs"),
    "Threat Crowd": ("Threat intelligence", "Pivot between related domains, IPs and malware during investigations.", "Domains, IPs, hashes"),
    "StegOnline": ("Steganography analysis", "Check images for hidden data during investigations.", "Image files"),
    "StegCracker": ("Steganography analysis", "Check suspect files for hidden data during forensic work.", "Image and audio files"),
    "dnstwist": ("Brand protection", "Find lookalike domains of your own brand for takedown or blocking.", "Your own domain names, DNS"),
    "Have I Been Squatted": ("Brand protection", "Monitor for typosquatted versions of your own domains.", "Your own domain names"),
    "Metadata Anonymization Toolkit (MAT)": ("Data hygiene", "Strip metadata from documents before publishing them.", "Documents, images, media"),
    "What Every Browser Knows About You": ("Privacy check", "Show staff what their browser reveals, for awareness training.", "Your own browser"),
    "Cloudsplaining": ("Cloud posture", "Find overly broad IAM permissions in your own AWS account.", "AWS IAM policies (account authorisation details)"),
    "github-dorks": ("Leak detection", "Check your own GitHub organisation for leaked secrets.", "Your own GitHub repositories"),
    "Yar": ("Leak detection", "Scan your own repositories' history for committed secrets.", "Your own git repositories"),
    "Keyscope": ("Leak response", "Confirm whether a leaked key is still live so it can be rotated.", "Secrets you found in your own estate"),
    "GTFOBins": ("Hardening reference", "Know which allowed binaries need monitoring or tighter sudo rules.", "Linux sudo/SUID configuration, EDR rules"),
    "LOLBAS (Living Off The Land Binaries and Scripts)": ("Detection reference", "Source for detection rules on Windows binaries with dual-use behaviour.", "Windows process telemetry, Sysmon, EDR rules"),
    "Bloodhound": ("Identity posture", "Find and fix risky privilege paths in your own Active Directory.", "Active Directory, Entra ID data"),
    "ACLight": ("Identity posture", "Find shadow admins and over-privileged accounts in your own domain.", "Active Directory ACLs"),
}

# Tools the Hebrides Cyber scanner actually uses (see hebridescyber-app/docs/SCANNER-INVENTORY.md).
STACK = {
    "WPScan": "WordPress checks (src/worker/tools/wpscan.ts)",
    "WhatWaf": "WAF detection (src/worker/tools/whatwaf.ts)",
    "nuclei": "Template-driven checks (src/worker/tools/nuclei.ts)",
    "nmap": "Service detection on open ports (src/worker/tools/nmap.ts, networkExposure.ts)",
    "Naabu": "Top-1000 port discovery feeding nmap (src/worker/tools/networkExposure.ts)",
    "Subfinder": "Passive subdomain enumeration (src/lib/scanners/subdomains.ts)",
    "testssl.sh": "Deep TLS checks (src/lib/scanners/deepTls.ts)",
    "OWASP Zed Attack Proxy (ZAP)": "Web app scanning and AJAX spider (src/worker/tools/zap.ts)",
    "Dalfox": "XSS checks (src/worker/tools/dalfox.ts)",
    "Katana": "Crawling (src/worker/tools/katana.ts)",
    "SQLmap": "SQL injection checks (src/worker/tools/sqlmap.ts)",
    "Commix": "Command injection checks (src/worker/tools/commix.ts)",
    "Shodan": "InternetDB lookup of ports and CVEs for the target IP (recon.ts)",
}

out = []
for e in ENTRIES:
    p = PROFILES.get(e["name"])
    rec = {
        "name": e["name"],
        "category": e["section"] + (" > " + e["subsection"] if e["subsection"] else ""),
        "section": e["section"],
        "url": e["url"],
        "description": e["description"],
        "classification": "analysis-tool" if p else "listed",
    }
    if p:
        rec.update(defensive_category=p[0], blue_team_use=p[1], works_with=p[2])
    if e["name"] in STACK:
        rec["hebrides_stack"] = STACK[e["name"]]
    out.append(rec)

missing = (set(PROFILES) | set(STACK)) - {e["name"] for e in ENTRIES}
assert not missing, missing

Path(__file__).with_name("catalogue.json").write_text(
    "[\n" + ",\n".join(json.dumps(r, ensure_ascii=False) for r in out) + "\n]\n", encoding="utf-8")
print(len(out), "entries,", sum(r["classification"] == "analysis-tool" for r in out), "profiled,",
      sum("hebrides_stack" in r for r in out), "in stack")
