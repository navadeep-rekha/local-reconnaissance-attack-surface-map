# VidyaLab offline recorded-scan analysis
**Source:** EdVyro Task 2 fictional training dataset. This is document analysis, not live lab testing. No packets sent to listed hosts.
## Scope incident
Written scope was 192.0.2.0/28 (usable .1–.14); recorded command targeted /27. The recorded scope exceeds permission. Escalation draft: “The recording includes targets outside approved range. I excluded those records; please review the scan scope before any future authorized activity.” No excluded services or addresses are analyzed.

- Excluded source host records: 1 (1 marked up).
- In-scope hosts marked up: 10; registered seen: 9; recorded open TCP services: 31.
- Unregistered: 192.0.2.10 (owner unknown; reconcile).
- Registered not seen: 192.0.2.13 (backup system; verify inventory with technician, not a conclusion that device is absent or powered off).
- Source scan timestamps must not be treated as a new test window. The dataset authorizes no live testing by the student.

## In-scope inventory and risk hypotheses
Priority High/Medium is a suggested defensive review order, not verified severity. Version strings do not establish CVEs, and absent port observations do not prove a service is disabled.

| IP / asset | Port / service | Recorded product/version | Register | Hypothesis | Priority | Verify next (owner only; do not test) |
|---|---|---|---|---|---|---|
| 192.0.2.1 / lab-gw | 22/tcp ssh | Dropbear sshd 2022.83 | Yes | Remote administration reachability; authentication and patch state unverified. | Medium | Owner checks approved source ACL and vendor patch inventory. |
| 192.0.2.1 / lab-gw | 53/tcp domain | dnsmasq 2.90 | Yes | DNS role expected; recursion/access restrictions unverified. | Medium | Owner reviews resolver recursion and permitted clients. |
| 192.0.2.1 / lab-gw | 80/tcp http | lighttpd 1.4.73 | Yes | Admin login presented on HTTP despite HTTPS-only expectation. | High | Owner reviews HTTPS enforcement and management ACL. |
| 192.0.2.5 / lab-web01 | 22/tcp ssh | OpenSSH 9.6p1 Ubuntu 3ubuntu13.5 | Yes | Remote administration reachability; authentication and patch state unverified. | Medium | Owner checks approved source ACL and vendor patch inventory. |
| 192.0.2.5 / lab-web01 | 80/tcp http | nginx 1.24.0 | Yes | Redirect reported; check that all sensitive requests require HTTPS. | Medium | Owner reviews redirect and TLS policy. |
| 192.0.2.5 / lab-web01 | 443/tcp https | nginx 1.24.0 | Yes | Recorded certificate validity starts after scan date; client trust may fail. | High | Owner reviews certificate validity and scan clock. |
| 192.0.2.5 / lab-web01 | 8080/tcp http | Apache Tomcat 9.0.31 | Yes | Unretired Tomcat test service may expose an unnecessary surface. | High | Owner reconciles retirement ticket and patch inventory. |
| 192.0.2.6 / lab-db01 | 22/tcp ssh | OpenSSH 9.6p1 Ubuntu 3ubuntu13.5 | Yes | Remote administration reachability; authentication and patch state unverified. | Medium | Owner checks approved source ACL and vendor patch inventory. |
| 192.0.2.6 / lab-db01 | 3306/tcp mysql | MySQL 8.0.36-0ubuntu0.24.04.1 | Yes | Database reached by recorded scanner; access may be broader than intended. | High | Owner checks network ACL against web host requirement. |
| 192.0.2.6 / lab-db01 | 6379/tcp redis | Redis key-value store 7.2.4 | Yes | Redis absent from expected services; unexplained data-service exposure. | High | Owner verifies business need, ACL and authentication settings. |
| 192.0.2.7 / lab-files01 | 21/tcp ftp | vsftpd 3.0.5 | Yes | Anonymous FTP reported and unexpected backup filename visible; confidentiality risk. | High | Owner reviews anonymous access and file classification; do not retrieve files. |
| 192.0.2.7 / lab-files01 | 22/tcp ssh | OpenSSH 8.9p1 Ubuntu 3ubuntu0.10 | Yes | Remote administration reachability; authentication and patch state unverified. | Medium | Owner checks approved source ACL and vendor patch inventory. |
| 192.0.2.7 / lab-files01 | 139/tcp netbios-ssn | Samba smbd 4.6.2 | Yes | SMB signing reported enabled but not required; negotiated integrity may be weak. | High | Owner reviews SMB signing policy and legacy exposure. |
| 192.0.2.7 / lab-files01 | 445/tcp netbios-ssn | Samba smbd 4.6.2 | Yes | SMB signing reported enabled but not required; share access may exceed intended audience. | High | Owner reviews signing, share ACL and patch inventory. |
| 192.0.2.8 / lab-ci01 | 22/tcp ssh | OpenSSH 8.9p1 Ubuntu 3ubuntu0.10 | Yes | Remote administration reachability; authentication and patch state unverified. | Medium | Owner checks approved source ACL and vendor patch inventory. |
| 192.0.2.8 / lab-ci01 | 8080/tcp http | Jetty 10.0.13 | Yes | Jenkins dashboard identified over HTTP; administrative interface may expose sensitive data. | High | Owner verifies TLS, authentication and access restriction. |
| 192.0.2.9 / lab-win01 | 135/tcp msrpc | Microsoft Windows RPC | Yes | RPC is not listed in expected services; unnecessary remote management exposure possible. | Medium | Owner reviews Windows firewall and service necessity. |
| 192.0.2.9 / lab-win01 | 139/tcp netbios-ssn | Microsoft Windows netbios-ssn | Yes | Legacy NetBIOS/SMB surface and signing not required. | Medium | Owner reviews legacy protocol need and signing policy. |
| 192.0.2.9 / lab-win01 | 445/tcp microsoft-ds | Not identified | Yes | SMB signing reported enabled but not required. | High | Owner reviews signing enforcement and share permissions. |
| 192.0.2.9 / lab-win01 | 3389/tcp ms-wbt-server | Microsoft Terminal Services | Yes | RDP intended for technician only; recorded reachability warrants ACL review. | High | Owner checks approved source restrictions and patch status. |
| 192.0.2.10 / Unregistered | 80/tcp http | Boa HTTPd 0.94.14rc21 | No | Unregistered device presents a camera-like web interface; unknown ownership/configuration. | High | Technician reconciles asset ownership and isolates if policy requires. |
| 192.0.2.10 / Unregistered | 554/tcp rtsp | Not identified | No | Unregistered device exposes a streaming service; access policy unknown. | High | Owner identifies device and checks stream authorization. |
| 192.0.2.11 / lab-mon01 | 22/tcp ssh | OpenSSH 9.6p1 Ubuntu 3ubuntu13.5 | Yes | Remote administration reachability; authentication and patch state unverified. | Medium | Owner checks approved source ACL and vendor patch inventory. |
| 192.0.2.11 / lab-mon01 | 3000/tcp http | Grafana http | Yes | Grafana dashboard identified; intended authentication and reachability unverified. | Medium | Owner checks dashboard ACL, TLS and update status. |
| 192.0.2.11 / lab-mon01 | 9090/tcp http | Golang net/http server | Yes | Prometheus expected loopback-only but recorded as open. | High | Owner verifies listener bind and network ACL. |
| 192.0.2.12 / lab-print01 | 80/tcp http | Not identified | Yes | Printer status HTTP may disclose configuration or allow administration. | Medium | Owner reviews admin policy and HTTPS support. |
| 192.0.2.12 / lab-print01 | 631/tcp ipp | CUPS 2.4 | Yes | IPP/CUPS exposure may allow unauthorized printing or administration. | Medium | Owner reviews print ACL and current patch status. |
| 192.0.2.12 / lab-print01 | 9100/tcp jetdirect | Not identified | Yes | Raw printing not in expected service list; possible unauthorized print jobs. | Medium | Owner checks if raw print service can be disabled. |
| 192.0.2.14 / lab-dev02 | 22/tcp ssh | OpenSSH 7.4 | Yes | Retirement planned; older SSH product reported, support/patch state uncertain. | High | Owner confirms OS support, backports and retirement schedule. |
| 192.0.2.14 / lab-dev02 | 111/tcp rpcbind | 2-4 | Yes | RPC binding unexpected on retirement candidate. | High | Owner reviews RPC service need and access ACL. |
| 192.0.2.14 / lab-dev02 | 2049/tcp nfs_acl | 3 | Yes | Unexpected NFS-related exposure on retirement candidate; export ACL unknown. | High | Owner reviews configured exports and retirement schedule. |

## Key priorities
1. Review anonymous file service and visible backup filename; preserve confidentiality.
2. Check unexpected database/monitoring listeners and admin interface access policies.
3. Reconcile the unknown device and missing backup record; review asset ownership and retirement.
4. Review certificate timing, SMB signing and patch inventory.

## Provenance
Original official task pack: https://edvyro.in/datasets/project-packs/ethical-hacking/edvyro-ethical-hacking-task-2.zip. Source hashes are stored in vidyalab-in-scope.json. Analysis excludes all out-of-scope records, and contains only fictional documentation-range addresses.
