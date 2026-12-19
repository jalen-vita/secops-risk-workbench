export const SAMPLE_AUTH_LOG = `Dec 18 08:11:02 jump-host-01 sshd[1201]: Failed password for invalid user admin from 203.0.113.45 port 51222 ssh2
Dec 18 08:11:08 jump-host-01 sshd[1201]: Failed password for invalid user admin from 203.0.113.45 port 51228 ssh2
Dec 18 08:11:14 jump-host-01 sshd[1201]: Failed password for invalid user root from 203.0.113.45 port 51240 ssh2
Dec 18 08:11:21 jump-host-01 sshd[1201]: Failed password for jboyd from 203.0.113.45 port 51251 ssh2
Dec 18 08:11:29 jump-host-01 sshd[1201]: Failed password for jboyd from 203.0.113.45 port 51260 ssh2
Dec 18 08:11:36 jump-host-01 sshd[1201]: Failed password for jboyd from 203.0.113.45 port 51271 ssh2
Dec 18 08:11:44 jump-host-01 sshd[1201]: Failed password for svc-backup from 203.0.113.45 port 51280 ssh2
Dec 18 08:11:52 jump-host-01 sshd[1201]: Failed password for svc-backup from 203.0.113.45 port 51291 ssh2
Dec 18 08:12:44 jump-host-01 sshd[1208]: Accepted password for jboyd from 192.0.2.18 port 44110 ssh2
Dec 18 08:13:02 jump-host-01 sshd[1208]: pam_unix(sshd:session): session opened for user jboyd by (uid=0)
Dec 18 09:04:11 app-server-02 sudo: jboyd : TTY=pts/0 ; PWD=/home/jboyd ; USER=root ; COMMAND=/bin/bash
Dec 18 09:04:18 app-server-02 sudo: pam_unix(sudo:session): session opened for user root by jboyd(uid=1001)`

export const SAMPLE_FIREWALL_LOG = `Dec 18 09:15:02 fw-edge kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.12 DST=192.0.2.20 PROTO=TCP SPT=44100 DPT=21
Dec 18 09:15:02 fw-edge kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.12 DST=192.0.2.20 PROTO=TCP SPT=44101 DPT=22
Dec 18 09:15:03 fw-edge kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.12 DST=192.0.2.20 PROTO=TCP SPT=44102 DPT=23
Dec 18 09:15:03 fw-edge kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.12 DST=192.0.2.20 PROTO=TCP SPT=44103 DPT=25
Dec 18 09:15:04 fw-edge kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.12 DST=192.0.2.20 PROTO=TCP SPT=44104 DPT=53
Dec 18 09:15:04 fw-edge kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.12 DST=192.0.2.20 PROTO=TCP SPT=44105 DPT=80
Dec 18 09:15:05 fw-edge kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.12 DST=192.0.2.20 PROTO=TCP SPT=44106 DPT=110
Dec 18 09:15:05 fw-edge kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.12 DST=192.0.2.20 PROTO=TCP SPT=44107 DPT=135
Dec 18 09:15:06 fw-edge kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.12 DST=192.0.2.20 PROTO=TCP SPT=44108 DPT=139
Dec 18 09:15:06 fw-edge kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.12 DST=192.0.2.20 PROTO=TCP SPT=44109 DPT=443
Dec 18 09:15:07 fw-edge kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.12 DST=192.0.2.20 PROTO=TCP SPT=44110 DPT=445
Dec 18 09:15:07 fw-edge kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.12 DST=192.0.2.20 PROTO=TCP SPT=44111 DPT=3389
Dec 18 09:15:08 fw-edge ids: port scan detected from 203.0.113.12 against 192.0.2.20
Dec 18 10:22:18 fw-edge kernel: outbound TCP 10.10.30.12:49822 -> 198.51.100.88:4444
Dec 18 10:22:40 fw-edge kernel: outbound TCP 10.10.30.12:49830 -> 198.51.100.88:4444`

export const SAMPLE_SYSLOG = `Dec 18 07:40:11 mail-gw-01 postfix/smtpd[441]: warning: unknown[203.0.113.77]: SASL LOGIN authentication failed
Dec 18 11:02:14 web-portal-01 nginx: 192.0.2.44 "POST /login HTTP/1.1" 401
Dec 18 11:02:18 web-portal-01 nginx: 192.0.2.44 "POST /login HTTP/1.1" 401
Dec 18 11:02:22 web-portal-01 nginx: 192.0.2.44 "POST /login HTTP/1.1" 401
Dec 18 12:18:03 dc-lab-01 sudo: analyst : TTY=pts/1 ; PWD=/var/log ; USER=root ; COMMAND=/usr/sbin/usermod -aG sudo temp-admin
Dec 18 12:18:09 dc-lab-01 useradd: privilege escalation review: temp-admin added to group sudo
Dec 18 13:44:51 workstation-lab-04 named[880]: query: update-check.lab.example TXT from 10.10.30.12
Dec 18 13:44:52 workstation-lab-04 named[880]: suspicious dns beacon query from 10.10.30.12 to 198.51.100.20
Dec 18 14:01:10 cfg-mgr-01 audit: unauthorized config change on fw-edge by local admin session`

export const SAMPLE_MIXED_LOG = `${SAMPLE_AUTH_LOG}
${SAMPLE_FIREWALL_LOG}
${SAMPLE_SYSLOG}`

export const SAMPLE_LOG_BUTTONS = [
  { id: 'auth', label: 'Sample auth log', text: SAMPLE_AUTH_LOG },
  { id: 'firewall', label: 'Sample firewall log', text: SAMPLE_FIREWALL_LOG },
  { id: 'syslog', label: 'Sample syslog', text: SAMPLE_SYSLOG },
  { id: 'mixed', label: 'Mixed incident sample', text: SAMPLE_MIXED_LOG },
] as const
