Noel Tafa | Cybersecurity Portfolio

I study Computer Science and Mathematics at the University of Evansville. I’m interested in digital forensics and threat hunting, though everything has its own appeal. In the age of AI, versatility is our greatest asset.


Log Goblin

I built [Log Goblin](log-goblin/) to put events from multiple Windows logs into one timeline. The Python tool flags suspicious activity and highlights sequences worth reviewing, such as a remote logon followed by a service installation on the same computer.

[View the Python source](log-goblin/loggoblin.py) · [Setup and usage](log-goblin/README.md)
Hack The Box investigations
These write-ups include the Sherlock answers. Each one explains which records I used and how I interpreted them.
- [Brutus](Brutus-sherlock.md) — Compared SSH authentication logs with Linux login records to distinguish a successful password attempt from an interactive session.
- [Logjammer](Logjammer-sherlock.md) — Traced a firewall rule change, a scheduled task, and a cleared log across five Windows event logs.
- [Campfire-1](Campfire-1.md) — Compared a Kerberos service ticket request with PowerShell and Prefetch records from a workstation.
- [Campfire-2](Campfire-2.md) — Followed a source IP from a suspicious ticket request to a separate account’s network share activity.
- [CrownJewel-1](CrownJewel-1.md) — Used Windows logs and NTFS metadata to locate a copy of the Active Directory database and the SYSTEM registry hive.

Linux practice
[OverTheWire Bandit](overthewire-bandit.md) covers my practice with Linux permissions, file searches, shell commands, and networking.
