# Campfire-1 — Kerberoasting

[Hack The Box Sherlock](https://app.hackthebox.com/sherlocks/Campfire-1) · Very Easy · All times in UTC

Alonzo reported some unfamiliar files on his workstation. The security team suspected Kerberoasting, so I had two questions. Did the domain controller issue a suspicious service ticket? If it did, what was running on Alonzo’s computer at the time?

The evidence included the domain controller’s Security log, the workstation’s PowerShell log, and its Windows Prefetch files.

## 1. When did the suspicious ticket request occur?

When a user wants to access a service such as a database, their computer can ask the domain controller for a Kerberos service ticket. In a Kerberoasting attack, someone requests a ticket and uses part of it to try to recover the service account’s password offline. The request itself can look like everyday network activity.

I used my Python tool, `hunter_case.py`, to extract Event ID `4769` from `SECURITY-DC.evtx` and sort the service ticket requests by time. I then searched the exported CSV for tickets that used RC4, an older encryption type that stood out in this log.

```bash
grep -i 'TicketEncryptionType=0x00000017' timeline.csv
```

My tool prints `0x17` with leading zeros. Only one row matched. The request succeeded at `03:18:09.459681` on May 21. That gave me a time to check against the workstation activity.

**Answer —** `2024-05-21 03:18:09`

## 2. Which service was targeted?

The same event contained two names. The account requesting the ticket was `alonzo.spire@FORELA.LOCAL`. The `ServiceName` field identified the target of that request.

**Answer —** `MSSQLService`

## 3. What was the workstation’s IP address?

The domain controller recorded the client address as `::ffff:172.17.79.129`. Windows sometimes displays an IPv4 address in this format. The part after `::ffff:` gives the IPv4 address I needed.

**Answer —** `172.17.79.129`

## 4. Which file was used to enumerate Active Directory?

I went back a few minutes in the PowerShell log from `Forela-Wkstn001`. I wanted to see whether someone had looked for accounts or services before the ticket request.

Event ID `4104` records pieces of PowerShell code, called script blocks. I found 29 of these events. One had an empty path and contained `powershell -ep bypass`. The other 28 pointed to the same file in Alonzo’s Downloads folder.

```text
C:\Users\alonzo.spire\Downloads\powerview.ps1
```

The script text identified PowerView, a PowerShell tool that can list domain users, groups, computers, and services. Seeing PowerView here helped explain how someone could have found a service account to target.

**Answer —** `powerview.ps1`

## 5. When did PowerShell first log the script?

The first PowerShell event was the earlier bypass command. To get the time for PowerView, I looked for the earliest `4104` that contained the script’s path. It appeared about a minute and a half before the ticket request.

**Answer —** `2024-05-21 03:16:32`

## 6. What was the full path of the Kerberoasting tool?

I initially checked the domain controller’s process creation events. That search went nowhere. The domain controller handled the ticket request, but the program that sent it could have run on Alonzo’s workstation.

I switched to the workstation’s Prefetch folder. Windows uses Prefetch to help programs start faster, and the files can preserve evidence of when a program ran. One filename caught my eye because Rubeus is a tool that can request Kerberos tickets.

```text
RUBEUS.EXE-5873E24B.pf
```

I opened the file with my Python Prefetch reader, `read_pd.py`. It listed a path ending in `\USERS\ALONZO.SPIRE\DOWNLOADS\RUBEUS.EXE`. That put Rubeus in the same Downloads folder as PowerView.

**Answer —** `C:\Users\Alonzo.spire\Downloads\Rubeus.exe`

## 7. When did the tool run?

The Prefetch entry recorded a run at `03:18:08.972822`. The domain controller logged the ticket request at `03:18:09.459681`. The two recorded times were less than half a second apart.

**Answer —** `2024-05-21 03:18:08`

That timing was the strongest connection I found. PowerShell logged PowerView, Rubeus ran shortly afterward, and the domain controller then issued an RC4 ticket for `MSSQLService`. Together, the records strongly support Kerberoasting. Whether anyone recovered the service account’s password remains unknown.
