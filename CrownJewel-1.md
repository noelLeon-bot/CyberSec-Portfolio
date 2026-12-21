# CrownJewel-1 — Investigating a copy of the Active Directory database

[Hack The Box Sherlock](https://app.hackthebox.com/sherlocks/CrownJewel-1) · Very Easy · All times in UTC

Forela received an alert about `vssadmin` running on its domain controller, `DC01`, outside the usual backup schedule. The team suspected that someone had copied `ntds.dit`, the database where Active Directory stores domain accounts and password hashes.

Windows normally keeps the database open while Active Directory is running. A volume shadow copy gives someone with sufficient permissions access to a snapshot of the files as they existed at a particular moment. That made the backup activity worth investigating.

I started with the System and Security logs, followed the snapshot in the NTFS log, and then checked the file records to see where the database ended up.

## 1. When did the Volume Shadow Copy service start?

I searched `SYSTEM.evtx` for Event ID `7036`, which records a change in a service’s state. I used `jq` to keep events where the service entered the running state, then searched for names containing `vss`, `shadow`, or `volume`.

Two results looked relevant. The first was `vmvss` at `03:42:08`. Eight seconds later, record `2984` showed exactly what I was looking for. The service name in `param1` was `Volume Shadow Copy`, and the state in `param2` was `running`.

**Answer —** `2024-05-14 03:42:16`

## 2. Which two groups did the service query, and which account did it use?

I switched to `SECURITY.evtx` and looked for Event ID `4799`. Windows records this event when a process checks the membership of a security group.

There were 21 of these events. Eight listed `C:\Windows\System32\VSSVC.exe` as the caller. They started just after the service entered the running state.

In records `5900` through `5907`, the field called `TargetUserName` alternated between two group names. Each group appeared four times. The `SubjectUserName` field stayed the same in every record and identified the domain controller’s machine account.

**Answer —** `Administrators, Backup Operators, DC01$`

## 3. What was the process ID in decimal?

All eight records had the same `CallerProcessId`. That cleared up something I initially misread. I had counted eight rows as eight launches, but the rows showed the same process making eight group membership queries in about 140 milliseconds.

My export displayed the PID as `0x0000000000001190`. The `0x` prefix means the value is hexadecimal. I removed the leading zeros and used Python to convert it to decimal.

```bash
python3 -c "print(int('0x1190', 16))"
```

**Answer —** `4496`

## 4. What was the shadow copy’s volume identifier?

The service start time told me when Windows started the service. I still needed to find the actual snapshot.

I checked `Microsoft-Windows-NTFS.evtx` for Event ID `9`. There were 25 matches, including records for other volumes. I narrowed them down by looking at the device name.

At `03:44:22`, record `125` showed `\Device\HarddiskVolumeShadowCopy1`. I took the value of `VolumeCorrelationId` from that same record. The identifier appeared again when the snapshot was dismounted at about `03:46:47`.

**Answer —** `{06c4a997-cca8-11ed-a90f-000c295644f9}`

## 5. Where was the copy of the database saved?

The next question was about a file, so I moved to the Master File Table, or `$MFT`. This is where NTFS keeps information about files and directories, including their names, parent folders, sizes, and timestamps.

Searching for `ntds.dit` returned several matches. The live database was in `C:\Windows\NTDS`, where I expected it. Entry `97945` stood out because it placed another copy under the Administrator’s Documents folder.

Both entries were 16,777,216 bytes. The parent folder was what allowed me to pick the right one.

**Answer —** `C:\Users\Administrator\Documents\backup_sync_dc\ntds.dit`

## 6. When was the new database file created?

I checked the creation time in the `$STANDARD_INFORMATION` attribute of entry `97945`. In an MFTECmd export, this is the `Created0x10` column.

The timestamp was `03:44:22.813757`. The snapshot appeared in the NTFS log during that same second. The destination folder itself had existed since `03:38:46`, several minutes before the service started.

**Answer —** `2024-05-14 03:44:22`

## 7. Which registry hive was saved alongside the database, and how large was it?

I cleared the filename filter and looked at the other entries under `backup_sync_dc`. That revealed a file called `SYSTEM` in entry `663`. Its creation time was `03:44:42`, about 20 seconds after the database copy. The entry gave its logical size in bytes.

The SYSTEM registry hive contains key information used to protect the credentials stored in the Active Directory database. Finding these two files together in a user’s Documents folder made the activity much more suspicious than the service start alone.

**Answer —** `SYSTEM, 17563648`

The evidence supports someone collecting both files on the domain controller while the snapshot was available. I also checked the 12 process creation events in the supplied Security log. Their command lines were empty, and none listed `vssadmin.exe` as the new process. The alert supplied that detail. Whether the files ever left the server remains unknown.
