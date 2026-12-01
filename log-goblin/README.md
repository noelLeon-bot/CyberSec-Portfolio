# Log Goblin

*A little Python tool that digs through Windows event logs.*

I built Log Goblin to make it easier to pull the Windows events I wanted to review out of exported `.evtx` files. It started as a way to practice Python with something I could actually use in DFIR labs. Give it a log or a folder of logs and it puts the events it recognizes into a single timeline.

## Quick start

Use Python 3.11 or newer and install the dependency:

```bash
python -m pip install python-evtx
```

Extract events from one file:

```bash
python loggoblin.py --file ./evidence/Security.evtx --output ./reports/security
```

Search a directory and its subdirectories for `.evtx` files:

```bash
python loggoblin.py --directory ./evidence --output ./reports/all-logs
```

By default, the CSV uses the local time zone of the computer running Log Goblin, and JSON includes a `time_local` field with its UTC offset. Add `--utc` (or `-utc`) to write the CSV in UTC and omit `time_local`. JSON always keeps the original timestamp and `time_utc`.

Choose a new output directory for each run. Use `python loggoblin.py --help` to see the CLI options.

## Reports

| File | What it contains |
| --- | --- |
| `events.json` | The full extracted timeline under `events`, sorted in UTC. Each event keeps its original timestamp, source file, record ID, parsed fields, and any flags. Possible relationships between events appear under `candidate_links`. |
| `auth-service.csv` | A spreadsheet-friendly view of successful network and remote interactive logons (types 3 and 10), failed logons, and service installations. If the input contains only process creation events, the CSV will contain just the header. |

## Events it keeps

Log Goblin checks the event ID, channel, and provider before adding a record to the timeline.

| Event ID | Channel | Activity |
| --- | --- | --- |
| 104 | System | Event log cleared |
| 1102 | Security | Security audit log cleared |
| 4624 | Security | Successful logon |
| 4625 | Security | Failed logon |
| 4688 | Security | Process creation |
| 4769 | Security | Kerberos service ticket request |
| 7045 | System | Service installed |

## What it flags

- PowerShell processes started with `-enc` or `-EncodedCommand`, when the command line is present in the event.
- `vssadmin.exe` command lines containing `delete shadows`.
- Service installations named `PSEXESVC`.
- Successful Kerberos service ticket requests using RC4 (`0x17`). [Microsoft Learn](https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/linux-accounts-cannot-get-aes-tickets)

The JSON also links a failed logon to a later network or remote interactive logon when the host, account, domain, source IP, and logon type match. It links a successful network or remote interactive logon to a later service installation on the same host. Both rules look for events up to two minutes apart. Treat flags and links as leads to investigate in the original logs.

## Using the code

Anyone can use the Log Goblin code for free.
