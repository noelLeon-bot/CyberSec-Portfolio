import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
import json
from Evtx.Evtx import Evtx
from pathlib import PureWindowsPath, Path
import re
import argparse
import csv


LINK_WINDOW = timedelta(minutes=2)

EXPECTED_ORIGIN = {
    4624: ("security", "microsoft-windows-security-auditing"),
    4625: ("security", "microsoft-windows-security-auditing"),
    1102: ("security", "microsoft-windows-eventlog"),
    104: ("system", "microsoft-windows-eventlog"),
    4688: ("security", "microsoft-windows-security-auditing"),
    7045: ("system", "service control manager"),
    4769: ("security", "microsoft-windows-security-auditing")
}


def wanted(number):
    """Return whether this event ID is supported."""
    return number in EXPECTED_ORIGIN


def parse_event(xml, source):
    """Convert one XML event into a dictionary, or return None if skipped."""
    root = ET.fromstring(xml)
    ns = {"": "http://schemas.microsoft.com/win/2004/08/events/event"}

    raw_id = root.findtext("System/EventID", namespaces=ns)
    if raw_id is None:
        raise ValueError("Missing System/EventID")

    try:
        event_id = int(raw_id)
    except ValueError:
        raise ValueError(f"Invalid System/EventID: {raw_id!r}")

    if not wanted(event_id):
        return None

    record_id = root.findtext("System/EventRecordID", namespaces=ns)
    computer = root.findtext("System/Computer", namespaces=ns)
    channel = root.findtext("System/Channel", namespaces=ns)

    provider_element = root.find("System/Provider", namespaces=ns)
    if provider_element is None:
        raise ValueError("Missing System/Provider")
    provider = provider_element.get("Name")

    if not channel or not provider:
        raise ValueError("Missing channel or provider name")

    actual = (channel.casefold(), provider.casefold())
    expected = EXPECTED_ORIGIN[event_id]

    if actual != expected:
        return None

    time = root.find("System/TimeCreated", namespaces=ns)
    if time is None:
        raise ValueError("Missing System/TimeCreated")
    time_raw = time.get("SystemTime")
    if time_raw is None or time_raw.strip() == "":
        raise ValueError("Missing or empty SystemTime attribute")

    elements = {
        "event_id": event_id,
        "record_id": record_id,
        "computer": computer,
        "channel": channel,
        "provider": provider,
        "source": str(source),
        "time_raw": time_raw,
    }

    time_utc = utc_time(time_raw)
    elements["time_utc"] = time_utc

    temp_dict = {}

    for node in root.findall("EventData/Data", ns):
        name = node.get("Name")
        temp_dict[name] = node.text

    for node in root.findall("UserData/{*}*/{*}*", ns):
        name = node.tag.split("}")[-1]
        temp_dict[name] = node.text

    elements["fields"] = temp_dict
    return elements


def utc_time(raw):
    """Normalize an EVTX System/TimeCreated SystemTime value to UTC."""
    instant = datetime.fromisoformat(raw)
    if instant.tzinfo is None:
        # Some EVTX readers render this UTC field without an offset.
        instant = instant.replace(tzinfo=timezone.utc)

    utc = instant.astimezone(timezone.utc)
    time_utc = utc.isoformat(timespec="microseconds")
    return time_utc


def write_json(rows, path):
    """Write rows as readable JSON in a new file."""
    with open(path, "x", encoding="utf-8") as output:
        json.dump(rows, output, indent=2)


def read_file(path):
    """Read one EVTX file and return the event dictionaries kept by the parser."""
    rows = []

    with Evtx(str(path)) as log:
        for record in log.records():
            row = parse_event(record.xml(), path)
            if row is not None:
                rows.append(row)

    return rows


def flags_for(row):
    """Return the detection labels that apply to one event."""
    labels = []
    fields = row["fields"]

    if row["event_id"] == 4688:
        image = fields.get("NewProcessName") or ""
        executable = PureWindowsPath(image).name.casefold()
        command = fields.get("CommandLine") or ""

        flag_ps_enc = re.compile(r"(?:^|\s)-(?:enc|encodedcommand)(?=\s|$)", re.I)
        if executable in {"powershell.exe", "pwsh.exe"} and flag_ps_enc.search(command):
            labels.append("encoded_powershell")

        flag_vssadmin = re.compile(r"\bdelete\s+shadows\b", re.I)
        if executable == "vssadmin.exe" and flag_vssadmin.search(command):
            labels.append("command contains the separate tokens delete and shadows")

    elif row["event_id"] == 7045:
        service_name = fields.get("ServiceName") or ""

        if service_name.casefold() == "psexesvc":
            labels.append("Named Service Indicator")

    elif row["event_id"] == 4769:
        status = (fields.get("Status") or "").strip().lower()
        encryption = (fields.get("TicketEncryptionType") or "").strip().lower()

        if status == "0x0" and encryption == "0x17":
            labels.append("kerberos_rc4_service_ticket")

    return labels


def remote_success(row):
    """Return whether the event is a successful logon of type 3 or 10."""
    logon_type = row["fields"].get("LogonType")
    event_id = row["event_id"]

    return event_id == 4624 and logon_type in {"3", "10"}


def link_reason(earlier, later):
    """Return a label for a candidate pair, or None if it fails the checks."""
    start = datetime.fromisoformat(earlier["time_utc"])
    host_start = earlier.get("computer")
    end = datetime.fromisoformat(later["time_utc"])
    host_end = later.get("computer")

    if not (timedelta(0) < end - start <= LINK_WINDOW):
        return None

    if host_start in (None, "", "-") or host_end != host_start:
        return None

    if earlier["event_id"] == 4625 and remote_success(later):
        for key in ("TargetDomainName", "TargetUserName", "IpAddress", "LogonType"):
            before = earlier["fields"].get(key)
            after = later["fields"].get(key)

            if before in (None, "", "-") or before != after:
                return None

        return "failure_then_remote_success"

    if remote_success(earlier) and later["event_id"] == 7045:
        return "service_after_remote_success_same_host"

    return None


def event_time(row):
    return row["time_utc"]


def find_links(rows):

    """Return one finding per matching pair, with the reason and both record references."""
    candidates = (row for row in rows if row["event_id"] in {4625, 7045} or remote_success(row))
    ordered_rows = sorted(candidates, key=event_time)
    times = [datetime.fromisoformat(row["time_utc"]) for row in ordered_rows]
    findings = []

    for position, first in enumerate(ordered_rows):
        if first["event_id"] == 7045:
            continue
        for index in range(position + 1, len(ordered_rows)):
            if times[index] - times[position] > LINK_WINDOW:
                break
            second = ordered_rows[index]
            correlation = link_reason(first, second)
            if correlation is not None:
                findings.append(
                    {
                    "link_reason": correlation,
                    "source_first": first.get("source"),
                    "record_id_first": first.get("record_id"),
                    "source_second": second.get("source"),
                    "record_id_second": second.get("record_id"),
                    }
                )
    return findings


def main():
    """Extract selected events and write both reports."""

    parser = argparse.ArgumentParser(description="Read Windows EVTX logs.")

    group = parser.add_mutually_exclusive_group(required=True)

    group.add_argument("-f", "--file", type=Path)
    group.add_argument("-d", "--directory", type=Path)

    parser.add_argument("-o", "--output", required=True, type=Path)

    parser.add_argument(
        "-utc", "--utc", action="store_true", help="Write report timestamps in UTC (default: local time)"
    )

    args = parser.parse_args()

    if args.file is not None:
        paths = [args.file]
    else:
        if not args.directory.is_dir():
            parser.error(f'Input directory does not exist or is not a directory: {args.directory}')

        paths = []
        for i in args.directory.rglob("*"):
            if i.is_file() and i.suffix.lower() == '.evtx':
                paths.append(i)
        paths.sort()

        if len(paths) == 0:
            parser.error(f"No .evtx files found in {args.directory}")

    rows = []
    for path in paths:
        batch = read_file(path)
        rows.extend(batch)

    rows = sorted(rows, key=event_time)
    for i in rows:
        i["flags"] = flags_for(i)

    links = find_links(rows)

    args.output.mkdir(parents=True, exist_ok=False)

    if not args.utc:
        for row in rows:
            instant = datetime.fromisoformat(row["time_utc"])
            row["time_local"] = instant.astimezone().isoformat(timespec="microseconds")

    dictionary = {"events": rows, "candidate_links": links}

    write_json(dictionary, args.output/'events.json')
    write_pivot(rows, args.output/"auth-service.csv", utc=args.utc)


def write_pivot(rows, path, utc=True):
    time_column = "UTC" if utc else "Local time"
    time_field = "time_utc" if utc else "time_local"
    batch = []
    for i in rows:
        if remote_success(i) or i['event_id'] == 4625 or i['event_id'] == 7045:
            batch.append(i)
    ordered_rows = sorted(batch, key=event_time)

    with open(str(path), "x", newline="", encoding="utf-8") as out:
        writer = csv.DictWriter(out, fieldnames=[time_column, "host", 'source',
                                                'record ID', 'event ID',"user",
                                                'logon type','IP','Status',
                                                'SubStatus', 'service name', 'image path'])
        writer.writeheader()
        for i in ordered_rows:
            writer.writerow({time_column: i[time_field], "host": i.get('computer'),
                            'source': i.get('source'),'record ID': i['record_id'],
                            'event ID': i['event_id'],"user": i['fields'].get('TargetUserName'),
                            'logon type': i['fields'].get('LogonType'),
                            'IP': i['fields'].get('IpAddress'),
                            'Status': i['fields'].get('Status'),
                            'SubStatus': i['fields'].get('SubStatus'),
                            'service name': i['fields'].get('ServiceName'),
                            'image path': i['fields'].get('ImagePath')})


if __name__ == "__main__":
    main()
