# Campfire-2 — AS-REP roasting

[Hack The Box Sherlock](https://app.hackthebox.com/sherlocks/Campfire-2) · Very Easy · All times in UTC

Forela’s security team received an alert about an old administrator account. According to their records, nobody was using it anymore. So why had the domain controller just issued a Kerberos ticket for it?

The only evidence I had was `Security.evtx` from the domain controller, `DC01.forela.local`. One event answered the first four questions. The last question took a second search through the log.

## 1. When did the suspicious request occur?

Normally, a user’s computer has to prove that it knows the user’s secret before it receives a Kerberos authentication reply. This step is called preauthentication. If an account has it disabled, someone who knows the username can request a reply and try to recover the password offline. That is the idea behind AS-REP roasting.

I filtered the Security event log for Event ID 4768 and exported all 11 matching events for further analysis. These events record requests for a ticket-granting ticket, or TGT. I wanted the ones where the request succeeded without preauthentication.

I used `jq` to filter my JSON export. My parser stores `PreAuthType` as a string, so I used `"0"` in the filter.

```bash
jq '.events[]
  | select(.fields.PreAuthType == "0")
  | {record_id, time_utc, fields}' events.json
```

Only record `6241` matched. Its `Status` was `0x00000000`, which means the request succeeded. The combination of a successful request, no preauthentication, and an account that was supposed to be idle made this the event worth investigating.

**Answer —** `2024-05-29 06:36:40`

## 2. Which account was targeted?

I checked `TargetUserName` in record `6241`. It named the account the ticket was requested for. Because this request required no proof of identity, someone else could have sent it using Arthur’s username.

**Answer —** `arthur.kyle`

## 3. What was the account’s SID?

A security identifier, or SID, is how Windows identifies an account internally. This event had two SID fields. I used `TargetSid` for Arthur’s account. The other field, `ServiceSid`, belonged to the Kerberos service `krbtgt`.

**Answer —** `S-1-5-21-3239415629-1862073780-2394361899-1601`

## 4. What was the source IP address?

The `Computer` field showed `DC01.forela.local` because the domain controller recorded the event. To find where the request came from, I checked `IpAddress`. It contained `::ffff:172.17.79.129`, the IPv4 address written in an IPv6 format.

**Answer —** `172.17.79.129`

## 5. Which account was likely used on the source machine?

I went back to the full Security log. My first export contained only `4768` events, so it would have missed other activity from the same IP. I searched for both ways Windows had written the address, with and without the `::ffff:` prefix.

Six records matched. The first was Arthur’s ticket request. About 69 seconds later, at `06:37:49`, record `6242` showed a different account, `happy.grunwald`, requesting a service ticket for `DC01$` from the same IP.

The next three records were Event ID `5140`, which records access to a network share. Happy’s account accessed `IPC$`, then `DC-Confidential`, then `IPC$` again. All three shared the logon ID `0x102de0`. That tied those share accesses to one session on the domain controller.

The sixth record showed `ANONYMOUS LOGON` accessing `IPC$` from the same address under a different logon ID. That detail mattered because it showed how one IP could appear under different identities.

**Answer —** `happy.grunwald`

Happy was the named account active from the source IP closest in time to the suspicious request. That makes it the strongest lead for the Sherlock. The log leaves two questions open. Who sent the original request for Arthur, and which files, if any, did someone read from `DC-Confidential`?
