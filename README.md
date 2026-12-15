# Splunk SOC Home Lab

I built this lab to get hands-on with Splunk and practice the kind of sign-in investigation a SOC analyst does. I installed Splunk Enterprise on my Windows machine and started with a small CSV of sign-ins. After that I used a [PowerShell script](SOC-SignIn-Simulator.ps1) that writes fake Microsoft 365 sign-ins to a file Splunk watches. Every run gets its own session ID, so I can look at one run at a time. All the users, IPs, and devices are made up.

The case I wrote up is in [incident-mfa-signin.md](incident-mfa-signin.md).

## What I was looking for

The pattern I wanted to catch is someone getting denied on MFA a couple of times and then getting in anyway. That's what MFA fatigue looks like: the attacker keeps sending prompts until the user taps approve.

My search flags a successful sign-in with an approved MFA prompt when there were at least two denials in the 60 seconds before it. I group by session, user, IP, and app so denials from unrelated sign-ins don't get counted together. If the device is unknown, it goes to the top of the list.

```spl
sourcetype="_json" source="*signins.jsonl" session_id=*
| sort 0 _time
| eval denied=if(mfa_result="denied", 1, 0)
| streamstats time_window=60s sum(denied) AS recent_denials BY session_id user src_ip application
| where result="success" AND mfa_result="approved" AND recent_denials>=2
| eval triage_priority=if(device="unknown", "1 - Investigate first", "2 - Verify activity")
| sort triage_priority
| table _time session_id user application src_ip device recent_denials triage_priority
```

The same search is saved in [detections/mfa-approval-after-denials.spl](detections/mfa-approval-after-denials.spl).

## What it found

When I ran the search over All time in Splunk (times in Eastern), it returned 8 rows across all my runs. Every row had `recent_denials=2`.

Four came back as **1 - Investigate first**. All four were on an unknown device, from 203.0.113.41 or 203.0.113.44:

- riley.jones, Dec 10 at 7:48 p.m., SharePoint
- quinn.brooks, Dec 10 at 8:10 p.m., M365
- riley.jones, Dec 11 at 3:53 p.m., Teams, from 203.0.113.44
- jamie.lee, Dec 11 at 4:42 p.m., M365

The other four came back as **2 - Verify activity** because they were on known lab laptops: charlie.diaz on LT-214, jamie.lee on LT-213 (Dec 10 at 8:11 p.m.), blair.tan on LT-212, and avery.chen on LT-212.

The first time I ran it by hand, over the first two simulator runs (`67c2308b8e49` and `fa3b8257841c`), I got four of these: Riley Jones and Quinn Brooks on unknown devices, and Charlie Diaz and Jamie Lee on known lab devices.

Later I set it up as a scheduled alert. On December 11 it fired at 4:44 p.m. ET for run `d35831ef418b` and flagged Jamie Lee and Avery Chen. Jamie had switched to an unknown device and a new IP right before the denials, so I looked at Jamie first. Avery's IP and device never changed across all four SharePoint events, so that one is lower priority, but I'd still check with Avery about the prompts.

### Jamie's timeline on December 11

I pulled Jamie's sign-ins around the alert to see the order of events:

| Time (ET) | Result | IP | Device |
|---|---|---|---|
| 4:42:00 p.m. | Approved | 192.0.2.21 | LT-211 |
| 4:42:12 p.m. | Denied | 203.0.113.41 | unknown |
| 4:42:15 p.m. | Denied | 203.0.113.41 | unknown |
| 4:42:18 p.m. | Approved | 203.0.113.41 | unknown |

The first approval is a normal sign-in from LT-211. Twelve seconds later the same account gets two denials and an approval from a new IP on an unknown device, all within six seconds of each other. That's the pattern the search is built to catch.

Earlier that afternoon, 203.0.113.41 also got an approval at 3:52:44 p.m. and then two denials at 3:52:47 and 3:52:50. The approval came before the denials, so the search correctly didn't fire on it.

Not every suspicious sign-in gets caught. Robin signed in from an unknown device, but the success came before the two denials, so the search skipped it. I'd still look into Robin's denials. It's just not the pattern this search is built for.

## Turning it into an alert

The first time I scheduled it, Riley's sign-in fired the alert twice in a row. I was searching the last two minutes every minute, so the same approval landed in two runs.

To fix it I kept the two-minute lookback, since I need the earlier denials, but only report approvals from the last minute. The alert runs every minute (`* * * * *`) with earliest `-3m@m` and latest `-1m@m`, and I added these two lines after the `where` filter:

```spl
| addinfo
| where _time >= info_max_time - 60
```

It triggers once when there are any results, and I used **Add to Triggered Alerts** so I could see each firing in Splunk. When I retested, it fired at 4:44 p.m. and didn't fire again at 4:45.

I verified all 8 rows in my own Splunk instance. A scored comparison against the simulator's answer key is still pending.

## Screenshots

These are in the `screenshots/` folder:

- `01-detection-all-runs.png`: the detection search over All time, showing all 8 rows
- `02-jamie-timeline.png`: Jamie's sign-ins around 4:42 p.m. on December 11

## What this doesn't cover

- The simulator never sends exactly one denial before an approval, so I can't say yet whether two is the right threshold.
- Because I group by IP and app, an attacker who gets denied from one IP and approved from another wouldn't add up. The simulator doesn't do that, so I haven't tested it.
- The simulator reuses the same fake IPs across runs, so one IP can show up for different users. That's just how the script assigns them, not one attacker, so I keep each write-up to a single run.

I also practiced on a mock phishing report. I kept the click and the MFA activity separate because nothing I had actually tied them together. That write-up isn't done yet, so it isn't in here.
