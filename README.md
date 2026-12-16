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

When I ran the search over All time in Splunk on December 14 (times in Eastern), it returned 8 rows across all my runs up to then. Every row had `recent_denials=2`.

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

Earlier that afternoon, 203.0.113.41 also got an approval at 3:52:44 p.m. and then two denials at 3:52:47 and 3:52:50. The approval came before the denials, so the search didn't fire on it. That's a gap, and I come back to it in the pivot below.

Not every suspicious sign-in gets caught. Robin signed in from an unknown device, but the success came before the two denials, so the search skipped it. I'd still look into Robin's denials. It's just not the pattern this search is built for.

### Pivoting on the 203.0.113.x range

Since the bad sign-ins kept coming from 203.0.113.x, I searched `src_ip=203.0.113.*` across everything and put it in a table. It came back with 32 events from 203.0.113.40 through .44, touching five users: riley, drew, robin, quinn, and jamie.

- riley (twice), quinn, and jamie at 4:42 matched the detection.
- drew only got denials and never an approval, so that looks like a failed attempt.
- robin and jamie at 3:52 got approved first and denied after. The search doesn't catch that order, which is a real gap.

If this were a real environment, I'd treat it as one campaign: block the range and open one incident covering all five users instead of five separate tickets. In the lab I keep in mind that the simulator reuses these IPs across runs, so it's a drill, not proof of one attacker.

### Negative control (December 16)

The original simulator never sent exactly one denial before an approval, so I couldn't tell if the rule would stay quiet below the threshold. I added a "Single denial then approval" case and did a fresh run, `cf2ea66262fb`, with six cases.

Scoped to that run, the detection returned 2 rows, both with `recent_denials=2`:

- charlie.diaz from 203.0.113.42 on an unknown device
- taylor.rao from 192.0.2.24 on LT-214

quinn.brooks got one denial and one approval from 203.0.113.45 in the same run, and the search did not flag it. That's what I wanted to see: one denial isn't enough to fire.

## Turning it into an alert

The first time I scheduled it, Riley's sign-in fired the alert twice in a row. I was searching the last two minutes every minute, so the same approval landed in two runs.

To fix it I kept the two-minute lookback, since I need the earlier denials, but only report approvals from the last minute. The alert runs every minute (`* * * * *`) with earliest `-3m@m` and latest `-1m@m`, and I added these two lines after the `where` filter:

```spl
| addinfo
| where _time >= info_max_time - 60
```

It triggers once when there are any results, and I used **Add to Triggered Alerts** so I could see each firing in Splunk. When I retested, it fired at 4:44 p.m. and didn't fire again at 4:45.

I verified all 8 rows in my own Splunk instance.

### The alert catching a run on its own (December 16)

I left the alert running and started a new run, `6b8e4fdbf164`. At 4:33 p.m. ET the alert fired by itself and caught two users, both with `recent_denials=2`:

- alex.reed from 203.0.113.44 on an unknown device
- taylor.rao from 192.0.2.23 on LT-213

While checking it I noticed my older alert, "MFA Success After Repeated Denials," fired on the same events. Two alerts for one incident is just noise for whoever's on shift, so I disabled the old one and kept this one.

### Scoring it against the answer key

The simulator writes an answer key for each run, so I compared run `6b8e4fdbf164` against it.

| User | Case | Should alert? | Alerted? |
|---|---|---|---|
| alex.reed | Unexpected success after MFA denials | Yes | Yes |
| taylor.rao | Same-device approval after repeated denials | Yes | Yes |
| riley.jones | Single denial then approval | No | No |
| sam.rivera | Success before the MFA denials | No | No |
| charlie.diaz | Same-device retry without prior MFA prompt | No | No |
| avery.chen | MFA denials with no successful retry | No | No |

That's 2 for 2 on the ones it should catch and 0 false positives across the 4 it shouldn't. One run is a small sample, but it lines up with everything I saw by hand.

## Ticketed in ServiceNow

To practice the part after the alert, I logged the 203.0.113.x campaign as a ticket in a free ServiceNow developer instance: **INC0010002**, "MFA fatigue campaign - approvals after repeated denials from 203.0.113.0/24."

- **Priority:** I set Impact 1 and Urgency 1, which made it **1 - Critical**. Assignment group is Service Desk.
- **Scope:** one ticket for all five users instead of five tickets. riley.jones, quinn.brooks, and jamie.lee got approved, so they're likely compromised. drew.patel only got denials, so that's a failed attempt. robin.kim and jamie at 3:52 got approved before the denials, so they go on the review list because my search can't catch that order.
- **CIA impact (work notes):** Confidentiality high, since three users had valid sessions. Integrity unknown until someone reviews mail rules, file edits, and MFA method changes. Availability, none seen.
- **Containment (work notes):** revoke sessions and reset passwords for riley, quinn, and jamie, block 203.0.113.0/24, keep an eye on drew, and confirm with the users.

I assigned the ticket and moved it to In Progress. A P1 has a 15-minute response SLA. I opened it at 15:28:07 and it hit the response mark at 15:32:47 (instance time), so under 5 minutes.

## Screenshots

- [01: detection over All time, all 8 rows](screenshots/01-detection-all-runs.png)
- [02: Jamie's sign-ins around 4:42 p.m. on December 11](screenshots/02-jamie-timeline.png)
- [03: pivot on 203.0.113.* showing the five users](screenshots/03-ip-pivot.png)
- [04a: detection on run cf2ea66262fb, 2 rows](screenshots/04a-negative-control-detection.png)
- [04b: quinn.brooks with 1 denial and 1 approval, not flagged](screenshots/04b-negative-control-quinn.png)
- [05a: the scheduled alert firing at 4:33 p.m. on December 16](screenshots/05a-triggered-alert.png)
- [05b: the alert's results, alex.reed and taylor.rao](screenshots/05b-alert-results.png)
- [06: my saved alerts, with the new one enabled and the old duplicate disabled](screenshots/06-alert-config.png)
- [07: the answer key for run 6b8e4fdbf164](screenshots/07-answer-key.png)
- [08: INC0010002 when I opened it, with the CIA notes and both P1 SLAs running](screenshots/08-servicenow-incident.png)
- [09: INC0010002 assigned and In Progress, response SLA completed](screenshots/09-servicenow-sla.png)

## What this doesn't cover

- The search only catches denials that come before the approval. An approval followed by denials (robin and jamie at 3:52) slips through.
- I tested one denial and it stayed quiet, but I haven't tuned the threshold beyond that.
- Because I group by IP and app, an attacker who gets denied from one IP and approved from another wouldn't add up. The simulator doesn't do that, so I haven't tested it.
- The simulator reuses the same fake IPs across runs, so one IP can show up for different users. That's just how the script assigns them, not one attacker, so I keep each write-up to a single run.

I also practiced on a mock phishing report. I kept the click and the MFA activity separate because nothing I had actually tied them together. That write-up is in [phishing-case-simulated.md](phishing-case-simulated.md).
