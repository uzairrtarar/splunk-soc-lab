# Splunk SOC Home Lab

I set up Splunk Enterprise on Windows to practice investigating Microsoft 365 sign-ins. I started with a CSV, then used a [PowerShell simulator](SOC-SignIn-Simulator.ps1) to send synthetic sign-ins to Splunk. Each run has its own session ID, so I can pull up one case at a time. All users, IPs, and devices in this lab are synthetic.

- [MFA sign-in investigation](incident-mfa-signin.md): the sign-in timeline and why I looked at Jamie before Avery

## The search

I wanted to catch a successful sign-in after at least two MFA denials in 60 seconds. I grouped the events by session, user, IP, and app so unrelated attempts wouldn't count together. Unknown devices sort to the top.

The search is saved on its own in [`detections/mfa-approval-after-denials.spl`](detections/mfa-approval-after-denials.spl).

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

> **Screenshot pending:** the manual search results in Splunk.

## What I verified in Splunk

- Over the first two simulator runs (`67c2308b8e49` and `fa3b8257841c`), the manual search returned four matches. Riley Jones and Quinn Brooks were on unknown devices. Charlie Diaz was on a known lab device. Each match had two MFA denials before the approval.
- The scheduled alert fired at 4:44 p.m. ET on December 11 for run `d35831ef418b` and flagged Jamie Lee and Avery Chen. It did not fire again at 4:45 p.m.

## Validation against the simulator's answer key (pending)

The simulator writes an answer key for every run that labels each scenario. I haven't published a scored comparison against those labels yet. When I do, the sample data and results will go in this repo. Until then, the only results I'm claiming are the Splunk ones above.

What I already know the current setup can't show:

- **The two-denial threshold.** The simulator has no scenario with exactly one denial before an approval, so I can't tell yet whether one denial would be enough.
- **Attackers who change IPs or apps.** The search groups by source IP and application, so denials from one IP and an approval from another wouldn't add up. The simulator never does this.
- **Repeat IPs across runs.** The simulator assigns IPs by scenario position, so the same address can show up for different users in different runs. That is how the simulator works, not one attacker, so I write up each case from a single run.

## Why the alert fired twice

The first time I scheduled the search, Riley's sign-in showed up in two consecutive runs. I was searching two minutes of logs every minute, so the same approval fell in both windows. I kept the extra minute to pick up earlier denials and limited the results to approvals in the final minute.

On the retest, the 4:44 p.m. ET run flagged Jamie and Avery. There was no repeat firing at 4:45 p.m. Jamie switched to an unknown device and a different IP before the two denials and approval. Avery's IP and device stayed the same across all four SharePoint events. I'd investigate Jamie first and verify Avery's prompts with the user.

> **Screenshot pending:** the 4:44 p.m. firing with no 4:45 p.m. repeat.

## Scheduled settings

The alert runs every minute (`* * * * *`), with earliest `-3m@m` and latest `-1m@m`. I add these lines after the success filter in the scheduled search.

```spl
| addinfo
| where _time >= info_max_time - 60
```

I set the alert to trigger once when the search returns any results and used **Add to Triggered Alerts** to see each firing in Splunk.

> **Screenshot pending:** the schedule, time range, and trigger settings.

## Other cases I checked

Robin's sign-in from an unknown device stood out because it happened before the two denials, so this search didn't flag it. I'd still review the denials, but they aren't the pattern this search looks for.

I also worked through a mock phishing report. I kept the reported click and the MFA activity separate because the evidence I had doesn't connect them. That write-up isn't finished, so it isn't in the repo yet.

## Repo layout

| Path | What it is |
| --- | --- |
| `SOC-SignIn-Simulator.ps1` | Writes synthetic sign-ins and an answer key for each run |
| `detections/` | The saved search |
| `incident-mfa-signin.md` | Ticket for Jamie Lee, run `d35831ef418b` |
