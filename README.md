# Splunk SOC Home Lab

I set up Splunk Enterprise on Windows to practice investigating Microsoft 365 sign-ins. I started with a CSV, then used a [PowerShell simulator](SOC-SignIn-Simulator.ps1) to send synthetic sign-ins to Splunk. Each run has its own session ID, so I can pull up one case at a time.

[Read the MFA investigation](incident-mfa-signin.md) for the sign-in timeline and why I looked at Jamie before Avery.

## The search

I wanted to catch a successful sign-in after at least two MFA denials in 60 seconds. I grouped the events by session, user, IP, and app so unrelated attempts wouldn't count together.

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

## Why the alert fired twice

The first time I scheduled the search, Riley's sign-in showed up in two consecutive runs. I was searching two minutes of logs every minute, so the same approval fell in both windows. I kept the extra minute to pick up earlier denials and limited the results to approvals in the final minute.

On the retest, the 4:44 p.m. ET run flagged Jamie and Avery. There was no repeat firing at 4:45 p.m. Jamie switched to an unknown device and a different IP before the two denials and approval. Avery's IP and device stayed the same across all four SharePoint events. I'd investigate Jamie first and verify Avery's prompts with the user.

## Scheduled settings

The alert runs every minute (`* * * * *`), with earliest `-3m@m` and latest `-1m@m`. I add these lines after the success filter in the scheduled search.

```spl
| addinfo
| where _time >= info_max_time - 60
```

I set the alert to trigger once when the search returns any results and used **Add to Triggered Alerts** to see each firing in Splunk.

## Other cases I checked

The manual search returned four matches across two earlier runs. Robin's sign-in from an unknown device stood out because it happened before the two denials, so this search didn't flag it. I also worked through a mock phishing report and recorded the reported click and suspicious sign-in in a ticket. I left the connection between them open because I couldn't verify it from the evidence I had.
