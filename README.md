# Splunk SOC Home Lab

I built this lab to practice investigating suspicious Microsoft 365 sign-ins and deciding what I would escalate as a SOC analyst. It runs locally on Windows with Splunk Enterprise and uses fictional accounts and events.

## How it works

A PowerShell simulator writes timestamped JSON sign-in events. Splunk continuously monitors the file. Each run gets its own session ID, and the simulator keeps the answer key outside the monitored feed. I use SPL to review timelines and triage results.

## Detection

The rule flags an MFA-approved sign-in if at least two MFA denials occurred in the previous 60 seconds for the same lab session, user, source IP, and application. A missing device identifier raises the review priority. I would still verify the activity with the user and look for follow-on activity before making a compromise assessment.

```spl
sourcetype="_json" source="*signins.jsonl" session_id=*
| sort 0 _time
| eval denied=if(mfa_result="denied", 1, 0)
| streamstats time_window=60s sum(denied) AS recent_denials BY session_id user src_ip application
| where result="success" AND mfa_result="approved" AND recent_denials>=2
| eval triage_priority=if(device="unknown", "Investigate first", "Verify activity")
| table _time session_id user application src_ip device recent_denials triage_priority
```

## What I verified

- The file monitor picked up new events automatically when I started a second simulator run.
- The search returned four matches across two completed runs. Each run returned one match with an unknown device and one that needed verification on a familiar device.
- I scheduled the detection to run every minute. Splunk recorded two fired runs after a fresh simulation on December 11, 2026. I still need to compare the result rows from those runs.
- In a separate phishing exercise, I documented a suspicious sender domain and kept the link between the email and the sign-in open because the evidence did not establish it.

## Limits

The same-IP and same-application grouping can miss attempts that change either field. An unknown device is a clue, and the underlying sign-in still needs investigation. The thresholds and timing are lab settings.
