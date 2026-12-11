# Splunk SOC Home Lab

I'm using Splunk Enterprise on Windows to practice investigating Microsoft 365 sign-ins. I started with a small CSV and looked at each account by hand. Once I had a feel for the logs, I set up a PowerShell simulator so I could run a new case without already knowing which account to look at.

The simulator writes fake sign-ins to a JSON file that Splunk watches. Each run gets a session ID, so I can search one run at a time or test the same search across several runs. The answer key stays in a separate file until I've made my own call.

## The MFA search

I wanted to find cases where a sign-in succeeded after two or more MFA denials in the previous 60 seconds. I grouped the events by session, account, IP, and app so the search wouldn't count unrelated attempts together.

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

## What happened when I tested it


\- The search returned four matches across two runs. In one run, Quinn and Jamie both had two denials followed by a success. I put Quinn first because Splunk showed an unknown device and a different IP from the earlier sign-in. Jamie's IP and device stayed the same, so I'd start by asking Jamie if they initiated the sign-in.

\- Robin's timeline also stood out. A sign-in from an unknown device succeeded before the two denials. I'd still investigate it, but it didn't match this rule because the events happened in the opposite order.

\- My first scheduled test reported the same Riley Jones sign-in in two consecutive runs. I kept the overlapping search window for denial context and added a filter to report successes only from the final minute. On the retest, the 4:44 p.m. ET run returned two matches, Jamie Lee and Avery Chen, in session `d35831ef418b`. There was no repeat firing at 4:45 p.m.

I also worked through a mock phishing report. The email claimed to be from IT, but the sender domain didn't match the help desk. I documented the reported click and the suspicious sign-in in my ticket. I left the connection between them open because I couldn't verify it from the evidence I had.


## Scheduled alert settings

I run the search every minute (`* * * * *`) with earliest `-3m@m` and latest `-1m@m`. For the scheduled version, I add these two lines after the success filter. The first minute of the search provides context. Only successes in the second minute can become results.

```spl
| addinfo
| where _time >= info_max_time - 60
```

I set the alert to trigger once when the search returns at least one result. The **Add to Triggered Alerts** action puts each firing in Splunk’s alert history.
