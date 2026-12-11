# MFA sign-in investigation

This is a simulated Microsoft 365 case from session `d35831ef418b`. The scheduled alert fired at 4:44 p.m. ET on December 11, 2026. I looked at `jamie.lee` first because the alert showed `unknown` for the device.

| Time (ET) | Source IP | Device | Sign-in | MFA |
| --- | --- | --- | --- | --- |
| 16:42:00.098 | `192.0.2.21` | `LT-211` | Success | Approved |
| 16:42:12.140 | `203.0.113.41` | Unknown | Failure | Denied |
| 16:42:15.152 | `203.0.113.41` | Unknown | Failure | Denied |
| 16:42:18.163 | `203.0.113.41` | Unknown | Success | Approved |

I searched the same session by source IP to see if `203.0.113.41` showed up for anyone else. All three events from that IP belonged to Jamie. That limits what I saw to one account in this run.

```spl
sourcetype="_json" source="*signins.jsonl" session_id="d35831ef418b" src_ip="203.0.113.41"
| sort 0 _time
| table _time application src_ip device result mfa_result user
```

I would escalate this as suspected unauthorized access. I would ask Jamie through a known contact channel whether they initiated the sign-in and approved the MFA prompt, then check Microsoft 365 audit activity after the successful sign-in if those logs were available. The simulation records the sign-in and MFA outcome. It does not establish who approved the prompt or what happened after access.


## Follow-up

Jamie’s last observed sign-in in this run was the approval at 4:42:18.163 p.m. ET. I’d keep the case open as suspected MFA fatigue while waiting for Jamie to verify the prompt.

The alert also flagged Avery Chen. I checked Avery’s four SharePoint events. The earlier success, two denials, and final approval all came from `192.0.2.22` on `LT-212`. I’d verify the prompts with Avery at lower priority.
