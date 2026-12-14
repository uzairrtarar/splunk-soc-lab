# MFA sign-in investigation

This is a simulated Microsoft 365 case from run `d35831ef418b`. The scheduled alert fired at 4:44 p.m. ET on December 11, 2026 and flagged two users, Jamie Lee and Avery Chen. I started with `jamie.lee` because the device showed up as `unknown`.

## Jamie's sign-ins

| Time (ET) | Source IP | Device | Sign-in | MFA |
| --- | --- | --- | --- | --- |
| 16:42:00.098 | `192.0.2.21` | `LT-211` | Success | Approved |
| 16:42:12.140 | `203.0.113.41` | Unknown | Failure | Denied |
| 16:42:15.152 | `203.0.113.41` | Unknown | Failure | Denied |
| 16:42:18.163 | `203.0.113.41` | Unknown | Success | Approved |

Jamie signed in normally from `LT-211`. Twelve seconds later the sign-ins switched to a new IP and an unknown device, got denied twice, and then got approved. That's what made me treat it as possible MFA fatigue.

I wanted to know if `203.0.113.41` touched anyone else in the same run, so I searched by that IP:

```spl
sourcetype="_json" source="*signins.jsonl" session_id="d35831ef418b" src_ip="203.0.113.41"
| sort 0 _time
| table _time application src_ip device result mfa_result user
```

All three events from that IP were Jamie's, so in this run it only hit one account.

## What I'd do

I'd escalate this as suspected unauthorized access and keep the case open. I'd reach Jamie through a contact method we already have on file and ask if they started that sign-in and approved the prompt. If Microsoft 365 audit logs were available, I'd check what the account did after 4:42:18 p.m., since that was the last sign-in I saw for Jamie in this run.

The lab data only shows the sign-ins and MFA results. It can't tell me who actually tapped approve or what happened after they got in.

## Avery

I also checked Avery's four SharePoint events. The earlier success, both denials, and the approval all came from `192.0.2.22` on `LT-212`, the same IP and device every time. I'd still ask Avery about the prompts, but it's lower priority than Jamie.
