# Phishing case (simulated)

**Status: simulated.** I wrote this case from a scenario, not from a recorded run. There is no confirmed username, timestamp, original email, or simulator run behind it. The email below is a mock I wrote for practice, and the organization, domains, and links are made up. I refer to the user as "the reporting user" on purpose instead of borrowing a name from the MFA runs.

## The report

The reporting user forwarded a message that looked like it came from the help desk. They said they clicked the link but closed the page without entering any credentials. Later, the same user had MFA denials.

## The email (mock)

```
From:     "IT Service Desk" <servicedesk@ridgeview-helpdesk.example>
Reply-To: support-desk@mailbox-relay.example
To:       [reporting user]
Subject:  Action required: re-register MFA before 5:00 PM today

Hello,

As part of our security upgrade, all staff must re-register their
multi-factor authentication today. Accounts that are not re-registered
by 5:00 PM will be locked and will need a manager's approval to restore.

Re-register here: hxxps://ridgeview-helpdesk[.]example/mfa/verify

You may receive several approval prompts while your device re-syncs.
Approve the prompt to complete registration.

Thank you,
IT Service Desk
```

The link is defanged (`hxxps`, `[.]`) so it can't be clicked by accident.

What makes it suspicious:

- **Look-alike sender.** The help desk domain is a look-alike, not the organization's own, and replies go to a different domain.
- **Pressure.** A same-day deadline with a lockout threat.
- **MFA priming.** It tells the user to expect several prompts and approve them. That fits the denial-then-approval pattern the MFA search looks for.

## What the evidence supports

| Question | What I have | What it supports |
| --- | --- | --- |
| Was a phishing email delivered? | The user's report and the forwarded message (mock) | A lure was delivered to this user |
| Did the user click? | The user's statement | A reported click, not confirmed by proxy or URL-click logs |
| Were credentials entered? | The user says no | Unverified. Nothing confirms or rules it out |
| Did MFA denials happen? | The user had MFA denials later (scenario) | Not matched to a run, user, or time in my Splunk data |
| Are the click and the denials related? | No shared timestamp, IP, or session | **Not established.** I treat them as two separate findings |

## Keeping the two findings separate

The click and the MFA denials could be connected, but nothing I have ties them together. I'd link them only with evidence like:

- Proxy or URL-click logs showing when the user reached the phishing page, and whether they submitted a form to it.
- Sign-in logs for this user after the click time, with a source IP or device that matches activity around the phishing site.
- A known IP or infrastructure overlap between the phishing domain and the IP behind the MFA prompts.

Until then, the ticket records one phishing report with a reported click, and one MFA denial finding for the same user.

## Decision and escalation

### What the MFA denials tell me

In a normal password-then-MFA setup, the MFA prompt only shows up after the correct password has been entered. So if this user got MFA prompts they denied, someone else had their valid password. The denials don't mean the account is safe. They mean the password is already out and MFA was the only thing that stopped the login.

That puts the user's statement ("I closed the page without entering anything") at odds with the evidence. It doesn't automatically mean they're lying. The password could have leaked some other way, like reuse on another site or an old breach. But either way, the password is compromised, and I'd treat it that way. To figure out where it came from, I'd check:

- Proxy or web logs for a POST (a form submission) from the user's machine to the phishing URL. That would show the password was typed into the phish.
- Sign-in logs for the source IP, device, and time of the denied prompts, and whether they line up with the click time.

### Severity

The denials raise the severity, they don't lower it. Nobody got in and I didn't see any data accessed, but:

- The password is confirmed compromised.
- The attacker is actively trying to log in right now.
- MFA is the only barrier left.
- The email literally tells the user to expect several prompts and approve them. That's MFA fatigue, and it's the same denials-then-approval pattern my search caught on other accounts in the MFA runs. One tired or confused tap and they're in.

**CIA impact (so far):**

- **Confidentiality:** the password is exposed. No account access observed.
- **Integrity:** nothing changed that I saw.
- **Availability:** no impact.

### Decision

I'd escalate this. It's not a "watch and wait" case because the attacker already has the one thing they need besides an MFA approval. While escalating, I'd request (or recommend to whoever owns identity and email, depending on who has the authority):

1. **Reset the user's password** and **revoke all active sessions and tokens**, so anything the attacker already has stops working.
2. **Block the sender domain and the phishing URL** at the email gateway and web proxy. Blocking one IP isn't enough, since phishing infrastructure moves around and the domain is what's in the lure.
3. **Purge the email from every inbox** it landed in, not just this user's, in case it was a wider campaign.
4. **Check the other recipients** for clicks and form submissions to the phishing URL, and for MFA prompts on their accounts. Anyone with a submission or prompts gets the same reset and session revoke.

### What I'd tell the user (and everyone else)

- **The user:** no blame. They reported it, which is exactly what we want. I'd tell them we're resetting their password and signing them out everywhere, and that if they get another MFA prompt they didn't start, they should deny it and report it right away.
- **Other recipients:** if you got this email, report it (don't just delete it), so we know who received it.
- **Everyone:** a reminder that IT will never ask for your password or tell you to approve MFA prompts by email. If something looks like it's from IT, verify through the help desk's known phone number or portal, not the link in the email.
- A short phishing awareness refresher using this email as the example: look-alike sender, reply-to on a different domain, fake deadline, and "approve the prompts."

## Next steps if this were real

1. Pull proxy logs for the user around the reported click time and look for a POST to `ridgeview-helpdesk[.]example`.
2. Pull sign-in logs for the user from the click onward: source IP, device, location, and every MFA result.
3. Confirm the password reset and session revocation actually happened, then watch the account for new MFA prompts or sign-ins from the same IPs for the next few days.
4. Search mail logs for every recipient of the message (same sender, subject, or URL) and confirm the purge worked.
5. Check other recipients' proxy and sign-in logs the same way as steps 1 and 2.
6. Add the domain, URL, and any attacker IPs to the blocklist and to a watchlist search in Splunk.
7. If the proxy logs show a submission, update the ticket: the click and the MFA denials become one incident instead of two separate findings. If they don't, the password leaked somewhere else, and I'd ask the user if they reuse it anywhere.
8. Close out with a short write-up of what happened, what was done, and anything the detection missed.
