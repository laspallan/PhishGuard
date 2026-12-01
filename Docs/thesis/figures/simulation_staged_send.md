# Staged simulation send — evidence (2026-11-30)

Staged "send to a few first" check of the PhishGuard simulation pipeline.
Launched only to two known-good test inboxes registered as consenting test
participants; none of the 37 enrolled participants (P001–P037) were contacted.

- Campaign: **Staged-test** (template `library-expiry`, fictional org "Kestrelmoor Institute")
- Sending profile: `round1-sender` (smtp.gmail.com:587, from laspallan@gmail.com)
- Recipients (test participants): TEST-SELF `laspallan@gmail.com`, TEST-LT `ltmega13@gmail.com`

GoPhish timeline:

| time (UTC) | event | recipient |
|---|---|---|
| 15:24:09 | Campaign Created | — |
| 15:24:13 | Email Sent | laspallan@gmail.com |
| 15:24:14 | Email Sent | ltmega13@gmail.com |

PhishGuard event sync: `{"saved":2,"already_saved":0,"unknown_address":0,"withdrawn":0}`

Both messages delivered to the external Gmail inboxes; the full detect–simulate
pipeline (ethics gate → consent check → GoPhish group build → send → event sync)
ran end to end. Round 1 to the 37 participants remains a draft and was not launched.
