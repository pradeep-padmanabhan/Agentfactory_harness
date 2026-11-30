# Repeat runs excluded for host standby (Windows System event log evidence)

Times IST (UTC+5:30). Event IDs: 42 entering sleep, 107 resumed from sleep, 506/507 Modern
Standby enter/exit, Kernel-General 1 system time corrected after resume.

| Run | Ran (UTC) | Standby (IST) | Effect |
|---|---|---|---|
| run2 | 16:10:17 – 17:49:46 (99 min instead of ~16) | 21:42:16 Modern Standby (506) → 21:57:40 exit (507); 21:57:43 sleep (42) → 21:57:48 resume (107); time corrected 16:27:48Z → 17:36:33Z (69 min) at 23:06:33; 23:06:34 standby 506/507 | 2 failed (tests 4 and 5, `confirmed_success[langgraph]`, `confirmed_failure[local]`), both spanning the standby gaps |
| run7 | started 18:57:52, never finished | 00:30:03 sleep (42), 00:30:12 resume (107); time corrected at 13:18:08 (machine down ~12.8 h); Docker Desktop not running after resume | interrupted; no result |

Neither is counted as a valid run. Their pytest output and logs are kept here unchanged
(credential values redacted where present).
