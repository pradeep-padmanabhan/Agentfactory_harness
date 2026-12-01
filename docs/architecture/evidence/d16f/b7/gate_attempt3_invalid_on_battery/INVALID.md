# Gate attempt 3 (2026-12-01 10:19-11:55 UTC): INVALID, host on battery (CPU throttled)

- Every stage passed until control-plane:
  - runtime-core 1615; rag-engine 65; agent-harness 735 (3 skipped);
  - model-gateway 109; providers-local 108; providers-aws 735 (42 skipped);
  - langgraph-adapter 42;
  - runtime 399 (1 skipped); decision-authority 312.
- control-plane: 361 passed, 1 skipped, 1 failed.
  `test_decision_authority_routing.py::test_after_the_contract_an_outage_fails_closed_and_recovery_resumes[local]`
  restarts the Decision Authority subprocess and allows 30 s for its port to open
  (`tests/da_support.py`). The restart did not open the port within 30 s ("decision authority
  did not start").

## Why this is environmental

- Windows System log: `Kernel-Power 105 Power source change` at **16:51:12 IST (11:21 UTC)**, 7
  minutes before the failed test (temp files 16:58-16:59 IST). After the run the battery was
  discharging (Win32_Battery status 1, 50%). The power plan is Balanced, which throttles on
  battery. Further power-source changes the same day: 13:41, 13:55, 14:29, 14:57, 15:35 IST.
- Stage durations show the slowdown with the SAME code:

  | Stage | Attempt 1 | Attempt 2 | Attempt 3 |
  |---|---|---|---|
  | decision-authority | 172 s | 145 s | **518 s** |
  | control-plane | (Docker stopped) | 1331 s | **2194 s** |

- The same test, in isolation afterwards: 5 of 5 passed. Each call took 15.5-20.3 s and
  includes TWO authority starts, so one start is roughly 6-9 s at normal speed. At the
  measured ~3.5x slowdown that approaches the 30 s limit.
- B7 adds one call to the authority's start-up, `install_log_redaction()`: a record-factory
  installation, constant time. The authority ran at normal speed with B7 in attempts 1 and 2.
- In the same window: a Defender security-intelligence update (17:00:33-17:01:41 IST) and 611
  `nhi` driver low-power transitions.
- The test was not modified. Rerun on mains power.
