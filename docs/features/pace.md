# Pace: fast to low-and-slow

Some intruders are patient: they leave minutes or hours between probes, so that no detection
window ever fills up. Choose how fast a run moves with `pace:` in `scope.yaml`, `--pace` on
`pta run` and `./dolos start`, the pace question in `./dolos init`, or the pace choice in the
dashboard:

| Pace | Pauses between steps | nmap | Longest run | What it is for |
|---|---|---|---|---|
| `fast` | a quarter of normal | the environment's ceiling | 12 hours | a quick check |
| `normal` (default) | seconds, now and then longer | the environment's ceiling | 12 hours | an agent at work |
| `slow` | ten times normal: tens of seconds to minutes | at most `-T2`; web wordlist scans at 5 requests a second | 12 hours | a cautious intruder |
| `crawl` | 200 times normal: 40 seconds to about 3 minutes while scanning, up to most of an hour in the follow-ups | `-T2`, 120 seconds between probes and between web or Kerberos requests, at most 100 ports a scan | 12 hours | low and slow |

- **The cage enforces it, not the planner.** The pace sets the nmap timing ceiling, the delay
  between probes (`--scan-delay 120s`, a fixed flag) and the port cap on every scan, like the
  timing ceiling. A planner cannot set the delay itself, and a crawl refuses a port list longer
  than the cap. Actions with a fixed rate in their command line follow the pace too: nmap's
  fixed `-T3` drops to `-T2` and gets the delay, the web wordlist scan (ffuf) slows from 50
  requests a second, and Kerberos user enumeration waits between names. The audit log records
  the pace in `run_start` and every value it changed (`capped`).
- **The local model gets the pauses too.** At `normal` and `fast`, the model's own thinking
  is the pause between steps. At `slow` and `crawl`, Dolos waits out the rest of the pace's
  pause after the model has chosen.
- **A crawl takes hours.** One 100-port scan at 120 seconds a probe takes over three hours, so
  at `slow` and `crawl` one action may run up to one or four hours. No action outlives the scan
  window or the run: a tool that is still running when either ends is stopped. Give a crawl a
  scan window long enough to finish, and `max_duration_s` up to 12 hours (`./dolos init`
  proposes at least 4 hours for `slow` and 12 for `crawl`).
- **The pace does not limit the run time.** Every pace may run up to 12 hours, so a big
  network can take its time at `normal` too. See
  [Big networks](../getting-started.md#big-networks).
- **One run is enough to learn where your rules go blind.** `pta evaluate` works out, per rule, at
  which pace it stops firing, and puts that next to the pace this run actually had:
  [At what pace the rules go blind](detections.md#at-what-pace-the-rules-go-blind).
