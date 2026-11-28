# OpenBSD drift campaign, attempt 1 (stopped)

- Started 2026-11-28 20:13 KST from the commit in drift.meta.json.
- Iterations 1-3 of 30 completed (159 trials).
- In iteration 4 (D1, mode pplan, request D1-pplan-4-130), the harness wrote the request to the
  worker over the multiplexed SSH session and never received a response. The worker in the guest
  was idle waiting for input; the local stdout and stderr pipes were empty. The runner had no
  response timeout and blocked for ~66 minutes; it was stopped by PID at 21:25 KST. The last row was written at 20:17 KST, within the same minute as a local status query to the Ollama server (unrelated process, no SSH use); no causal link was established.
- Fix (next commit): AsyncWorker.send waits at most 10 s for a response; on a timeout the trial is
  aborted before any row is written, recorded in drift.harness_faults.jsonl, and rerun (at most two
  retries per trial; a third abort stops the campaign). The analyzed corpus is the full rerun;
  this attempt is retained, not merged.
