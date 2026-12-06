# Historical receipt method trial R5

R5 replays a real historical fix in the public Agent Dispatch source: pre-fix `2f2255ed98bbab5822d4b5b58eee862bbecd59f2` and fixed `b50e3247bc2c6030b26d91c262b5962c51d37242`. The experiment fetches that exact public commit shallowly, verifies the parent and Git blob identities, and materializes eight allowlisted files in isolated temporary directories. Production source is unchanged.

Arms: pre-fix source+pre-fix tests; pre-fix source+post-fix tests; post-fix source+post-fix tests. The oracle uses the same pre-fix fixture builder for both implementations and passes a trusted native timestamp separately from any worker receipt. Positive current-time and delayed-native cases and negative malformed/before-issued/expired and conflicting-time cases are compared with typed denials distinguished from unhandled errors. Counts, elapsed time, SHA and native run identity are retained in log receipts.

Post-fix tests were authored with the fix, so this is not independently blinded test development. The synthetic time witness is not evidence that a real provider run occurred. No secrets, paid resources, package installation, private data, native execution dispatch or model calls. Two standard public Ubuntu runners, at most two jobs and a five-minute limit. Source retrieval is the sole network dependency.

Replay: `python3 experiments/method_trials_r5/run.py`.
