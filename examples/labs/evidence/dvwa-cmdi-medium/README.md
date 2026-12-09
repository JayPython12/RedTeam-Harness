# DVWA command-injection timing (medium)

At medium, the canary marker path is unreliable because some separators are
filtered. The timing fallback still confirms execution:

```
baseline 3.1 s  ->  `; sleep 5` 10.7 s  (delta 7.6 s)
```

Set `DVWA_COOKIE` to a `PHPSESSID` plus `security=medium`, then run
`reproduce.sh`. The values in `observed-timing.txt` are the local lab capture.
