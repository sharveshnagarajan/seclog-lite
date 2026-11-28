# SecLog Lite

An offline, dependency-free Python prototype for detecting repeated SSH authentication failures in authorized Linux logs.

## Quick start
Python 3.10 or newer is required. From the project directory:

```sh
python3 -m seclog_lite.cli sample.log
python3 -m seclog_lite.cli sample.log --format json
python3 -m unittest discover -s tests -v
```
Optional installation: `python3 -m pip install .` then `seclog sample.log`.

## Detection
By default, five failures from the same IP within 300 seconds generate a medium alert. A subsequent successful login within that window generates a high alert. T1110 is a heuristic mapping, not proof of compromise. Adjust `--threshold` and `--window` as needed. CSV and JSON output are supported.

## Limitations
Supports traditional English syslog timestamps and OpenSSH authentication messages only. Use `--year` for historical logs; files spanning multiple years are not supported. Logs are sorted in memory. Not a production SIEM. Alerts may be false positives. Only analyze logs you are authorized to access; reports may contain personal information. No network requests are made.

## Roadmap
ISO timestamps, streaming analysis, more log formats, packaging and community feedback. License to be selected by the maintainer before public release.
