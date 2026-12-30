# Suspicious Process Monitor

A beginner-friendly, read-only Python tool that lists running processes and highlights a few simple indicators for manual review.

## Features

- Lists process names and process IDs (PIDs).
- Displays available username, CPU, memory, and executable path details.
- Highlights a small set of process-name keywords for review.
- Handles processes that disappear or restrict access while scanning.
- Does not terminate, modify, or block processes.

## Requirements

- Python 3.8 or later
- `psutil` library

Install the dependency:

```bash
python -m pip install psutil
```

## Run

Show only processes that match the simple review hints:

```bash
python process_monitor.py
```

Show the full process inventory:

```bash
python process_monitor.py --all
```

On some systems, use `python3` instead of `python`.

## Important safety and accuracy notes

- This is an educational process-inventory tool, not an antivirus or endpoint detection and response (EDR) product.
- A process name matching a keyword is not proof of malicious activity. Legitimate software can use similar names, and malware can use ordinary-looking names.
- An unavailable executable path or restricted process details are not, by themselves, evidence of an attack.
- The tool does not inspect process memory, scan files, or make automated remediation decisions.
- Use it only on devices you own or are authorized to inspect. Avoid running with elevated privileges unless you understand why they are needed.
- Do not kill a process based only on this tool's output. Verify its publisher, location, purpose, and security context first.

## Learning outcomes

This project introduces Python functions, command-line arguments, exception handling, process enumeration, and basic defensive endpoint monitoring.

## License

MIT License. See [LICENSE](LICENSE).
