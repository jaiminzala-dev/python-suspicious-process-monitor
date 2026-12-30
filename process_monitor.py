"""
Suspicious Process Monitor (read-only educational demo)

Lists running processes and highlights a few simple indicators for manual review.
It does not stop, kill, modify, or block processes.
"""

import argparse
from datetime import datetime
import psutil

# These are broad review hints, NOT proof that a process is malicious.
REVIEW_NAME_HINTS = (
    "keylog", "mimikatz", "cryptominer", "nc.exe", "netcat",
    "psexec", "powershell_ise"
)


def inspect_process(proc):
    """Collect safe-to-display process details; tolerate access restrictions."""
    info = {
        "pid": proc.pid,
        "name": "Unknown",
        "username": "Unavailable",
        "memory_mb": 0.0,
        "cpu_percent": 0.0,
        "path": "Unavailable",
        "notes": [],
    }

    try:
        details = proc.as_dict(
            attrs=["name", "username", "memory_info", "cpu_percent", "exe"],
            ad_value=None,
        )
        info["name"] = details.get("name") or "Unknown"
        info["username"] = details.get("username") or "Unavailable"
        memory = details.get("memory_info")
        if memory:
            info["memory_mb"] = memory.rss / (1024 * 1024)
        info["cpu_percent"] = details.get("cpu_percent") or 0.0
        info["path"] = details.get("exe") or "Unavailable"
    except (psutil.NoSuchProcess, psutil.ZombieProcess):
        return None
    except psutil.AccessDenied:
        info["notes"].append("Some details restricted by OS permissions")

    name_lower = info["name"].lower()
    path_lower = info["path"].lower()

    if any(hint in name_lower for hint in REVIEW_NAME_HINTS):
        info["notes"].append("Name matches a review keyword")
    if info["path"] == "Unavailable":
        info["notes"].append("Executable path unavailable")

    # A process with a review note is only a lead for further investigation.
    return info


def main():
    parser = argparse.ArgumentParser(
        description="Read-only process inventory with simple review hints."
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Show all processes (default: show processes with review hints).",
    )
    args = parser.parse_args()

    print("=" * 78)
    print("             BEGINNER SUSPICIOUS PROCESS MONITOR")
    print("=" * 78)
    print("Started:", datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z"))
    print("Mode: READ-ONLY. No processes will be stopped or changed.\n")

    results = []
    for proc in psutil.process_iter():
        item = inspect_process(proc)
        if item is not None:
            results.append(item)

    results.sort(key=lambda item: item["name"].lower())

    if not args.all:
        results = [item for item in results if item["notes"]]

    if not results:
        print("No processes matched the simple review hints.")
        print("This does NOT prove the device is free of threats.")
        return

    for item in results:
        status = "REVIEW" if item["notes"] else "INFO"
        print(f"[{status}] {item['name']} (PID: {item['pid']})")
        print(f"  User: {item['username']}")
        print(f"  CPU: {item['cpu_percent']:.1f}% | Memory: {item['memory_mb']:.1f} MB")
        print(f"  Path: {item['path']}")
        for note in item["notes"]:
            print(f"  Note: {note}")
        print()

    print("-" * 78)
    print("Review hints are heuristic only. Verify process details before taking action.")
    print("Tip: Run with --all to display the full process inventory.")


if __name__ == "__main__":
    main()
