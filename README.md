# Repo Safety Scan

Static Risk Analyzer for Untrusted GitHub Repositories

Repo Safety Scan is a cross-platform, read-only static analysis tool designed to evaluate the security risk of unknown GitHub repositories before executing any code.
It helps identify malicious or unsafe patterns such as obfuscation, suspicious imports, hidden binaries, or system-level execution attempts.

This tool is especially useful for:
	•	Cybersecurity students
	•	Malware analysts
	•	Developers reviewing unfamiliar repositories
	•	Anyone who wants a safety layer before running external code


Features:
	•	Static analysis only — files are scanned, never executed
	•	Automatic GitHub cloning into a temporary sandbox
	•	0–100 security risk scoring
	•	JSON report generation
	•	Detection of suspicious indicators, including:
	•	Obfuscated strings
	•	Dangerous imports
	•	Shell execution patterns (os.system, subprocess)
	•	Embedded binaries or executables
	•	Potential malware markers
	•	Simulation/Demo heuristic:
	•	Reduces false positives for educational or simulation repositories
	•	Automatic cleanup of temporary cloned repositories


# Installation

Clone this repository:
```bash
git clone https://github.com/<your_username>/repo-safety-scan.git
cd repo-safety-scan
```
Ensure you have Python 3 installed:

python3 --version

(No external dependencies required; only Python’s standard library is used.)

⸻

# Usage

Run a scan on any GitHub repository:

```bash
python3 repo_safety_scan.py --url <github_repo_url> --out report.json
```

Example:
```bash
python3 repo_safety_scan.py --url https://github.com/Hizkersa/ransomtest-ransomware-simulator.git --out report.json
```

Optional: assume the repository is a known simulation/demo (reduces false positives):

```bash
python3 repo_safety_scan.py --url <url> --out report.json --assume-simulation
```

Sample Output

```bash

[+] Cloning https://github...
[+] Analyzing (read-only)...
Repository scanned: /tmp/repo-scan-xyz
Files scanned: 36
Risk score: 62

Simulation notes:
 - Keywords found: ['simulation', 'educational']
 - Risk lowered from 97 to 62

[+] Report saved to report.json
[+] Temporary directory removed.
```


JSON Report Example

```bash
{
  "repo_url": "https://github.com/example/repo",
  "risk_score": 62,
  "files_scanned": 36,
  "detections": {
    "obfuscated_strings": 9,
    "binary_present": 14,
    "dangerous_import": 0,
    "shell_execution": 0
  },
  "simulation_notes": {
    "trusted_simulation": true,
    "keywords": ["simulation", "educational"]
  }
}
```

# Contributing

Contributions, pull requests, and feature ideas are welcome.
If you find a false positive or want to propose new detection heuristics, feel free to open an issue.

# License

MIT License.