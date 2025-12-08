# Repo Safety Scan – AI‑Enhanced Repository Risk Analyzer

Repo Safety Scan is a Python-based security tool designed to evaluate the safety of GitHub repositories before they are executed locally. It performs static analysis, risk scoring, malicious pattern detection, and integrates Artificial Intelligence (Gemini API or any LLM API) to reduce false positives and generate structured security reports.

This project was created to help developers, students, and security analysts safely review unknown or potentially dangerous repositories without executing the code.

## Features

### Static Analysis
- Scans files for:
  - dangerous imports
  - obfuscated strings
  - shell execution functions
  - embedded binaries
  - suspicious patterns
  - possible secrets
  - network calls
- Calculates a numerical risk score from 0 to 100.

### AI-Assisted Validation
The integrated LLM evaluates:
- whether flagged indicators are truly dangerous  
- whether findings are false positives  
- risk relevance for zero-day–like behaviors  
- unusual or unsafe repository structures  
- files that may evade traditional heuristics  

The AI also generates a structured summary with:
- main risks  
- recommended actions  
- likelihood of exploitability  
- classification of the repository (safe / unsafe / simulator / dual-use)  

### Safe-by-Design Architecture
- Files are analyzed strictly in **read-only mode**  
- No execution of cloned code  
- All analysis happens inside an isolated temporary directory  

### Simulation/Demo Detection
Automatically detects keywords such as:
- simulator
- educational
- demo
- example
to reduce false positives for training repositories.

## Requirements

- Python 3.10+
- `requests`
- `pathlib`
- `argparse`
- `google-generativeai` or compatible LLM client

Install dependencies:

```bash
pip install -r requirements.txt
```

 Make sure to set your Gemini API key:
 ```bash
 export GEMINI_API_KEY="your_key_here"
 ```

## Usage

Analyze a repository by URL
```bash
python3 repo_safety_scan.py --url https://github.com/user/repository --out report.json
```

Force AI simulation recognition:

```bash
python3 repo_safety_scan.py --url <repo> --out report.json --assume-simulation
```

## Output

```bash
[+] Cloning repository...
[+] Running AI-assisted static analysis (read-only)...
Repository analyzed: AI_ANALYZED_REPO
Files scanned: 142
Risk score: 28
AI Summary:
 - Low-risk educational repository
 - No active exploitation code detected
 - Minor obfuscation patterns considered safe

Report saved to report.json
```

## License

MIT License.
This project is intended for educational and defensive security 