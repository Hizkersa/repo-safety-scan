#!/usr/bin/env python3
"""
repo_safety_scan_v2.py
Mejora sobre repo_safety_scan.py: reducción de falsos positivos para repos 'simulator/demo/educational'.
No ejecuta código. Produce un informe JSON y resumen legible.

Uso:
    python3 repo_safety_scan_v2.py --url https://github.com/... --out report.json
    python3 repo_safety_scan_v2.py --path /ruta/local --out report.json
Opciones nuevas:
    --assume-simulation   : baja sensibilidad (útil si ya sabes que es demo)
"""
import argparse
import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import List, Dict, Any, Tuple

# ---------------------------
# Heurísticas y patrones
# ---------------------------

SECRET_PATTERNS = {
    "aws_access_key_id": re.compile(r"AKIA[0-9A-Z]{16}"),
    "private_key_pem": re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"),
    "ssh_rsa_private": re.compile(r"-----BEGIN OPENSSH PRIVATE KEY-----"),
    "google_api_key": re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
    "jwt_secret": re.compile(r"(?i)secret\s*[:=]\s*['\"][A-Za-z0-9\-\_]{8,}['\"]"),
    "url_with_basic_auth": re.compile(r"https?://[^/]+:[^@]+@"),
    "possible_password": re.compile(r"(?i)(password|passwd|pwd)\s*[:=]\s*['\"].{4,}['\"]"),
}

DANGEROUS_WORDS = [
    "exec(", "eval(", "compile(", "os.system(", "subprocess.Popen", "subprocess.call",
    "subprocess.run", "pty.spawn", "socket.socket", "urllib.request.urlopen",
    "requests.get(", "requests.post(", "paramiko", "pexpect", "ftplib", "smtplib",
    "telnetlib", "base64.b64decode(", "marshal.loads(", "pickle.loads(", "eval(compile",
    "exec(compile", "ctypes", "windll", "CreateProcess", "rm -rf", "chmod 777",
]

ANALYZE_EXT = {".py", ".sh", ".ps1", ".yml", ".yaml", ".json", ".env", ".txt", ".md"}

WEIGHTS = {
    "dangerous_keyword": 3,
    "secret": 6,
    "suspicious_import": 2,
    "shell_execution": 4,
    "obfuscated_string": 3,
    "binary_present": 5,
    "setup_entrypoint": 5,
    "requirements_suspicious": 3,
    "network_access": 3,
}

SUSPICIOUS_LIBS = {"paramiko", "pexpect", "pwntools", "pwn", "impacket", "scapy", "ftplib", "telnetlib"}

OBFUSCATION_PATTERNS = [
    re.compile(r"(?:[A-Za-z0-9+/]{40,}={0,2})"),
    re.compile(r"(?:0x[0-9a-fA-F]{40,})"),
]

SIMULATOR_KEYWORDS = [
    "simulator", "simulation", "demo", "demo project", "for testing", "educational",
    "harmless", "harmless demo", "example", "test only", "toy", "sample", "ransomware simulator",
    "simulated ransomware", "encrypt then decrypt", "encrypts and then decrypts", "this is a simulation"
]

ASSET_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".md", ".txt", ".csv", ".json", ".yml", ".yaml"}

# ---------------------------
# Utilities
# ---------------------------

def run_cmd(cmd: List[str], cwd: str = None, timeout: int = 30) -> Tuple[int, str, str]:
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=cwd)
    out, err = proc.communicate(timeout=timeout)
    return proc.returncode, out.decode(errors="ignore"), err.decode(errors="ignore")

def clone_repo(url: str, dst: str) -> None:
    if shutil.which("git") is None:
        raise RuntimeError("git no está disponible en PATH. Instala git o pasa un --path local.")
    code, out, err = run_cmd(["git", "clone", "--depth", "1", url, dst], timeout=120)
    if code != 0:
        raise RuntimeError(f"git clone falló: {err.strip() or out.strip()}")

def list_files(root: str) -> List[str]:
    files = []
    for dirpath, _, filenames in os.walk(root):
        if os.path.basename(dirpath) == ".git" or "/.git/" in dirpath.replace("\\", "/"):
            continue
        for f in filenames:
            p = os.path.join(dirpath, f)
            ext = Path(f).suffix.lower()
            if ext in ANALYZE_EXT or f.lower() in ("requirements.txt", "setup.py", ".safety.json", "readme.md", "readme"):
                files.append(p)
            else:
                try:
                    if os.path.getsize(p) < 10 * 1024 * 1024:
                        files.append(p)
                except OSError:
                    pass
    return files

def read_text_safe(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            return fh.read()
    except Exception:
        return ""

# ---------------------------
# Scanners
# ---------------------------

def scan_text_file(path: str) -> Dict[str, Any]:
    findings = []
    text = read_text_safe(path)
    if text == "" and os.path.getsize(path) == 0:
        return {"path": path, "findings": [], "size": 0}

    # secrets
    for name, pat in SECRET_PATTERNS.items():
        for m in pat.finditer(text):
            snippet = text[max(0, m.start()-40):m.end()+40].replace("\n", " ")
            findings.append({"type": "secret", "name": name, "match": m.group(0)[:200], "snippet": snippet})

    # dangerous keywords
    for kw in DANGEROUS_WORDS:
        if kw in text:
            occurrences = text.count(kw)
            findings.append({"type": "dangerous_keyword", "keyword": kw, "count": occurrences})

    # obfuscation
    for pat in OBFUSCATION_PATTERNS:
        for m in pat.finditer(text):
            findings.append({"type": "obfuscated_string", "match": m.group(0)[:200]})

    # suspicious requirements
    if os.path.basename(path).lower() == "requirements.txt":
        libs = [line.strip().split("==")[0].lower() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]
        for lib in libs:
            if lib in SUSPICIOUS_LIBS:
                findings.append({"type": "suspicious_import", "library": lib})

    # shell scripts heuristics
    if path.endswith(".sh") or path.endswith(".ps1") or os.path.basename(path).lower() == "install.sh":
        if "curl " in text and ("| bash" in text or "sh -" in text):
            findings.append({"type": "shell_execution", "detail": "curl|bash detected"})
        if "rm -rf" in text:
            findings.append({"type": "shell_execution", "detail": "rm -rf detected"})

    return {"path": path, "findings": findings, "size": len(text)}

def parse_python_ast(path: str) -> Dict[str, Any]:
    findings = []
    src = read_text_safe(path)
    if src == "":
        return {"path": path, "findings": [], "size": 0}
    try:
        tree = ast.parse(src, filename=path)
    except Exception as e:
        findings.append({"type": "parse_error", "error": str(e)})
        for kw in DANGEROUS_WORDS:
            if kw in src:
                findings.append({"type": "dangerous_keyword", "keyword": kw})
        return {"path": path, "findings": findings, "size": len(src)}

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            name = None
            if isinstance(func, ast.Name):
                name = func.id
            elif isinstance(func, ast.Attribute):
                try:
                    value = func.value
                    if isinstance(value, ast.Name):
                        name = f"{value.id}.{func.attr}"
                    else:
                        name = func.attr
                except Exception:
                    name = func.attr
            if name:
                low = name.lower()
                if any(p.lower() in low for p in ("exec", "eval", "compile")):
                    findings.append({"type": "dangerous_keyword", "keyword": name, "lineno": getattr(node, "lineno", None)})
                if "subprocess" in low or "os.system" in low:
                    findings.append({"type": "shell_execution", "keyword": name, "lineno": getattr(node, "lineno", None)})
                if "requests" in low or "urllib" in low or "socket" in low:
                    findings.append({"type": "network_access", "keyword": name, "lineno": getattr(node, "lineno", None)})

        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                libname = alias.name.split(".")[0]
                if libname in SUSPICIOUS_LIBS:
                    findings.append({"type": "suspicious_import", "library": libname, "lineno": getattr(node, "lineno", None)})

        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            if len(node.value.value) > 400:
                findings.append({"type": "large_string", "len": len(node.value.value), "lineno": getattr(node, "lineno", None)})

    return {"path": path, "findings": findings, "size": len(src)}

def detect_binaries(root: str) -> List[str]:
    bins = []
    for dirpath, _, filenames in os.walk(root):
        for f in filenames:
            p = os.path.join(dirpath, f)
            ext = Path(f).suffix.lower()
            if ext in ASSET_EXTS:
                continue
            try:
                st = os.stat(p)
                is_executable = bool(st.st_mode & 0o111)
                if is_executable and ext not in (".py", ".sh", ".ps1", ".md", ".txt"):
                    bins.append(p)
                    continue
            except Exception:
                pass
            if ext in (".exe", ".dll", ".so", ".bin"):
                bins.append(p)
    return bins

# ---------------------------
# Summarize & scoring
# ---------------------------

def summarize_findings(all_findings: List[Dict[str, Any]]) -> Tuple[Dict[str, int], List[Dict[str, Any]]]:
    summary_counts = {k: 0 for k in WEIGHTS.keys()}
    details = []
    for f in all_findings:
        if "findings" in f:
            for it in f["findings"]:
                typ = it.get("type")
                if typ in summary_counts:
                    summary_counts[typ] += 1
                details.append({"path": f["path"], **it})
        else:
            details.append({"path": f.get("path"), "info": f.get("error")})
    return summary_counts, details

def compute_score(findings_summary: Dict[str, int]) -> int:
    score = 0
    for k, v in findings_summary.items():
        weight = WEIGHTS.get(k, 1)
        score += weight * v
    return min(max(score, 0), 100)

def apply_simulation_override(repo_root: str, report: Dict[str, Any], assume_sim: bool) -> Tuple[Dict[str, Any], List[str]]:
    notes = []
    texts = []
    for name in ("README.md", "README", "readme.md", "readme", "LICENSE", "license"):
        p = os.path.join(repo_root, name)
        if os.path.exists(p):
            texts.append(read_text_safe(p).lower())
    combined = "\n".join(texts)
    found_kw = [kw for kw in SIMULATOR_KEYWORDS if kw in combined]
    if found_kw:
        notes.append(f"Simulator keywords found in README/LICENSE: {found_kw}")
        old = report["risk_score_0_100"]
        report["risk_score_0_100"] = max(0, report["risk_score_0_100"] - 35)
        notes.append(f"Risk score lowered from {old} to {report['risk_score_0_100']} due to README hints of simulation/demo.")

    decrypt_present = False
    for root, _, filenames in os.walk(repo_root):
        for fn in filenames:
            if fn.endswith(".py"):
                p = os.path.join(root, fn)
                txt = read_text_safe(p).lower()
                if "def decrypt(" in txt or "def decryption(" in txt or ("decrypt(" in txt and "encrypt(" in txt):
                    decrypt_present = True
                    break
        if decrypt_present:
            break
    if decrypt_present:
        notes.append("Decrypt/encrypt functions found (suggests reversible simulation).")
        old = report["risk_score_0_100"]
        report["risk_score_0_100"] = max(0, report["risk_score_0_100"] - 25)
        notes.append(f"Risk score lowered from {old} to {report['risk_score_0_100']} due to decrypt/encrypt patterns.")

    safety_file = os.path.join(repo_root, ".safety.json")
    if os.path.exists(safety_file):
        try:
            val = json.loads(read_text_safe(safety_file))
            if isinstance(val, dict) and val.get("trusted_simulation") is True:
                notes.append(".safety.json marks repo as trusted_simulation.")
                old = report["risk_score_0_100"]
                report["risk_score_0_100"] = max(0, report["risk_score_0_100"] - 60)
                notes.append(f"Risk score lowered from {old} to {report['risk_score_0_100']} due to .safety.json flag.")
        except Exception:
            notes.append("Could not parse .safety.json (ignored).")

    if assume_sim:
        old = report["risk_score_0_100"]
        report["risk_score_0_100"] = max(0, report["risk_score_0_100"] - 40)
        notes.append(f"--assume-simulation used: risk lowered from {old} to {report['risk_score_0_100']}.")

    return report, notes

# ---------------------------
# Main analysis flow
# ---------------------------

def analyze_repo(path: str) -> Dict[str, Any]:
    files = list_files(path)
    all_findings = []

    for f in files:
        if f.endswith(".sample"):
            continue

        suf = Path(f).suffix.lower()
        if suf == ".py":
            res = parse_python_ast(f)
            all_findings.append(res)
        else:
            res = scan_text_file(f)
            all_findings.append(res)

    bins = detect_binaries(path)
    if bins:
        all_findings.append({"path": path, "findings": [{"type": "binary_present", "files": bins}], "size": 0})

    setup_py = os.path.join(path, "setup.py")
    if os.path.exists(setup_py):
        txt = read_text_safe(setup_py)
        if "entry_points" in txt or "console_scripts" in txt:
            all_findings.append({"path": setup_py, "findings": [{"type": "setup_entrypoint", "detail": "entry_points/console_scripts detected"}], "size": len(txt)})

    reqs = os.path.join(path, "requirements.txt")
    if os.path.exists(reqs):
        txt = read_text_safe(reqs)
        libs = [line.strip().split("==")[0].lower() for line in txt.splitlines() if line.strip() and not line.strip().startswith("#")]
        for lib in libs:
            if lib in SUSPICIOUS_LIBS:
                all_findings.append({"path": reqs, "findings": [{"type": "requirements_suspicious", "library": lib}], "size": len(txt)})

    counts, details = summarize_findings(all_findings)
    counts["binary_present"] = len(bins)
    score = compute_score(counts)

    report = {
        "repo_path": os.path.abspath(path),
        "total_files_scanned": len(files),
        "summary_counts": counts,
        "risk_score_0_100": score,
        "details": details,
    }
    return report

# ---------------------------
# CLI
# ---------------------------

def main():
    parser = argparse.ArgumentParser(description="Repo static safety scanner v2 (no ejecuta código).")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--url", help="URL git (https) al repo, p. ej. https://github.com/user/repo.git")
    group.add_argument("--path", help="Ruta local al repo")
    parser.add_argument("--out", help="Archivo JSON de salida", default=None)
    parser.add_argument("--no-clean", action="store_true", help="No borrar directorio temporal usado para clonar")
    parser.add_argument("--assume-simulation", action="store_true", help="Baja sensibilidad asumiendo que es demo/simulador")
    args = parser.parse_args()

    tempdir = None
    try:
        if args.url:
            tempdir = tempfile.mkdtemp(prefix="repo-scan-")
            print(f"[+] Clonando {args.url} en {tempdir} ...")
            clone_repo(args.url, tempdir)
            repo_path = tempdir
        else:
            repo_path = args.path
            if not os.path.isdir(repo_path):
                print("La ruta indicada no existe o no es un directorio.")
                sys.exit(2)

        print("[+] Analizando (solo lectura) ...")
        report = analyze_repo(repo_path)

                # Aplicar heurísticas de simulador/demo si corresponde
        report, sim_notes = apply_simulation_override(repo_path, report, args.assume_simulation)
        if sim_notes:
            report["simulation_notes"] = sim_notes

        # Mostrar resumen simple por consola
        print(f"Repositorio analizado: {report['repo_path']}")
        print(f"Archivos escaneados: {report['total_files_scanned']}")
        print(f"Riesgo calculado (0-100): {report['risk_score_0_100']}")
        if sim_notes:
            print("Notas de simulación/demo:")
            for note in sim_notes:
                print(" -", note)

        # Guardar JSON si se indicó salida
        if args.out:
            with open(args.out, "w", encoding="utf-8") as fh:
                json.dump(report, fh, indent=2, ensure_ascii=False)
            print(f"[+] Informe guardado en {args.out}")

    finally:
        if tempdir and not args.no_clean:
            shutil.rmtree(tempdir, ignore_errors=True)
            print("[+] Directorio temporal eliminado.")

if __name__ == "__main__":
    main()

# python3 repo_safety_scan.py --url https://github.com/Hizkersa/forensix-report-generator --out report_fixed.json
    # python3 repo_safety_scan.py --url https://github.com/Hizkersa/ransomtest-ransomware-simulator.git --out report.json
    # python3 repo_safety_scan.py --url https://github.com/Hizkersa/ransomtest-ransomware-simulator.git --out report_v2.json