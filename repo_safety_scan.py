#!/usr/bin/env python3
# repo_safety_scan.py

import argparse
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
# AI integration (conceptual)
# ---------------------------

def call_ai_analysis(repo_snapshot_json: str) -> Dict[str, Any]:
    """
    Placeholder: Implement your AI call here (Gemini/OpenAI)
    - Input: JSON string of repo files
    - Output: Structured report as dict
    """
    # Aquí se haría la llamada real a la IA usando la API correspondiente
    # Por ejemplo, enviar repo_snapshot_json a Gemini/OpenAI y recibir análisis
    # El análisis debería incluir:
    # - Verificación de hallazgos
    # - Reducción de falsos positivos
    # - Posibles vulnerabilidades emergentes
    # - Recomendaciones y reporte ordenado
    #
    # Por simplicidad de ejemplo, devolvemos un dict simulado:
    return {
        "repo_path": "AI_ANALYZED_REPO",
        "total_files_scanned": 0,
        "risk_score_0_100": 42,
        "summary_counts": {},
        "details": [],
        "recommendations": [
            "Review suspicious libraries paramiko and pexpect",
            "Check for large obfuscated strings",
        ],
        "simulation_notes": ["AI validation completed"]
    }

def analyze_repo_with_ai(path: str) -> Dict[str, Any]:
    files = list_files(path)
    repo_content = {}
    for f in files:
        repo_content[f] = read_text_safe(f)

    repo_snapshot_json = json.dumps(repo_content)
    report = call_ai_analysis(repo_snapshot_json)
    return report

# ---------------------------
# Main CLI
# ---------------------------

def main():
    parser = argparse.ArgumentParser(description="Repo safety scanner with AI analysis (no code executed).")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--url", help="URL git (https) al repo")
    group.add_argument("--path", help="Ruta local al repo")
    parser.add_argument("--out", help="Archivo JSON de salida", default=None)
    parser.add_argument("--no-clean", action="store_true", help="No borrar directorio temporal usado para clonar")
    parser.add_argument("--assume-simulation", action="store_true", help="Baja sensibilidad asumiendo demo/simulador")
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

        print("[+] Analizando con IA (solo lectura) ...")
        report = analyze_repo_with_ai(repo_path)

        # Mostrar resumen simple por consola
        print(f"Repositorio analizado: {report['repo_path']}")
        print(f"Archivos escaneados: {report.get('total_files_scanned', 0)}")
        print(f"Riesgo calculado (0-100): {report.get('risk_score_0_100', 0)}")
        if "simulation_notes" in report:
            print("Notas de simulación/demo:")
            for note in report["simulation_notes"]:
                print(" -", note)
        if "recommendations" in report:
            print("Recomendaciones principales:")
            for rec in report["recommendations"]:
                print(" -", rec)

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

# usage
# python3 repo_safety_scan.py --url <git-repo-url> --out report.json