#!/usr/bin/env python3
"""
analyzer.py — Analizador de métricas de infraestructura Linux
==============================================================
Lee los logs producidos por bash_collector.sh, compara métricas
con los umbrales definidos en config.json, genera alertas y las
guarda en JSON y CSV evitando duplicados en intervalos cortos.

Uso:
    python3 analyzer.py                     # analiza el log de hoy
    python3 analyzer.py --date 2024-01-15   # analiza un log específico
    python3 analyzer.py --watch             # modo continuo (re-lee cada N seg)
    python3 analyzer.py --watch --interval 60
"""

import argparse
import csv
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional

# ---------------------------------------------------------------------------
# CONFIGURACIÓN POR DEFECTO
# ---------------------------------------------------------------------------
DEFAULT_CONFIG = {
    "collection": {
        "log_dir": "logs",
    },
    "thresholds": {
        "cpu_percent": 80,
        "ram_percent": 70,
        "disk_percent": 90,
    },
    "critical_processes": {
        "required": ["sshd", "cron", "systemd"]
    },
    "alert_settings": {
        "cooldown_seconds": 300,
        "alert_history_file": "logs/alert_history.json",
        "alert_csv_file": "logs/alert_history.csv",
    },
    "email": {
        "enabled": False,
        "recipients": []
    }
}

USE_COLOR = sys.stdout.isatty()

class C:
    RED    = "\033[91m" if USE_COLOR else ""
    YELLOW = "\033[93m" if USE_COLOR else ""
    GREEN  = "\033[92m" if USE_COLOR else ""
    CYAN   = "\033[96m" if USE_COLOR else ""
    BOLD   = "\033[1m"  if USE_COLOR else ""
    RESET  = "\033[0m"  if USE_COLOR else ""


# ===========================================================================
# SECCIÓN 1: CARGA DE CONFIGURACIÓN
# ===========================================================================
def load_config(config_path: str = "config.json") -> dict:
    config = json.loads(json.dumps(DEFAULT_CONFIG))  # copia profunda
    if not Path(config_path).exists():
        print(f"{C.YELLOW}[WARN]{C.RESET} '{config_path}' no encontrado — usando valores por defecto.")
        return config
    try:
        with open(config_path, "r", encoding="utf-8") as f:
            user_config = json.load(f)
        for section, values in user_config.items():
            if section.startswith("_"):
                continue
            if isinstance(values, dict):
                config.setdefault(section, {})
                config[section].update({k: v for k, v in values.items() if not k.startswith("_")})
            else:
                config[section] = values
    except json.JSONDecodeError as e:
        print(f"{C.RED}[ERROR]{C.RESET} config.json inválido: {e} — usando valores por defecto.")
    return config


# ===========================================================================
# SECCIÓN 2: LECTURA Y PARSEO DE LOGS
# ===========================================================================
def get_log_path(log_dir: str, date_str: Optional[str] = None) -> Path:
    if date_str is None:
        date_str = datetime.now().strftime("%Y-%m-%d")
    return Path(log_dir) / f"metrics_{date_str}.log"


def parse_log_file(log_path: Path) -> list[dict]:
    if not log_path.exists():
        print(f"{C.YELLOW}[WARN]{C.RESET} Log no encontrado: {log_path}")
        return []
    snapshots = []
    current: dict = {}
    in_snapshot = False
    with open(log_path, "r", encoding="utf-8", errors="replace") as f:
        for line_num, raw_line in enumerate(f, 1):
            line = raw_line.strip()
            if line == "---SNAPSHOT---":
                in_snapshot = True
                current = {}
            elif line == "---END---" and in_snapshot:
                if "timestamp" in current and "cpu_pct" in current:
                    snapshots.append(current)
                else:
                    print(f"{C.YELLOW}[WARN]{C.RESET} Snapshot incompleto en línea ~{line_num}, omitido.")
                in_snapshot = False
                current = {}
            elif in_snapshot and "=" in line:
                key, _, value = line.partition("=")
                current[key.strip()] = value.strip()
    return snapshots


def parse_processes(proc_str: str) -> list[dict]:
    if not proc_str:
        return []
    processes = []
    for entry in proc_str.split(";"):
        parts = entry.strip().split("|")
        if len(parts) == 4:
            processes.append({
                "pid": parts[0],
                "name": parts[1],
                "mem_pct": _safe_float(parts[2]),
                "cpu_pct": _safe_float(parts[3]),
            })
    return processes


def _safe_float(value: str, default: float = 0.0) -> float:
    try:
        return float(value)
    except (ValueError, TypeError):
        return default


# ===========================================================================
# SECCIÓN 3: ANÁLISIS Y ALERTAS
# ===========================================================================
def check_running_processes(required: list[str]) -> list[str]:
    missing = []
    for proc in required:
        try:
            result = subprocess.run(["pgrep", "-x", proc], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
            if result.returncode != 0:
                missing.append(proc)
        except (FileNotFoundError, subprocess.TimeoutExpired):
            continue
    return missing


def analyze_snapshot(snapshot: dict, config: dict) -> list[dict]:
    thresholds = config["thresholds"]
    alerts = []
    ts = snapshot.get("timestamp", "N/A")
    cpu = _safe_float(snapshot.get("cpu_pct", "0"))
    if cpu > thresholds["cpu_percent"]:
        alerts.append({"timestamp": ts, "type": "CPU_HIGH", "message": f"CPU en {cpu:.1f}% supera umbral de {thresholds['cpu_percent']}%", "value": cpu, "threshold": thresholds["cpu_percent"]})
    ram = _safe_float(snapshot.get("ram_pct", "0"))
    if ram > thresholds["ram_percent"]:
        alerts.append({"timestamp": ts, "type": "RAM_HIGH", "message": f"RAM en {ram:.1f}% supera umbral de {thresholds['ram_percent']}%", "value": ram, "threshold": thresholds["ram_percent"]})
    disk = _safe_float(snapshot.get("disk_pct", "0"))
    if disk > thresholds["disk_percent"]:
        alerts.append({"timestamp": ts, "type": "DISK_HIGH", "message": f"Disco en {disk:.1f}% supera umbral de {thresholds['disk_percent']}%", "value": disk, "threshold": thresholds["disk_percent"]})
    required = config["critical_processes"].get("required", [])
    if required:
        missing = check_running_processes(required)
        for proc in missing:
            alerts.append({"timestamp": ts, "type": "PROCESS_MISSING", "message": f"Proceso crítico '{proc}' no está activo", "value": 0, "threshold": 1})
    return alerts


# ===========================================================================
# SECCIÓN 4: HISTORIAL Y ANTI-DUPLICADOS
# ===========================================================================
def load_alert_history(history_file: str) -> list[dict]:
    path = Path(history_file)
    if not path.exists():
        return []
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, list) else []
    except (json.JSONDecodeError, OSError):
        return []


def save_alert_history(history: list[dict], history_file: str) -> None:
    path = Path(history_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(history, f, indent=2, ensure_ascii=False)


def append_alert_csv(alert: dict, csv_file: str) -> None:
    path = Path(csv_file)
    path.parent.mkdir(parents=True, exist_ok=True)
    write_header = not path.exists()
    fieldnames = ["timestamp", "type", "message", "value", "threshold"]
    with open(path, "a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        if write_header:
            writer.writeheader()
        writer.writerow({k: alert.get(k, "") for k in fieldnames})


def is_duplicate_alert(alert: dict, history: list[dict], cooldown_seconds: int) -> bool:
    try:
        alert_time = datetime.strptime(alert["timestamp"], "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return False
    cutoff = alert_time - timedelta(seconds=cooldown_seconds)
    for past in reversed(history):
        if past.get("type") != alert["type"]:
            continue
        try:
            past_time = datetime.strptime(past["timestamp"], "%Y-%m-%d %H:%M:%S")
        except ValueError:
            continue
        if past_time >= cutoff:
            return True
    return False


# ===========================================================================
# SECCIÓN 5: SALIDA EN CONSOLA
# ===========================================================================
def print_summary(snapshot: dict) -> None:
    cpu = _safe_float(snapshot.get("cpu_pct", "N/A"))
    ram = _safe_float(snapshot.get("ram_pct", "N/A"))
    disk = _safe_float(snapshot.get("disk_pct", "N/A"))
    ts = snapshot.get("timestamp", "N/A")
    ram_used = snapshot.get("ram_used_mb", "?")
    ram_total = snapshot.get("ram_total_mb", "?")
    disk_used = snapshot.get("disk_used_gb", "?")
    disk_tot = snapshot.get("disk_total_gb", "?")

    def colorize(val: float, warn: float, crit: float) -> str:
        if val >= crit:
            return f"{C.RED}{val:.1f}%{C.RESET}"
        elif val >= warn:
            return f"{C.YELLOW}{val:.1f}%{C.RESET}"
        return f"{C.GREEN}{val:.1f}%{C.RESET}"

    procs = parse_processes(snapshot.get("high_mem_procs", ""))

    print(f"\n{C.BOLD}{'='*55}{C.RESET}")
    print(f"{C.BOLD} 📊 Snapshot: {ts}{C.RESET}")
    print(f"{C.BOLD}{'='*55}{C.RESET}")
    print(f"  CPU   : {colorize(cpu,  60, 80)}")
    print(f"  RAM   : {colorize(ram,  55, 70)}  ({ram_used} / {ram_total} MB)")
    print(f"  Disco : {colorize(disk, 75, 90)}  ({disk_used} / {disk_tot} GB)")

    if procs:
        print(f"\n  {C.CYAN}Procesos con alto consumo de RAM:{C.RESET}")
        for p in procs[:10]:
            print(f"    PID {p['pid']:>7}  {p['name']:<30}  MEM: {p['mem_pct']:.1f}%  CPU: {p['cpu_pct']:.1f}%")


def print_alert(alert: dict, is_new: bool = True) -> None:
    tag = f"{C.RED}[🚨 ALERTA]{C.RESET}" if is_new else f"{C.YELLOW}[dup]{C.RESET}"
    ts = alert.get("timestamp", "N/A")
    msg = alert.get("message", "")
    print(f"  {tag} {ts} — {msg}")


# ===========================================================================
# SECCIÓN 6: ORQUESTADOR PRINCIPAL
# ===========================================================================
def run_analysis(config: dict, date_str: Optional[str] = None, quiet: bool = False) -> int:
    log_dir = config["collection"]["log_dir"]
    log_path = get_log_path(log_dir, date_str)
    if not quiet:
        print(f"\n{C.CYAN}[INFO]{C.RESET} Leyendo log: {log_path}")
    snapshots = parse_log_file(log_path)
    if not snapshots:
        print(f"{C.YELLOW}[WARN]{C.RESET} No hay snapshots para analizar.")
        return 0
    if not quiet:
        print(f"{C.CYAN}[INFO]{C.RESET} {len(snapshots)} snapshot(s) encontrados.")
        print_summary(snapshots[-1])
    alert_settings = config["alert_settings"]
    history = load_alert_history(alert_settings["alert_history_file"])
    cooldown = int(alert_settings.get("cooldown_seconds", 300))
    new_alerts_count = 0
    print(f"\n{C.BOLD} Análisis de alertas:{C.RESET}")
    targets = [snapshots[-1]] if date_str is None else snapshots
    for snap in targets:
        alerts = analyze_snapshot(snap, config)
        if not alerts:
            if not quiet:
                print(f"  {C.GREEN}✔ Sin alertas para {snap.get('timestamp', '?')}{C.RESET}")
            continue
        for alert in alerts:
            if is_duplicate_alert(alert, history, cooldown):
                print_alert(alert, is_new=False)
                continue
            print_alert(alert, is_new=True)
            history.append(alert)
            append_alert_csv(alert, alert_settings["alert_csv_file"])
            new_alerts_count += 1
    save_alert_history(history, alert_settings["alert_history_file"])
    if new_alerts_count > 0:
        print(f"\n  {C.BOLD}{new_alerts_count} nueva(s) alerta(s) guardada(s).{C.RESET}")
        print(f"  JSON: {alert_settings['alert_history_file']}")
        print(f"  CSV : {alert_settings['alert_csv_file']}")
    else:
        print(f"\n  {C.GREEN}Sin alertas nuevas.{C.RESET}")
    return new_alerts_count


def run_watch_mode(config: dict, interval: int) -> None:
    print(f"{C.BOLD}[WATCH]{C.RESET} Modo continuo activado. Intervalo: {interval}s. Ctrl+C para salir.\n")
    try:
        while True:
            run_analysis(config, date_str=None, quiet=False)
            print(f"\n  Próximo análisis en {interval}s...")
            time.sleep(interval)
    except KeyboardInterrupt:
        print(f"\n{C.CYAN}[INFO]{C.RESET} Análisis detenido.")


def main():
    parser = argparse.ArgumentParser(
        description="Analizador de métricas de infraestructura Linux",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__
    )
    parser.add_argument("--config", default="config.json", help="Ruta al archivo de configuración (default: config.json)")
    parser.add_argument("--date", default=None, help="Fecha del log a analizar en formato YYYY-MM-DD (default: hoy)")
    parser.add_argument("--watch", action="store_true", help="Modo continuo: re-analiza periódicamente")
    parser.add_argument("--interval", type=int, default=60, help="Intervalo en segundos para --watch (default: 60)")
    args = parser.parse_args()

    config = load_config(args.config)

    print(f"{C.BOLD}{'='*55}")
    print(f" 🖥  analyzer.py — Monitor de Infraestructura Linux")
    print(f"{'='*55}{C.RESET}")

    if args.watch:
        run_watch_mode(config, args.interval)
    else:
        total_alerts = run_analysis(config, date_str=args.date)
        sys.exit(0 if total_alerts == 0 else 1)


if __name__ == "__main__":
    main()
