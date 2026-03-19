# 🖥 infra-monitor — Monitor de Infraestructura Linux

Sistema híbrido Bash + Python para monitoreo de CPU, RAM, disco y procesos críticos.

---

## 📁 Estructura del proyecto


infra-monitor/
├── bash_collector.sh   # Recolector de métricas (Bash)
├── analyzer.py         # Analizador y generador de alertas (Python 3.8+)
├── config.json         # Configuración central
├── README.md           # Este archivo
└── logs/               # Creado automáticamente
    ├── metrics_YYYY-MM-DD.log   # Log diario de métricas
    ├── alert_history.json       # Historial de alertas (JSON)
    ├── alert_history.csv        # Historial de alertas (CSV)
    └── collector_errors.log     # Errores del colector Bash


---

## ⚡ Inicio rápido

### 1. Clonar / copiar el proyecto
bash
# Dar permisos de ejecución al script
chmod +x bash_collector.sh


### 2. Ajustar config.json
Edita los umbrales, procesos críticos y destinatarios según tu entorno.

### 3. Iniciar el colector (terminal 1)
bash
# Intervalo de 30s, listar procesos con RAM > 5%
./bash_collector.sh 30 5

# O con valores personalizados
./bash_collector.sh 60 10


### 4. Analizar métricas (terminal 2)
bash
# Analizar el log de hoy
python3 analyzer.py

# Analizar un día específico
python3 analyzer.py --date 2024-01-15

# Modo continuo (re-analiza cada 60 segundos)
python3 analyzer.py --watch --interval 60

# Usar config alternativa
python3 analyzer.py --config /etc/infra-monitor/config.json


---

## ⚙️ Parámetros de configuración (config.json)

| Sección | Clave | Descripción | Default |
|---|---|---|---|
| collection | interval_seconds | Segundos entre recolecciones | 30 |
| collection | memory_threshold_percent | RAM mínima para listar proceso | 5.0 |
| thresholds | cpu_percent | Alerta si CPU supera este % | 80 |
| thresholds | ram_percent | Alerta si RAM supera este % | 70 |
| thresholds | disk_percent | Alerta si disco supera este % | 90 |
| critical_processes | required | Lista de procesos que deben estar activos | [sshd, cron, systemd] |
| alert_settings | cooldown_seconds | Anti-duplicado: tiempo mínimo entre alertas del mismo tipo | 300 |

---

## 🔁 Integración con systemd (opcional)

### Colector como servicio
Crea /etc/systemd/system/infra-collector.service:

ini
[Unit]
Description=Infra Monitor — Colector Bash
After=network.target

[Service]
Type=simple
WorkingDirectory=/opt/infra-monitor
ExecStart=/opt/infra-monitor/bash_collector.sh 30 5
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target


bash
sudo systemctl enable --now infra-collector


### Analizador como timer (cada 5 minutos)
Crea /etc/systemd/system/infra-analyzer.timer y su .service correspondiente.

---

## 📋 Formato del log

Cada snapshot en logs/metrics_YYYY-MM-DD.log:


---SNAPSHOT---
timestamp=2024-01-15 14:30:01
cpu_pct=45.20
ram_pct=62.10
ram_used_mb=9856
ram_total_mb=15872
disk_pct=78
disk_used_gb=156
disk_total_gb=200
high_mem_procs=1234|python3|12.5|8.2;5678|java|8.1|2.0
---END---


---

## 🚨 Tipos de alertas

| Tipo | Condición |
|---|---|
| CPU_HIGH | CPU supera umbral configurado |
| RAM_HIGH | RAM supera umbral configurado |
| DISK_HIGH | Disco supera umbral configurado |
| PROCESS_MISSING | Proceso crítico no está corriendo |

---

## 🐍 Requisitos

- *Bash* 4.0+ (con set -euo pipefail)
- *Python* 3.8+ (solo stdlib — sin dependencias externas)
- *Linux* con /proc/stat, /proc/meminfo, df, ps, pgrep
-
