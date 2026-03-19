#!/usr/bin/env bash
# =============================================================================
# bash_collector.sh — Recolector de métricas de infraestructura Linux
# =============================================================================
# Uso: ./bash_collector.sh [intervalo_segundos] [umbral_memoria_%]
#   - intervalo_segundos : tiempo entre recolecciones  (default: 30)
#   - umbral_memoria_%   : mínimo de RAM % para listar un proceso (default: 5)
#
# Genera un log diario en logs/metrics_YYYY-MM-DD.log con métricas en formato
# clave=valor, listo para ser leído por analyzer.py.
# =============================================================================

set -euo pipefail

# ---------------------------------------------------------------------------
# CONFIGURACIÓN — valores por defecto (sobreescribibles por argumentos)
# ---------------------------------------------------------------------------
INTERVAL_SECONDS="${1:-30}"       # Segundos entre cada ciclo de recolección
MEM_THRESHOLD_PCT="${2:-5.0}"     # Procesos con RAM > este % se consideran críticos
LOG_DIR="logs"                    # Carpeta donde se guardan los logs diarios
MAX_RETRIES=3                     # Intentos máximos ante fallos de comandos

# ---------------------------------------------------------------------------
# FUNCIÓN: log_error
# Escribe mensajes de error con timestamp a stderr y al log de errores.
# ---------------------------------------------------------------------------
log_error() {
    local msg="$1"
    local ts
    ts="$(date '+%Y-%m-%d %H:%M:%S')"
    echo "[ERROR] ${ts} — ${msg}" >&2
    echo "[ERROR] ${ts} — ${msg}" >> "${LOG_DIR}/collector_errors.log"
}

# ---------------------------------------------------------------------------
# FUNCIÓN: setup_environment
# Crea la carpeta de logs si no existe y verifica dependencias básicas.
# ---------------------------------------------------------------------------
setup_environment() {
    # Crear directorio de logs con permisos adecuados
    if ! mkdir -p "${LOG_DIR}" 2>/dev/null; then
        echo "[FATAL] No se puede crear el directorio '${LOG_DIR}'. Verifica permisos." >&2
        exit 1
    fi

    # Verificar herramientas necesarias
    local required_cmds=("awk" "df" "free" "ps" "date" "grep")
    for cmd in "${required_cmds[@]}"; do
        if ! command -v "${cmd}" &>/dev/null; then
            log_error "Comando '${cmd}' no encontrado. Instálalo antes de continuar."
            exit 1
        fi
    done
}

# ---------------------------------------------------------------------------
# FUNCIÓN: get_cpu_usage
# Obtiene el porcentaje de uso de CPU promediando dos lecturas de /proc/stat.
# Devuelve un valor float con dos decimales.
# ---------------------------------------------------------------------------
get_cpu_usage() {
    local cpu_usage="N/A"
    local retries=0

    while [[ $retries -lt $MAX_RETRIES ]]; do
        # Primera lectura de tiempos de CPU
        local cpu1
        cpu1=$(grep '^cpu ' /proc/stat 2>/dev/null) || { ((retries++)); sleep 1; continue; }

        sleep 1  # Esperar 1 segundo para calcular diferencia

        # Segunda lectura
        local cpu2
        cpu2=$(grep '^cpu ' /proc/stat 2>/dev/null) || { ((retries++)); sleep 1; continue; }

        # Calcular porcentaje con awk (resta de tiempos idle vs total)
        cpu_usage=$(awk -v c1="$cpu1" -v c2="$cpu2" '
        BEGIN {
            n1 = split(c1, a1, " ")
            n2 = split(c2, a2, " ")
            idle1 = a1[5]; idle2 = a2[5]
            total1 = 0; total2 = 0
            for (i = 2; i <= n1; i++) { total1 += a1[i]; total2 += a2[i] }
            diff_total = total2 - total1
            diff_idle  = idle2  - idle1
            if (diff_total == 0) { print "0.00" }
            else { printf "%.2f", (1 - diff_idle / diff_total) * 100 }
        }')
        break
    done

    echo "${cpu_usage}"
}

# ---------------------------------------------------------------------------
# FUNCIÓN: get_ram_usage
# Lee /proc/meminfo y calcula RAM usada en porcentaje y valores absolutos (MB).
# Devuelve: "used_pct used_mb total_mb"
# ---------------------------------------------------------------------------
get_ram_usage() {
    local retries=0
    while [[ $retries -lt $MAX_RETRIES ]]; do
        local meminfo
        meminfo=$(grep -E '^(MemTotal|MemAvailable):' /proc/meminfo 2>/dev/null) || {
            ((retries++)); sleep 1; continue
        }

        awk -v info="$meminfo" 'BEGIN {
            n = split(info, lines, "\n")
            for (i = 1; i <= n; i++) {
                if (lines[i] ~ /^MemTotal/)     { split(lines[i], a, " "); total = a[2] }
                if (lines[i] ~ /^MemAvailable/) { split(lines[i], a, " "); avail = a[2] }
            }
            used    = total - avail
            used_mb = int(used  / 1024)
            tot_mb  = int(total / 1024)
            pct     = (total > 0) ? used / total * 100 : 0
            printf "%.2f %d %d\n", pct, used_mb, tot_mb
        }'
        return
    done

    echo "N/A N/A N/A"
    log_error "No se pudo leer /proc/meminfo después de ${MAX_RETRIES} intentos."
}

# ---------------------------------------------------------------------------
# FUNCIÓN: get_disk_usage
# Obtiene el uso del disco de la partición raíz (/) en porcentaje y GB.
# Devuelve: "used_pct used_gb total_gb"
# ---------------------------------------------------------------------------
get_disk_usage() {
    local retries=0
    while [[ $retries -lt $MAX_RETRIES ]]; do
        local df_out
        df_out=$(df -BG / 2>/dev/null | tail -1) || { ((retries++)); sleep 1; continue; }

        echo "$df_out" | awk '{
            gsub(/G/, "", $2); gsub(/G/, "", $3); gsub(/%/, "", $5)
            total = $2; used = $3; pct = $5
            printf "%s %s %s\n", pct, used, total
        }'
        return
    done

    echo "N/A N/A N/A"
    log_error "No se pudo obtener uso de disco después de ${MAX_RETRIES} intentos."
}

# ---------------------------------------------------------------------------
# FUNCIÓN: get_high_mem_processes
# Lista procesos cuyo consumo de RAM supera MEM_THRESHOLD_PCT.
# Devuelve líneas con formato: "pid|nombre|mem_pct|cpu_pct"
# ---------------------------------------------------------------------------
get_high_mem_processes() {
    local retries=0
    while [[ $retries -lt $MAX_RETRIES ]]; do
        # ps con formato: pid, nombre, %mem, %cpu — excluye la cabecera
        local ps_out
        ps_out=$(ps aux --no-headers 2>/dev/null) || { ((retries++)); sleep 1; continue; }

        echo "$ps_out" | awk -v threshold="${MEM_THRESHOLD_PCT}" '
        {
            pid    = $2
            cpu    = $3
            mem    = $4
            name   = $11
            if (mem + 0 > threshold + 0) {
                printf "%s|%s|%s|%s\n", pid, name, mem, cpu
            }
        }' | sort -t'|' -k3 -rn  # Ordenar por %mem descendente
        return
    done

    log_error "No se pudo obtener lista de procesos después de ${MAX_RETRIES} intentos."
}

# ---------------------------------------------------------------------------
# FUNCIÓN: collect_metrics
# Orquesta la recolección y escribe una entrada en el log diario.
# Formato de log: cada bloque empieza con "---SNAPSHOT---" para facilitar parsing.
# ---------------------------------------------------------------------------
collect_metrics() {
    local timestamp
    timestamp="$(date '+%Y-%m-%d %H:%M:%S')"

    local log_date
    log_date="$(date '+%Y-%m-%d')"

    local log_file="${LOG_DIR}/metrics_${log_date}.log"

    # --- Recolectar cada métrica ---
    local cpu_pct
    cpu_pct="$(get_cpu_usage)"

    local ram_info
    ram_info="$(get_ram_usage)"
    local ram_pct ram_used_mb ram_total_mb
    read -r ram_pct ram_used_mb ram_total_mb <<< "$ram_info"

    local disk_info
    disk_info="$(get_disk_usage)"
    local disk_pct disk_used_gb disk_total_gb
    read -r disk_pct disk_used_gb disk_total_gb <<< "$disk_info"

    local high_mem_procs
    high_mem_procs="$(get_high_mem_processes)"

    # --- Escribir snapshot al log ---
    {
        echo "---SNAPSHOT---"
        echo "timestamp=${timestamp}"
        echo "cpu_pct=${cpu_pct}"
        echo "ram_pct=${ram_pct}"
        echo "ram_used_mb=${ram_used_mb}"
        echo "ram_total_mb=${ram_total_mb}"
        echo "disk_pct=${disk_pct}"
        echo "disk_used_gb=${disk_used_gb}"
        echo "disk_total_gb=${disk_total_gb}"

        # Serializar procesos como lista separada por ";"
        if [[ -n "${high_mem_procs}" ]]; then
            local proc_list
            proc_list="$(echo "${high_mem_procs}" | tr '\n' ';' | sed 's/;$//')"
            echo "high_mem_procs=${proc_list}"
        else
            echo "high_mem_procs="
        fi

        echo "---END---"
    } >> "${log_file}"

    # --- Imprimir resumen en consola ---
    echo "[${timestamp}] CPU: ${cpu_pct}%  RAM: ${ram_pct}% (${ram_used_mb}/${ram_total_mb} MB)  Disco: ${disk_pct}% (${disk_used_gb}/${disk_total_gb} GB)"
}

# ---------------------------------------------------------------------------
# FUNCIÓN: cleanup_old_logs
# Elimina logs con más de LOG_RETENTION_DAYS días para no llenar el disco.
# Se ejecuta una vez al inicio de cada ciclo diario.
# ---------------------------------------------------------------------------
cleanup_old_logs() {
    local retention="${1:-7}"
    find "${LOG_DIR}" -name "metrics_*.log" -mtime +"${retention}" -delete 2>/dev/null || true
}

# ---------------------------------------------------------------------------
# MAIN — Bucle principal de recolección
# ---------------------------------------------------------------------------
main() {
    setup_environment

    echo "=============================================="
    echo " bash_collector.sh — Monitor de Infraestructura"
    echo " Intervalo : ${INTERVAL_SECONDS}s"
    echo " Umbral RAM : ${MEM_THRESHOLD_PCT}%"
    echo " Log dir   : ${LOG_DIR}/"
    echo "=============================================="

    local last_cleanup_day=""

    while true; do
        local today
        today="$(date '+%Y-%m-%d')"

        # Limpiar logs viejos una sola vez por día
        if [[ "${today}" != "${last_cleanup_day}" ]]; then
            cleanup_old_logs 7
            last_cleanup_day="${today}"
        fi

        # Recolectar y escribir métricas; captura errores sin detener el loop
        collect_metrics || log_error "Fallo en collect_metrics — continuando..."

        sleep "${INTERVAL_SECONDS}"
    done
}

main "$@"
