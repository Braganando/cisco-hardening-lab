from tcp import *
from time import *

# ==========================================================
# CONFIGURACAO DA VARREDURA (edite apenas esta secao)
# ==========================================================
TARGETS = [
    ("SRV-APP (VLAN 30)", "10.10.30.10", "21-23, 80, 443, 3389"),
    ("R1-EDGE MGMT (VLAN 10)", "10.10.10.1", "21-23, 80")
]

BENCHMARK_RUNS = 1       # Aumente (ex.: 3) para estatisticas entre rodadas
STEP_MS = 100            # Resolucao de leitura (100 ms)
TIMEOUT_STEPS = 20       # 20 x 100 ms = 2.0s de timeout por porta filtrada
BANNER_STEPS = 10        # 10 x 100 ms = 1.0s aguardando banner apos abrir
HTTP_PORTS = [80, 8080]


# ==========================================================
# FUNCOES AUXILIARES (Python puro, compativel com SBC-PT)
# ==========================================================
def parse_ports(port_spec):
    ports = []
    tokens = port_spec.split(",")
    for raw in tokens:
        part = raw.strip()
        if not part:
            continue
        if "-" in part:
            bounds = part.split("-")
            if len(bounds) == 2:
                start = int(bounds[0].strip())
                end = int(bounds[1].strip())
                if start > end:
                    start, end = end, start
                for p in range(start, end + 1):
                    if 1 <= p <= 65535 and p not in ports:
                        ports.append(p)
        else:
            p = int(part)
            if 1 <= p <= 65535 and p not in ports:
                ports.append(p)
    ports.sort()
    return ports


def calc_stats(values):
    n = len(values)
    if n == 0:
        return None
    ordered = sorted(values)
    total = 0.0
    for v in ordered:
        total += float(v)
    mean = total / n

    mid = n // 2
    if n % 2 == 1:
        median = float(ordered[mid])
    else:
        median = (float(ordered[mid - 1]) + float(ordered[mid])) / 2.0

    if n > 1:
        sq_sum = 0.0
        for v in ordered:
            diff = float(v) - mean
            sq_sum += diff * diff
        std_dev = (sq_sum / (n - 1)) ** 0.5
    else:
        std_dev = 0.0

    return {
        "count": n,
        "min": float(ordered[0]),
        "max": float(ordered[-1]),
        "mean": mean,
        "median": median,
        "std_dev": std_dev
    }


def clean_banner(raw_text):
    if not raw_text:
        return "Sem banner"
    lines = raw_text.replace("\r", "").split("\n")
    for line in lines:
        trimmed = line.strip()
        if trimmed:
            return trimmed[:60]
    return "Sem banner"


# ==========================================================
# MOTOR DE VARREDURA TCP + BANNER GRABBING
# ==========================================================
def scan_port(ip, port):
    client = TCPClient()
    info = {"open": False, "banner": ""}

    def on_change(state):
        if state == 3:  # 3 = Connected
            info["open"] = True

    def on_receive(data):
        if data:
            info["banner"] += str(data)

    client.onConnectionChange(on_change)
    client.onReceive(on_receive)
    client.connect(ip, port)

    connect_ms = 0
    total_ms = 0

    for step in range(1, TIMEOUT_STEPS + 1):
        delay(STEP_MS)
        total_ms += STEP_MS
        if info["open"] or client.state() == 3:
            info["open"] = True
            connect_ms = step * STEP_MS
            break

    if info["open"]:
        if port in HTTP_PORTS:
            req = "GET / HTTP/1.0\r\nHost: " + ip + "\r\n\r\n"
            client.send(req)
        for _ in range(BANNER_STEPS):
            if info["banner"]:
                break
            delay(STEP_MS)
            total_ms += STEP_MS

    client.close()
    delay(STEP_MS)
    total_ms += STEP_MS

    return {
        "port": port,
        "open": info["open"],
        "connect_ms": connect_ms,
        "total_ms": total_ms,
        "banner": clean_banner(info["banner"]) if info["open"] else "-"
    }


# ==========================================================
# EXECUCAO E RELATORIO ESTATISTICO
# ==========================================================
def run_target_scan(label, ip, ports, run_id):
    print("\n[Rodada " + str(run_id) + "] Alvo: " + label + " (" + ip + ")")
    print("Portas configuradas (" + str(len(ports)) + "): " + str(ports))
    print("-" * 64)

    open_ports = []
    open_latencies = []
    filtered_count = 0
    scan_total_ms = 0

    for port in ports:
        res = scan_port(ip, port)
        scan_total_ms += res["total_ms"]
        if res["open"]:
            open_ports.append(port)
            open_latencies.append(res["connect_ms"])
            print("  [OPEN]            TCP/%-5d | %4dms | Banner: %s" % (
                port, res["connect_ms"], res["banner"]
            ))
        else:
            filtered_count += 1
            print("  [FILTERED/CLOSED] TCP/%-5d | timeout (%dms)" % (
                port, TIMEOUT_STEPS * STEP_MS
            ))

    total = len(ports)
    open_count = len(open_ports)
    open_pct = (100.0 * open_count / total) if total > 0 else 0.0
    filt_pct = (100.0 * filtered_count / total) if total > 0 else 0.0

    print("-" * 64)
    print("Resumo do Alvo:")
    print("  Total testado  : %d portas" % total)
    print("  Abertas        : " + str(open_count) + " (" + ("%.1f" % open_pct) + "%) -> " + str(open_ports))
    print("  Filtradas/Fech.: %d (%.1f%%)" % (filtered_count, filt_pct))
    print("  Duracao rodada : %.2fs" % (scan_total_ms / 1000.0))

    lat_stats = calc_stats(open_latencies)
    if lat_stats:
        print("  Latencia OPEN  : min=%.0fms | max=%.0fms | media=%.1fms | mediana=%.1fms | dp=%.1fms" % (
            lat_stats["min"], lat_stats["max"], lat_stats["mean"],
            lat_stats["median"], lat_stats["std_dev"]
        ))

    return {
        "total": total,
        "open": open_count,
        "filtered": filtered_count,
        "duration_s": scan_total_ms / 1000.0,
        "latencies": open_latencies
    }


def main():
    print("================================================================")
    print("  PY_SCANNER (EDICAO SBC-PT) - VARREDURA TCP & ESTATISTICAS")
    print("================================================================")

    run_durations = []
    all_open_latencies = []
    grand_total = 0
    grand_open = 0
    grand_filtered = 0

    for run_id in range(1, BENCHMARK_RUNS + 1):
        round_duration = 0.0
        for label, ip, port_spec in TARGETS:
            ports = parse_ports(port_spec)
            summary = run_target_scan(label, ip, ports, run_id)
            round_duration += summary["duration_s"]
            grand_total += summary["total"]
            grand_open += summary["open"]
            grand_filtered += summary["filtered"]
            for lat in summary["latencies"]:
                all_open_latencies.append(lat)
        run_durations.append(round_duration)

    print("\n================================================================")
    print("  RESUMO ESTATISTICO GLOBAL (%d rodada(s))" % BENCHMARK_RUNS)
    print("================================================================")
    print("  Sondagens totais  : %d" % grand_total)
    print("  Total OPEN        : %d (%.1f%%)" % (
        grand_open, (100.0 * grand_open / grand_total) if grand_total else 0.0
    ))
    print("  Total FILTERED    : %d (%.1f%%)" % (
        grand_filtered, (100.0 * grand_filtered / grand_total) if grand_total else 0.0
    ))

    dur_stats = calc_stats(run_durations)
    if dur_stats:
        print("  Tempo por rodada  : min=%.2fs | max=%.2fs | media=%.2fs | mediana=%.2fs | dp=%.2fs" % (
            dur_stats["min"], dur_stats["max"], dur_stats["mean"],
            dur_stats["median"], dur_stats["std_dev"]
        ))

    global_lat = calc_stats(all_open_latencies)
    if global_lat:
        print("  Latencia OPEN     : min=%.0fms | max=%.0fms | media=%.1fms | mediana=%.1fms | dp=%.1fms" % (
            global_lat["min"], global_lat["max"], global_lat["mean"],
            global_lat["median"], global_lat["std_dev"]
        ))
    print("================================================================")


if __name__ == "__main__":
    main()