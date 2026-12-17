from tcp import *
from time import *

TARGETS = [
    ("SRV-APP (VLAN 30)", "10.10.30.10", [21, 22, 23, 80, 443, 3389]),
    ("R1-EDGE MGMT (VLAN 10)", "10.10.10.1", [22, 23, 80])
]

TIMEOUT_STEPS = 12   # 12 x 250 ms = 3 segundos por porta
STEP_MS = 250


def scan_port(ip, port):
    client = TCPClient()
    status = {"open": False}

    def on_change(state):
        if state == 3:  # 3 = Connected
            status["open"] = True

    client.onConnectionChange(on_change)
    client.connect(ip, port)

    for _ in range(TIMEOUT_STEPS):
        if status["open"] or client.state() == 3:
            status["open"] = True
            break
        delay(STEP_MS)

    client.close()
    delay(100)
    return status["open"]


def main():
    print("=== PORT SCAN TCP - ORIGEM: VLAN 20 (CORP) ===")
    for label, ip, ports in TARGETS:
        print("\nAlvo: " + label + " [" + ip + "]")
        print("-" * 44)
        for port in ports:
            if scan_port(ip, port):
                print("  [OPEN]            TCP/" + str(port))
            else:
                print("  [FILTERED/CLOSED] TCP/" + str(port))
    print("\n=== VARREDURA CONCLUIDA ===")


if __name__ == "__main__":
    main()