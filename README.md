# Cisco Enterprise Network Hardening Lab (Packet Tracer)

Laboratório prático de segmentação, roteamento inter-VLAN e endurecimento (*hardening*) de infraestrutura corporativa no **Cisco Packet Tracer**, validado com testes ofensivos e defensivos (Red/Blue Team), simulação de violação de Camada 2 (*Port Security*) e varredura automatizada de portas em Python embarcado (`SBC-PT`).

![Topologia do Laboratório](docs/evidencias/01-topologia.png)

## Arquitetura e Endereçamento

* **Borda / WAN (`R1-EDGE` ↔ `ISP`):** `203.0.113.0/30` (`R1-EDGE: .2`, `ISP: .1`) com NAT/PAT (`overload`).
* **Internet simulada (`WEB-INTERNET`):** `8.8.8.10/24` (HTTP/HTTPS e DNS autoritativo para `internet.lab`).
* **Trunk 802.1Q (Router-on-a-Stick):** `SW-CORE-01 (Gig0/1)` ↔ `R1-EDGE (Gig0/1)` com VLAN Nativa `999`.

| VLAN | Nome | Sub-rede | Gateway (`R1-EDGE`) | Host(s) de Teste | Política de Acesso |
| :---: | :--- | :--- | :--- | :--- | :--- |
| **10** | `MGMT` | `10.10.10.0/24` | `10.10.10.1` | `PC-MGMT` (`.21`), `SW-CORE-01` (`.2`) | Gerência irrestrita e acesso exclusivo via SSHv2 |
| **20** | `CORP` | `10.10.20.0/24` | `10.10.20.1` | `PC-CORP` (`.21`), `SBC2` (`SBC-PT`) | Internet + HTTP/HTTPS (`80/443`) para `SRV-APP`; bloqueio RFC 1918 |
| **30** | `SRV` | `10.10.30.0/24` | `10.10.30.1` | `SRV-APP` (`.10`) | *Egress filtering* estrito (`53/udp`, `80/tcp`, `443/tcp` externos) |
| **40** | `CFTV` | `10.10.40.0/24` | `10.10.40.1` | `PC-CFTV` (`.21`) | Isolamento total (sem NAT, apenas resposta à `MGMT` e NTP local) |
| **50** | `GUEST` | `10.10.50.0/24` | `10.10.50.1` | `PC-GUEST` (`.21`) | Saída exclusiva à Internet; bloqueio total a redes RFC 1918 |
| **999** | `BLACKHOLE` | — | — | Portas não utilizadas | VLAN nativa do trunk e quarentena administrativa (`shutdown`) |

## Controles de Segurança Implementados

* **Camada 2 (`SW-CORE-01` — Catalyst 2960):**
  * **Port Security (`SecureSticky`):** limite de 1 MAC por porta de acesso (`Fa0/1`–`Fa0/5`) com ação `shutdown` (`err-disabled`).
  * **DHCP Snooping:** habilitado nas VLANs de acesso com `Gig0/1` como porta `trust` e ajuste `no ip dhcp snooping information option` para compatibilidade com DHCP sobre *Router-on-a-Stick*.
  * **Hardening de portas:** portas inativas em `shutdown` alocadas na VLAN `999`; `spanning-tree portfast` e proteção de tronco; `no cdp run`.
* **Camada 3 e Perímetro (`R1-EDGE` — ISR 2911):**
  * **Extended ACLs (*stateless*) na entrada (`in`):** `ACL-CORP-IN`, `ACL-SRV-IN`, `ACL-CFTV-IN`, `ACL-GUEST-IN` e `ACL-WAN-IN` (anti-spoofing RFC 1918 + permissão restrita a retorno `established`, DNS e `echo-reply`).
  * **Plano de Gerência:** SSHv2 com chave RSA 2048 bits, `ACL-SSH-MGMT` nas linhas `vty 0 15`, `transport input ssh` (Telnet bloqueado), `no ip http server`, `no ip http secure-server`, `banner motd` e `exec-timeout 5 0`.

## Validação Red/Blue Team

### 1. Matriz de Segmentação e Egress Filtering

| Origem | Destino / Protocolo | Esperado | Obtido | Evidência (`R1-EDGE`) |
| :--- | :--- | :---: | :---: | :--- |
| `PC-MGMT` | SSH (`10.10.10.1` / `10.10.10.2`) | Permitido | Permitido | `ACL-SSH-MGMT` (`3 matches`) |
| `PC-MGMT` | Telnet (`10.10.10.1`) | Bloqueado | Bloqueado | Recusado por `transport input ssh` |
| `PC-CORP` | HTTP (`10.10.30.10` e `internet.lab`) | Permitido | Permitido | `ACL-CORP-IN` (`eq www`) + `ACL-SRV-IN` (`established`) |
| `PC-CORP` | Ping `SRV-APP` / SSH `R1-EDGE` | Bloqueado | Bloqueado | `ACL-CORP-IN` (`deny 10.0.0.0/8`) |
| `SRV-APP` | HTTP `internet.lab` / Ping `8.8.8.10` | HTTP Sim / ICMP Não | Validado | `ACL-SRV-IN` (`27` HTTP / `4` deny ICMP) |
| `PC-CFTV` | `8.8.8.10` e `10.10.10.1` | Bloqueado | Bloqueado | `ACL-CFTV-IN` (`8 matches` em `deny ip any any`) |
| `PC-GUEST` | `internet.lab` / redes `10.10.x.x` | Web Sim / LAN Não | Validado | `ACL-GUEST-IN` (`8 matches` em `deny 10.0.0.0/8`) |
| `WEB-INTERNET` | Ping WAN (`203.0.113.2`) | Bloqueado | Bloqueado | `ACL-WAN-IN` (`4 matches` em `deny ip any any`) |

### 2. Simulação de Violação de Port Security (`Fa0/2`)

* Substituição física do `PC-CORP` (`0001.9755.694C`) por um host não autorizado (`PC-ROGUE`, MAC `00D0.BC42.6C08`) na porta `Fa0/2` (`VLAN 20`).
* A porta entrou imediatamente em **`err-disabled` (`Secure-shutdown`)**, registrando `Security Violation Count: 1` e o endereço MAC invasor em `Last Source Address:Vlan`.
* A recuperação exigiu a reconexão do equipamento legítimo seguida de intervenção administrativa (`shutdown` / `no shutdown`), restabelecendo o estado `Secure-up`.

![Simulação de Violação de Port Security na Fa0/2](docs/evidencias/02-port-security-violation.png)

### 3. Varredura Automatizada de Portas (`SBC-PT` em Python)

A validação ofensiva a partir da VLAN `20 (CORP)` foi conduzida em duas evoluções de script sobre a API nativa `tcp` (`TCPClient`) do **`SBC-PT`**:

* **v1.0.0 — [`scripts/sbc_port_scanner.py`](scripts/sbc_port_scanner.py):** scanner TCP direto para validação inicial de portas permitidas e bloqueadas contra `SRV-APP` (`10.10.30.10`) e `R1-EDGE MGMT` (`10.10.10.1`).
* **v1.1.0 — [`scripts/sbc_port_scanner_new.py`](scripts/sbc_port_scanner_new.py):** adaptação de recursos do projeto [Py_Scanner](https://github.com/Braganando/py-scanner) para o ambiente embarcado do Packet Tracer, incorporando *parser* de faixas customizadas de portas (ex.: `"21-23, 80, 443, 3389"`), tentativa de *Banner Grabbing*, suporte a múltiplas rodadas (`BENCHMARK_RUNS`) e cálculo estatístico em Python puro (mínimo, máximo, média, mediana e desvio padrão).

#### Resultado validado (`sbc_port_scanner_new.py`)

```text
[Rodada 1] Alvo: SRV-APP (VLAN 30) (10.10.30.10)
Portas configuradas (6): [21, 22, 23, 80, 443, 3389]
----------------------------------------------------------------
  [FILTERED/CLOSED] TCP/21    | timeout (2000ms)
  [FILTERED/CLOSED] TCP/22    | timeout (2000ms)
  [FILTERED/CLOSED] TCP/23    | timeout (2000ms)
  [OPEN]            TCP/80    |  100ms | Banner: Sem banner
  [OPEN]            TCP/443   |  100ms | Banner: Sem banner
  [FILTERED/CLOSED] TCP/3389  | timeout (2000ms)
----------------------------------------------------------------
Resumo do Alvo:
  Total testado  : 6 portas
  Abertas        : 2 (33.3%) -> [80, 443]
  Filtradas/Fech.: 4 (66.7%)
  Duracao rodada : 10.80s
  Latencia OPEN  : min=100ms | max=100ms | media=100.0ms | mediana=100.0ms | dp=0.0ms

[Rodada 1] Alvo: R1-EDGE MGMT (VLAN 10) (10.10.10.1)
Portas configuradas (4): [21, 22, 23, 80]
----------------------------------------------------------------
  [FILTERED/CLOSED] TCP/21    | timeout (2000ms)
  [FILTERED/CLOSED] TCP/22    | timeout (2000ms)
  [FILTERED/CLOSED] TCP/23    | timeout (2000ms)
  [FILTERED/CLOSED] TCP/80    | timeout (2000ms)
----------------------------------------------------------------
Resumo do Alvo:
  Total testado  : 4 portas
  Abertas        : 0 (0.0%) -> []
  Filtradas/Fech.: 4 (100.0%)
  Duracao rodada : 8.40s

RESUMO ESTATISTICO GLOBAL (1 rodada(s))
  Sondagens totais  : 10
  Total OPEN        : 2 (20.0%)
  Total FILTERED    : 8 (80.0%)
  Tempo por rodada  : min=19.20s | max=19.20s | media=19.20s | mediana=19.20s | dp=0.00s
  Latencia OPEN     : min=100ms | max=100ms | media=100.0ms | mediana=100.0ms | dp=0.0ms
```

* **Auditoria Blue Team:** a varredura confirmou exposição restrita a `TCP/80` e `TCP/443` no `SRV-APP` (`33,3%` das portas testadas) e `100%` de bloqueio sobre a interface de gerência do `R1-EDGE`, em total aderência aos contadores da `ACL-CORP-IN` (`deny ip any 10.0.0.0/8`).
* **Notas técnicas de limitação do simulador (`SBC-PT` / `Server-PT`):**
  * **Banner Grabbing em Camada 7:** o servidor HTTP simulado do `Server-PT` processa apenas PDUs HTTP internos do Packet Tracer, ignorando requisições textuais enviadas via `TCPClient.send()`, o que explica o retorno `Sem banner` em `TCP/80` (já em `TCP/443`, a ausência de texto claro é esperada por depender de *handshake* TLS).
  * **Granularidade de latência:** como o RTT interno do simulador é inferior a 1 ms e a leitura ocorre em ciclos de *polling* (`STEP_MS = 100 ms`), todas as conexões aceitas fecham no primeiro ciclo (`100 ms`, `dp = 0.0 ms`), diferentemente de benchmarks com *sockets* reais em ambientes virtualizados.

![Resultado do Scanner Python no SBC-PT](docs/evidencias/03-sbc-port-scan.png)

## Estrutura do Repositório

* `topology/` — Projeto completo do Cisco Packet Tracer (`.pkt`).
* `configs/` — Arquivos `running-config` exportados de `R1-EDGE`, `SW-CORE-01` e `ISP`.
* `scripts/`
  * `sbc_port_scanner.py` — Scanner TCP inicial em Python para a API nativa do `SBC-PT` (`v1.0.0`).
  * `sbc_port_scanner_new.py` — Versão expandida inspirada no `Py_Scanner`, com *parser* de faixas de portas, tentativa de *Banner Grabbing*, suporte a múltiplas rodadas e resumo estatístico (`v1.1.0`).
* `docs/evidencias/` — Capturas de tela da topologia, violação de Port Security, varredura e contadores de auditoria.

## Como Reproduzir

1. Abra `topology/enterprise-hardening-lab.pkt` no **Cisco Packet Tracer**.
2. Confirme o modo **Realtime** no canto inferior direito.
3. Credenciais administrativas do laboratório (uso exclusivo em lab): usuário `netadmin` / senha `NetAdmin#2026` (SSHv2 a partir do `PC-MGMT`).