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

Executado o script [`scripts/sbc_port_scanner.py`](scripts/sbc_port_scanner.py) a partir da VLAN 20 (`CORP`) contra `SRV-APP` (`21, 22, 23, 80, 443, 3389`) e `R1-EDGE MGMT` (`22, 23, 80`):

* **`SRV-APP (10.10.30.10)`:** apenas `TCP/80` e `TCP/443` retornaram `[OPEN]`; demais portas `[FILTERED/CLOSED]`.
* **`R1-EDGE (10.10.10.1)`:** todas as portas retornaram `[FILTERED/CLOSED]`.
* **Auditoria Blue Team:** na `ACL-CORP-IN`, `deny ip any 10.0.0.0 0.255.255.255` saltou de `52` para **`150 matches`**, comprovando o descarte ativo dos pacotes `SYN` e retransmissões da varredura.

![Resultado do Scanner Python no SBC-PT](docs/evidencias/03-sbc-port-scan.png)

## Estrutura do Repositório

* `topology/` — Projeto completo do Cisco Packet Tracer (`.pkt`).
* `configs/` — Arquivos `running-config` exportados de `R1-EDGE`, `SW-CORE-01` e `ISP`.
* `scripts/` — Scanner TCP em Python desenvolvido para o módulo `tcp` do `SBC-PT`.
* `docs/evidencias/` — Capturas de tela da topologia, violação de Port Security, varredura e contadores de auditoria.

## Como Reproduzir

1. Abra `topology/enterprise-hardening-lab.pkt` no **Cisco Packet Tracer**.
2. Confirme o modo **Realtime** no canto inferior direito.
3. Credenciais administrativas do laboratório (uso exclusivo em lab): usuário `netadmin` / senha `NetAdmin#2026` (SSHv2 a partir do `PC-MGMT`).