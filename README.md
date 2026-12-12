# VoIP PCAP Auditor

Ferramenta de auditoria técnica para arquivos de captura de rede (`.pcap` e `.pcapng`) voltada a engenheiros de Telecom, NOC e VoIP. Utiliza o motor nativo **`tshark`** para correlacionar sinalização **SIP**, atributos **SDP** e mídia **RTP**, oferecendo uma CLI ergonômica (`voip-audit`) e um painel web interativo em **Streamlit**.

![Painel Web - VoIP PCAP Auditor](docs/images/painel-web.png)

---

## Estrutura do Repositório

```text
.
├── pyproject.toml               # Empacotamento e comando global `voip-audit`
├── requirements.txt             # Dependências Python (streamlit, pandas, rich)
├── Dockerfile                   # Imagem Linux pronta com Python 3.11 + tshark
├── docker-compose.yml           # Deploy rápido (web + volumes pcaps/relatorios)
├── docs/images/                 # Capturas de tela da documentação
├── pcaps/                       # Coloque aqui suas capturas .pcap / .pcapng
├── relatorios/                  # Destino automático para relatórios exportados
├── src/
│   └── voip_auditor/
│       ├── __init__.py          # API pública do pacote
│       ├── __main__.py          # Permite `python -m voip_auditor`
│       ├── models.py            # Dataclasses e exceções
│       ├── engine.py            # Extração tshark, correlação SDP↔RTP, MOS e Mermaid
│       ├── reports.py           # Geradores Markdown, HTML e JSON
│       ├── cli.py               # Interface de terminal interativa e atalhos curtos
│       └── web.py               # Painel visual Streamlit
└── tests/
    └── test_auditor.py          # Suíte de testes automatizados
```

---

## Instalação Rápida

### 1. Instale o `tshark` (Wireshark CLI)
- **Debian / Ubuntu:** `sudo apt update && sudo apt install -y tshark`
- **RHEL / Rocky / Fedora:** `sudo dnf install -y wireshark-cli`
- **macOS:** `brew install wireshark`
- **Windows:** Instale o [Wireshark](https://www.wireshark.org/download.html) com o componente *TShark* (o motor detecta automaticamente `C:\Program Files\Wireshark\tshark.exe`).

### 2. Instale o pacote no ambiente Python (3.10+)
```bash
python -m venv .venv

# Linux / macOS:
source .venv/bin/activate

# Windows (PowerShell):
.\.venv\Scripts\Activate.ps1

pip install -e .
```

### 3. Valide o ambiente
```bash
voip-audit doctor
```

> **Windows sem `.venv`:** se o `pip` instalar em modo usuário (`AppData\Roaming\Python\Python3xx\Scripts`), feche e reabra o terminal após adicionar essa pasta ao `PATH`, ou execute diretamente com `python -m voip_auditor`.

---

## Uso no Terminal (`voip-audit`)

Após `pip install -e .`, o comando curto **`voip-audit`** (e o alias `voip-auditor`) fica disponível em qualquer pasta:

### Fluxo zero-atrito (seletor automático)
Coloque seus arquivos em `./pcaps/` (ou no diretório atual) e rode apenas:
```bash
voip-audit
```
O auditor lista os arquivos `.pcap`/`.pcapng` encontrados e permite escolher pelo número.

### Comandos e atalhos principais

| Comando | O que faz |
| --- | --- |
| `voip-audit captura.pcap` | Análise completa (resumo de chamadas, alertas e tabela RTP/MOS) |
| `voip-audit captura.pcap -e` | Filtra apenas chamadas com falhas SIP, alertas de áudio/NAT/ACK ou `MOS < 3.5` |
| `voip-audit captura.pcap -i` | Abre o **modo explorador interativo** (inspecione qualquer chamada pelo número, veja SIP cronológico + Mermaid e exporte relatórios sem reler o PCAP) |
| `voip-audit captura.pcap -c <termo>` | Filtra e detalha chamada(s) por trecho do `Call-ID`, `From` ou `To`, exibindo sinalização SIP passo a passo e diagrama Mermaid |
| `voip-audit captura.pcap -m` | Exporta relatório Markdown automaticamente para `relatorios/<nome>.md` (ou passe `-m caminho.md`) |
| `voip-audit captura.pcap -H` | Exporta relatório HTML para operadora em `relatorios/<nome>.html` (ou passe `-H caminho.html`) |
| `voip-audit captura.pcap --mermaid` | Imprime os diagramas Mermaid diretamente no terminal |
| `voip-audit captura.pcap --json` | Saída estruturada em JSON para integração com scripts/`jq` |
| `voip-audit ./pcaps/` | Lista os arquivos da pasta e permite escolher qual auditar |
| `voip-audit web` | Sobe o painel visual Streamlit (`--port 8501`) |
| `voip-audit doctor` | Checa Python, `tshark` e bibliotecas instaladas |

> Também funciona sem instalação de scripts via `PYTHONPATH=src python -m voip_auditor`.

---

## Painel Web (Streamlit)

Inicie diretamente pela CLI:
```bash
voip-audit web
```
*(ou via `streamlit run src/voip_auditor/web.py`)*

Acesse em `http://localhost:8501` para arrastar arquivos `.pcap`/`.pcapng`, filtrar chamadas com problemas, analisar a tabela interativa de streams RTP/MOS, copiar diagramas Mermaid e baixar relatórios `.md` e `.html`.

---

## Deploy com Docker

### Subir o Painel Web
```bash
docker compose up -d --build
```
Acesse em `http://<IP-DO-SERVIDOR>:8501`.

### Executar a CLI dentro do container
Com seus arquivos em `./pcaps/`:
```bash
# Análise rápida filtrando apenas erros
docker compose run --rm voip-auditor voip-audit pcaps/captura.pcap -e

# Exportar Markdown e HTML diretamente para ./relatorios/ no host
docker compose run --rm voip-auditor voip-audit pcaps/captura.pcap -m -H

# Modo interativo no container
docker compose run --rm -it voip-auditor voip-audit pcaps/captura.pcap -i
```

---

## Diagnósticos Incluídos

- **Agrupamento por `sip.Call-ID`** com separação automática de sinalização de controle saudável (`OPTIONS` e `REGISTER`).
- **Falta de `ACK`** após `200 OK` de `INVITE` (risco de queda em ~32s por Timer H / NAT).
- **One-way Audio / Bloqueio de Mídia** via cruzamento SDP (`c=` + `m=audio`) ↔ destinos efetivos RTP.
- **IP Privado (RFC1918) no SDP** em cenários de falha de NAT ou SIP ALG ativo.
- **Falhas SIP** (`4xx`, `5xx`, `6xx`).
- **MOS (1.0 a 4.5)** via Modelo E (**ITU-T G.107**): *Excelente (`>= 4.0`)*, *Aceitável (`3.5 – 3.99`)* e *Degradada (`< 3.5`)*.
- **Diagrama SIP Ladder (Mermaid)** pronto para colar em Jira, Confluence, GitLab ou GitHub.

---

## Testes

```bash
python -m unittest discover -s tests -v
```
