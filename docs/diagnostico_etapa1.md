# Diagnóstico de Ambiente — ETAPA 1 (Windows System Monitor)

**Data da coleta:** 2026-11-28  
**Workspace:** `c:\Users\elito\OneDrive\Documentos\Dev\system_monitor`  
**Escopo:** Diagnóstico somente leitura do ambiente, hardware, drivers, sensores, ETW e definição da arquitetura antes de qualquer implementação.

---

## 0. Incidente no Diagnóstico Anterior (`task-24`)

- **Estado encontrado:** A tarefa em segundo plano `task-24` (`python probe_env.py`) ainda estava `RUNNING` sem saída no log (bufferização padrão do `stdout` sem `-u`).
- **Ação executada:** A tarefa foi encerrada com segurança via `manage_task (kill)` e confirmada como inativa (`No background tasks are currently running`).
- **Causa provável do bloqueio:** O script combinou inicialização dupla do CoreCLR (`clr_loader.get_coreclr()` seguido de `pythonnet.load("coreclr")`) e chamadas `ctypes` adicionais da `nvml.dll` no mesmo processo. Ao isolar cada verificação com `python -u` e watchdog `daemon=True` de 10 s, **todas** as verificações concluíram em poucos segundos com código de saída `0`.

---

## 1. Diagnóstico do Ambiente (Dados Reais Coletados)

### 1.1 Sistema Operacional e Hardware
| Item | Valor Coletado | Fonte |
|---|---|---|
| **Sistema Operacional** | Windows 11 Build `10.0.26300` (AMD64) | `platform` |
| **Fabricante / Modelo** | `ASUSTeK COMPUTER INC.` / `ASUS TUF Gaming F15 FX507VU_FX507VU` | Registro `HARDWARE\DESCRIPTION\System\BIOS` |
| **Placa-mãe / BIOS** | `FX507VU` / BIOS `FX507VU.329` (`02/04/2025`) | Registro BIOS |
| **CPU** | `13th Gen Intel(R) Core(TM) i7-13620H` — 10 núcleos físicos, 16 lógicos | Registro + `psutil` |
| **Frequência CPU (psutil)** | `current=1520.0 MHz`, `max=2400.0 MHz` (base clock reportado pelo Windows) | `psutil.cpu_freq()` |
| **RAM** | `7.63 GB` utilizáveis (`6.47 GB` em uso / `84.7%`, `1.16 GB` livre no momento da leitura) | `psutil.virtual_memory()` |
| **GPU Dedicada** | `NVIDIA GeForce RTX 4050 Laptop GPU` (6141 MiB VRAM), Driver `621.01` | `nvidia-smi` + `nvml.dll` |
| **Partições** | `C:\` (NTFS), `D:\` (NTFS) | `psutil.disk_partitions()` |
| **Interfaces de Rede** | `Ethernet`, `Wi-Fi`, `Conexão de Rede Bluetooth`, `Loopback`, `Conexão Local* 9/10` | `psutil.net_if_stats()` |
| **Último Boot** | `2026-11-28 20:18:18` | `psutil.boot_time()` |

### 1.2 Toolchain, Runtimes e Bibliotecas
| Componente | Estado | Detalhes |
|---|---|---|
| **Python** | Instalado | `Python 3.14.5` (64-bit, `C:\Python314\python.exe`) |
| **uv** | Instalado | `C:\Users\elito\.local\bin\uv.exe` |
| **Git** | Instalado | `C:\Program Files\Git\cmd\git.exe` |
| **.NET Runtimes** | Instalados | `.NETCore.App` `8.0.21`, `8.0.27`, `10.0.9`; `WindowsDesktop.App` `8.0.27`, `10.0.9`; `.NET Framework 4.8.1` (`Release 0x82718`) |
| **.NET SDK** | Ausente | `dotnet --list-sdks` vazio (não há compilador C# local) |
| **pythonnet / clr_loader** | Funcionando | `pythonnet 3.1.0` carregou `coreclr` (`.NET 10.0.9`) em Python 3.14.5 com sucesso |
| **Pacotes Python já presentes** | Parcial | `psutil 7.2.2`, `pythonnet 3.1.0`, `matplotlib 3.11.0`, `fastapi 0.141.1`, `uvicorn 0.52.4`, `numpy 2.4.6`, `pandas 3.0.3`, `pytest 9.1.1`, `ruff`, `mypy` |
| **Pacotes ainda ausentes** | A instalar em `.venv` | `PySide6`, `pyqtgraph`, `nvidia-ml-py`, `pywin32`, `PyInstaller`, cliente ETW |
| **Ferramentas Windows** | Disponíveis | `wpr.exe`, `wevtutil.exe`, `logman.exe`, `sc.exe`, `schtasks.exe` |

### 1.3 Segurança, Privilégios e Drivers ASUS / Hardware
| Item | Estado Real | Impacto Técnico |
|---|---|---|
| **Privilégios do terminal atual** | `Admin: False` + Sandbox restrito | Processos, WMI/CIM, SCM, Event Log e handles de dispositivo ficam restritos no sandbox |
| **HVCI (Integridade de Memória)** | **HABILITADO (`Enabled = 0x1`)** | **Bloqueia `WinRing0x64.sys`** (driver antigo do LibreHardwareMonitor). Exige driver assinado compatível com HVCI (**PawnIO**) |
| **`C:\Windows\System32\nvml.dll`** | Presente e funcional | Leitura direta via `ctypes` retornou `nvmlInit_v2 = 0` |
| **`\\.\ATKACPI`** (`ATKWMIACPIIO` / `AsusWmiAcpi.sys`) | **Presente e ativo no kernel** (`Start=1`), retornou `err=5 (ACCESS_DENIED)` no sandbox | Driver oficial da ASUS já instalado. Fora do sandbox (como Serviço `SYSTEM` ou Admin), é a via padrão para ler **CPU Fan RPM** e **GPU Fan RPM** do EC nos ASUS TUF (`DSTS 0x00110013` / `0x00110014`) |
| **`\\.\AsIO3`** (`Asusgio3`) | Serviço registrado (`Start=1`), handle `err=2 (NOT_FOUND)` | Driver auxiliar da ASUS (não necessário se usarmos `ATKACPI` + PawnIO) |
| **`\\.\PawnIO`** | Não instalado (`err=2`) | Necessário instalar/integrar PawnIO assinado se quisermos sensores MSR/CPU Temp/Package Power via LibreHardwareMonitor com HVCI ativo |
| **`\\.\WinRing0_1_2_0`** | Não instalado (`err=2`) | **Não utilizar** (bloqueado por HVCI e detectado pelo Defender como driver vulnerável) |
| **Serviços ASUS detectados (19 entradas)** | Maioria `Start=2` (Automatic) | `ArmouryCrateService`, `ArmouryCrateControlInterface`, `ASUSOptimization`, `ASUSSystemAnalysis`, `ASUSSystemDiagnosis`, `ASUSSoftwareManager`, `ASUSSwitch`, `AsusAppService`, `AsusCertService`, `ROG Live Service`, `AsusROGLSLService`, `asus`/`asusm` — iniciam no boot **antes do login** |

---

## 2. Sensores Validados vs. Pendentes de Validação Elevada

| Categoria | Sensor / Métrica | Status Atual | Fonte / Observação |
|---|---|---|---|
| **GPU NVIDIA** | Temperatura (`50 °C`) | **Disponível (validado)** | `nvml.dll` (`rc=0`) |
| **GPU NVIDIA** | Potência (`1.52–2.50 W`) | **Disponível (validado)** | `nvml.dll` (`rc=0`) |
| **GPU NVIDIA** | Utilização GPU / Memória (`0% / 0%`) | **Disponível (validado)** | `nvidia-smi` / `nvml.dll` |
| **GPU NVIDIA** | VRAM usada / total (`104 / 6141 MiB`) | **Disponível (validado)** | `nvidia-smi` / `nvml.dll` |
| **GPU NVIDIA** | Clocks GPU / Memória (`210 / 405 MHz`) | **Disponível (validado)** | `nvidia-smi` / `nvml.dll` |
| **GPU NVIDIA** | Fan Speed via NVML | **Não suportado (`rc=3`)** | Confirmado: RTX 4050 Laptop não reporta ventoinha via NVML; o controle é do EC da ASUS |
| **GPU NVIDIA** | Power Limit via NVML | **Indisponível (`[N/A]`)** | Limitação do driver/VBIOS mobile |
| **CPU** | Uso total e por núcleo (16 lógicos) | **Disponível (validado)** | `psutil` |
| **CPU** | Frequência atual (psutil) | **Disponível com ressalva** | `psutil.cpu_freq()` lê base/atual do Windows; clocks reais por P-core/E-core vêm via LibreHardwareMonitor/PDH |
| **CPU** | Temperatura por núcleo / pacote e Potência (RAPL) | **Pendente de teste elevado + PawnIO/LHM** | Exige leitura de MSR (`LibreHardwareMonitorLib` + driver **PawnIO** compatível com HVCI) |
| **Ventoinhas (EC ASUS)** | CPU Fan RPM e GPU Fan RPM | **Pendente de teste fora do sandbox** | `\\.\ATKACPI` existe (`err=5` no sandbox). Testar IOCTL `DSTS` (`0x00110013` / `0x00110014`) e WMI `root\wmi:AsusAtkWmi_WMNB` fora do sandbox na Etapa 3 |
| **RAM** | Total, usada, disponível, percentual | **Disponível (validado)** | `psutil.virtual_memory()` |
| **Disco / Rede / Processos globais** | I/O por disco, conexões com PID, todos os processos do sistema | **Bloqueado apenas no sandbox** | No sandbox: `procs=3`, `disk_io=[]`, `GetExtendedTcpTable failed`, `swap_memory` PDH erro. Fora do sandbox (usuário normal / `SYSTEM`) são nativamente acessíveis |
| **ETW / Event Log** | `Microsoft-Windows-Kernel-Process` (`{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}`), Event Log `System` / `Diagnostics-Performance` | **Provedor confirmado; leitura bloqueada no sandbox** | Exige privilégio de Administrador / `SYSTEM` (ou grupo `Performance Log Users`) |

---

## 3. Limitações Técnicas Identificadas

1. **HVCI (Integridade de Memória) habilitado (`Enabled = 1`)**: inviabiliza o driver legado `WinRing0x64.sys` do LibreHardwareMonitor. Para acessar temperatura/potência da CPU Intel i7-13620H sem desabilitar a segurança do Windows 11, será necessário usar **LibreHardwareMonitor v0.9.5+ com PawnIO** (driver assinado compatível com HVCI) e, como complemento nativo para ventoinhas ASUS, acesso direto somente-leitura ao driver oficial já instalado **`\\.\ATKACPI`** (`AsusWmiAcpi.sys`).
2. **NVML não fornece RPM de ventoinha na RTX 4050 Laptop (`NVML_ERROR_NOT_SUPPORTED`)**: comportamento esperado em notebooks ASUS; o RPM das duas ventoinhas (CPU e GPU) vem do Embedded Controller (EC) via ACPI/WMI da ASUS, não da NVIDIA. Caso o EC bloqueie leitura em algum estado (ex.: GPU em D3cold / sleep), o sensor será marcado explicitamente como `Indisponível` — e o Dashboard oferecerá botão para o usuário registrar manualmente um marcador de evento *"Ventoinha acelerou"* para correlação temporal.
3. **Memória RAM física de 8 GB (7,63 GB utilizáveis, ~85% já em uso)**: restringe fortemente o orçamento de memória do `MonitorEngine` (meta: `< 40–60 MB` RSS contínuo) e do `Dashboard` (`< 120–150 MB` quando aberto).
4. **Python 3.14.5**: versão muito recente; antes de fixar o ambiente virtual (`.venv`), é necessário validar disponibilidade de wheels binários compatíveis de `PySide6`, `PyInstaller`, `pywin32`, `pyqtgraph` e `nvidia-ml-py` (caso algum não possua wheel para 3.14, `uv` permite criar `.venv` isolado com Python 3.12/3.13 sem mexer no Python global do sistema).
5. **Isolamento do sandbox atual**: impede validar WMI/CIM, `wevtutil`, `ATKACPI`, lista completa de processos `SYSTEM` e sessão ETW de kernel de dentro do sandbox. Esses testes de integração real precisarão rodar fora do sandbox (com permissão explícita) ou via execução elevada do serviço na máquina.
6. **Diferença de visibilidade de processos protegidos (PPL)**: mesmo como `LocalSystem`, processos Protected Process Light (ex.: `MsMpEng.exe` / Defender, `csrss.exe`, `Registry`) podem restringir abertura de handle para leitura de `cmdline` ou assinatura — nesses casos, o Engine registrará os metadados disponíveis (PID, PPID, nome, CPU via `NtQuerySystemInformation`/ETW) sem falhar.
7. **Sem .NET SDK instalado**: usar `LibreHardwareMonitorLib.dll` via `pythonnet` (`coreclr`, já validado no ambiente) evita precisar compilar código C#.

---

## 4. Estratégia para Processos de Curta Duração e Boot

Nenhum mecanismo isolado entrega todas as métricas. A estratégia combina **três fontes complementares**, deixando explícito no banco de dados qual fonte originou cada dado:

| Fonte | O que entrega com precisão | O que NÃO entrega sozinha |
|---|---|---|
| **ETW Real-Time (`Microsoft-Windows-Kernel-Process`, keyword `0x10`)** | Eventos de **criação (`EventID 1`)** e **encerramento (`EventID 2`)** em tempo real com timestamp de alta precisão (QPC/100 ns), PID, PPID, nome da imagem, linha de comando (quando disponível), SessionID, exit code — captura processos que duram **< 50 ms** entre ciclos de polling | Não fornece % instantânea de CPU/RAM/GPU/Disco em cada segundo |
| **Polling de alta eficiência (`psutil` + `NVML` + `LHM`/`ATKACPI`)** | Uso de CPU%, RAM (RSS/working set), leitura/escrita de disco por processo, conexões de rede por PID, GPU VRAM/utilização, temperaturas, potência e RPM | Pode perder processos que nascem e morrem entre dois intervalos (ex.: 1–2 s) |
| **Windows Event Log (`System` + `Diagnostics-Performance/Operational` + `Service Control Manager`)** | Timestamp exato de boot do kernel (`EventID 12` Kernel-General), início de serviços (`7036`/`7040`), logon do usuário (`Winlogon` / `Security 4624`), suspensão/retomada (`Power-Troubleshooter 1` / `Kernel-Power 42`) | Não é amostragem contínua de sensores; serve como âncora temporal para eventos ocorridos **antes** do `MonitorEngine` iniciar |

**Transparência temporal no Boot:**
- O Engine registra dois marcos distintos em cada sessão: `windows_boot_utc` (via `GetTickCount64` / Event Log `Kernel-General 12`) e `engine_start_utc` (momento exato em que a coleta ativa começou).
- Qualquer lacuna entre `windows_boot_utc` e `engine_start_utc` (tipicamente 3–10 s iniciais de kernel/drivers) é explicitamente marcada como *"Pré-inicialização do Engine (reconstruído apenas via Event Log, sem telemetria de sensores)"*.

---

## 5. Arquitetura Recomendada

### 5.1 Serviço do Windows (`LocalSystem`) vs. Tarefa Agendada
**Recomendação técnica: Serviço nativo do Windows (`LocalSystem`, `SERVICE_AUTO_START` com `DelayedAutoStart = False`).**

Justificativa técnica:
- **Início mais cedo no boot:** Serviços `Auto` iniciam na fase de boot do SCM (`services.exe`), **antes da tela de logon (`winlogon.exe`)**, enquanto tarefas agendadas `AtStartup` dependem do serviço `Schedule` já estar pronto e frequentemente atrasam vários segundos.
- **Ciclo de vida gerenciado e recuperação automática:** O SCM reinicia o serviço automaticamente em caso de falha (`sc failure ... reset= 86400 actions= restart/5000/restart/10000/restart/30000`), persiste em logoff/troca de usuário/bloqueio de tela, e recebe notificações nativas de **Suspensão/Retomada (`SERVICE_CONTROL_POWEREVENT`)**, **Logon/Logoff/Lock/Unlock (`SERVICE_CONTROL_SESSIONCHANGE`)** e **Shutdown (`SERVICE_CONTROL_PRESHUTDOWN`)** — resolvendo diretamente a classificação automática de fases da sessão (Boot -> Pré-Login -> Login -> Uso -> Suspensão -> Retomada).
- **Privilégios adequados sem UAC:** Como `LocalSystem`, tem acesso legítimo a ETW de kernel, processos de todos os usuários/SYSTEM, Event Log, `\\.\ATKACPI` e driver PawnIO, sem abrir janelas nem depender de sessão gráfica.
- **Fallback documentado:** Modo console/Tarefa Agendada `SYSTEM` mantido apenas para testes de desenvolvimento e versão portátil.

### 5.2 Separação de Componentes e Comunicação Local
```
+-------------------------------------------------------------------+
|  MonitorEngine.exe (Windows Service - LocalSystem - Headless)     |
|  - Collectors: CPU/RAM/Disk/Net (psutil), GPU (NVML),             |
|    Sensors (LibreHardwareMonitor/PawnIO + ASUS ATKACPI),          |
|    Short-lived Procs (ETW Kernel-Process), Boot/Session (SCM+Evt) |
|  - Correlator & Alert Manager (read-only diagnostics, no killing) |
|  - Async Batch Writer -> SQLite (WAL mode, busy_timeout, pruning) |
|  - Local Read/Control IPC (127.0.0.1 Named Pipe / HTTP local      |
|    autenticado por token local em %ProgramData% com ACL restrita) |
+---------------------------+---------------------------------------+
                            | SQLite WAL (leitura concorrente) + IPC local
                            v
+-------------------------------------------------------------------+
|  WindowsSystemMonitor.exe (Desktop App - PySide6 + pyqtgraph)     |
|  - Tema escuro, gráficos GPU/acelerados leves (pyqtgraph)         |
|  - 7 páginas: Visão Geral, Processos, Hardware, Inicialização,    |
|    Histórico, Diagnóstico (+ marcador manual de fan), Config.     |
|  - Abre e fecha livremente sem afetar o MonitorEngine             |
+-------------------------------------------------------------------+
```

### 5.3 Banco de Dados (SQLite em `%ProgramData%\WindowsSystemMonitor\data\monitor.db`)
- **Modo `WAL` (`PRAGMA journal_mode=WAL`)** + `synchronous=NORMAL`: permite gravação contínua pelo `MonitorEngine` e leitura simultânea sem bloqueios pelo `Dashboard`, com segurança contra queda de energia/reinicialização.
- **Gravação em lote (buffer em memória, flush a cada 5 s ou N eventos)**: reduz drasticamente escritas no SSD e consumo de CPU.
- **Retenção e agregação em camadas**: dados brutos (1–2 s) retidos por período configurável (ex.: 48 h–7 dias) e resumos agregados por minuto mantidos por 30–90 dias + `VACUUM` incremental/rotação para manter o banco compacto.

---

## 6. Plano de Implementação Incremental

| Etapa | Escopo | Critério de Validação |
|---|---|---|
| **Etapa 1 (Atual)** | Diagnóstico do ambiente, sensores, limitações e arquitetura | Aprovação do usuário + decisão sobre Python 3.14 vs `.venv` Python 3.12/3.13 |
| **Etapa 2** | Estrutura do projeto + `MonitorEngine` core (SQLite WAL, CPU, RAM, GPU NVML, Disco, Rede, Processos polling, Logs) | Coleta contínua validada por testes reais, baixo consumo (< 60 MB RAM, < 2% CPU) |
| **Etapa 3** | Sensores avançados: `LibreHardwareMonitorLib` (via `pythonnet` + PawnIO) e `ASUS ATKACPI` (CPU/GPU Fan RPM) com estados explícitos (`Disponível`, `Indisponível`, `Não suportado`, `Falha`) | Validação real fora do sandbox das temperaturas CPU/GPU e RPM das ventoinhas no FX507VU |
| **Etapa 4** | Serviço Windows (`LocalSystem`), captura de boot/sessão (`SCM` + Event Log) e ETW (`Microsoft-Windows-Kernel-Process`) para processos de curta duração | Teste real capturando processos < 100 ms e coleta sobrevivendo a logoff/reinicialização |
| **Etapa 5** | Histórico multi-sessão, motor de correlação temporal, alertas configuráveis, marcador manual de ventoinha e exportação CSV | Validação de consultas históricas (5 min a 24 h+) e detecção de picos/correlações |
| **Etapa 6** | Dashboard desktop completo em PySide6 + pyqtgraph (tema escuro, 7 páginas completas conectadas ao banco real e IPC) | Teste funcional de todas as 7 páginas, abertura/fechamento sem interromper Engine |
| **Etapa 7** | Empacotamento com PyInstaller (`MonitorEngine.exe` e `WindowsSystemMonitor.exe`) com dependências verificadas e fallbacks | Execução dos `.exe` em pasta isolada sem invocar Python diretamente |
| **Etapa 8** | Instalador/Desinstalador (`install.ps1`/`.bat`, `uninstall.ps1`/`.bat`), validação pós-reinicialização real, coleta pré-login e teste de longa duração | Todos os critérios de aceitação da seção 19 validados em uso real |
