# Diagnóstico de Sensores — ETAPA 3 (Sem Instalação de Novos Drivers)

**Data:** 2026-11-28  
**Equipamento:** ASUS TUF Gaming F15 FX507VU (BIOS `FX507VU.329`, Intel Core i7-13620H, NVIDIA RTX 4050 Laptop GPU, 2x SSD NVMe WD SN740 / WDC SN530)  
**Condições de execução:**
- **Sem elevação** (`is_admin = false`)
- **Sem instalação de drivers** (nem PawnIO, nem WinRing0)
- **HVCI / Integridade de Memória:** mantido **HABILITADO**
- **Operações no EC ASUS:** estritamente **somente leitura (`DSTS`)**, nenhuma escrita (`DEVS`)
- **Estabilidade:** cada sonda rodou em processo isolado com watchdog de timeout (`18–20 s`) e duas passagens separadas por `2 s` para validar atualização real dos valores.

---

## 1. Matriz Completa de Sensores Testados

| Origem / Interface | Sensor | Pass 1 | Pass 2 (+2 s) | Unidade | Atualização Real? | Status | Observação / Erro Exato |
|---|---|---:|---:|---|---|---|---|
| **`\\.\ATKACPI` (`GENERIC_READ`, `DSTS 0x00110013`)** | **CPU Fan RPM** | `4700` (`0x0001002F`) | `4500` (`0x0001002D`) | RPM | **Sim (dinâmico)** | **AVAILABLE** | Driver oficial ASUS (`AsusWmiAcpi.sys`), funciona sem elevação |
| **`\\.\ATKACPI` (`GENERIC_READ`, `DSTS 0x00110014`)** | **GPU Fan RPM** | `0` (`0x00010000`) | `0` (`0x00010000`) | RPM | **Sim (bit presente)** | **AVAILABLE** | `present_bit=true`; GPU ociosa (~48–54 °C, modo 0 RPM) |
| **`\\.\ATKACPI` (`GENERIC_READ`, `DSTS 0x00110031`)** | **Mid Fan RPM** | `null` | `null` | RPM | Não | **NOT_SUPPORTED** | `win32_error = 1` (`ERROR_INVALID_FUNCTION`); FX507VU tem 2 ventoinhas |
| **`\\.\ATKACPI` (`GENERIC_READ`, `DSTS 0x00120094`)** | **CPU Temperature (EC)** | `80` (`0x00010050`) | `72` (`0x00010048`) | °C | **Sim (dinâmico)** | **AVAILABLE** | Temperatura da CPU reportada pelo EC ASUS (correlacionou diretamente com queda da CPU Fan de 4700 -> 4500 RPM) |
| **`\\.\ATKACPI` (`GENERIC_READ`, `DSTS 0x00120075`)** | **Thermal Throttle Policy** | `3` (`0x00010003`) | `3` (`0x00010003`) | código | Estático (perfil) | **AVAILABLE** | Indica perfil térmico ativo no EC ASUS |
| **WMI `root\wmi:AsusAtkWmi_WMNB`** | Classe e método `DSTS` | — | — | — | — | **UNAVAILABLE (sem elevação)** | Classe encontrada (`methods` inclui `DSTS`), mas `Get-CimInstance` retornou `Acesso negado` sem elevação |
| **NVIDIA NVML (`nvml.dll`, principal)** | GPU Core Temp | `50–54` | `50–54` | °C | **Sim** | **AVAILABLE** | Validado na Etapa 2 (`rc=0`) |
| **NVIDIA NVML (`nvml.dll`, principal)** | GPU Package Power | `1.52–2.50` | `1.52–2.50` | W | **Sim** | **AVAILABLE** | Validado na Etapa 2 (`rc=0`) |
| **NVIDIA NVML (`nvml.dll`, principal)** | GPU Util / Mem Util / VRAM / Clocks | `0% / 0% / 221 MiB / 210 & 405` | dinâmico | %, MiB, MHz | **Sim** | **AVAILABLE** | Validado na Etapa 2 |
| **NVIDIA NVML (`nvml.dll`, principal)** | GPU Fan Speed / Power Limit | `null` | `null` | %, W | Não | **NOT_SUPPORTED** | `NVML_ERROR_NOT_SUPPORTED` (`rc=3`) — ventoinha controlada pelo EC ASUS |
| **LHM 0.9.6 (sem driver, sem admin)** | RTX 4050 `GPU Hot Spot` | `57.281` | `57.219` | °C | **Sim (dinâmico)** | **AVAILABLE** | Sensor adicional via NVAPI sem driver kernel |
| **LHM 0.9.6 (sem driver, sem admin)** | RTX 4050 `GPU Memory Junction` | `56.0` | `56.0` | °C | **Sim** | **AVAILABLE** | Via NVAPI sem driver kernel |
| **LHM 0.9.6 (sem driver, sem admin)** | RTX 4050 `GPU Core Voltage` | `0.625` | `0.625` | V | **Sim** | **AVAILABLE** | Via NVAPI sem driver kernel |
| **LHM 0.9.6 (sem driver, sem admin)** | RTX 4050 `GPU PCIe Rx/Tx` + D3D Loads | `299008 B/s` | `0 B/s` | B/s, % | **Sim (dinâmico)** | **AVAILABLE** | Via NVAPI/D3D |
| **LHM 0.9.6 (sem driver, sem admin)** | Intel UHD Graphics `Core Clock` / `Voltage` / `D3D 3D Load` / `Shared Mem` | `100 MHz` / `0.255 V` / `7.51%` / `1336 MiB` | `100 MHz` / `0.255 V` / `8.51%` / `1332 MiB` | MHz, V, %, MiB | **Sim (dinâmico)** | **AVAILABLE** | iGPU monitorável sem driver kernel (`GPU Power` retornou `0.0 W` — descartado) |
| **LHM 0.9.6 (sem driver, sem admin)** | Bateria `GA50358` (Voltage, Charge, Capacities, Degradation) | `16.394 V` / `80%` / `10.52%` | `16.396 V` / `80%` / `10.52%` | V, %, mWh | **Sim (dinâmico)** | **AVAILABLE** | Leitura nativa de bateria |
| **LHM 0.9.6 (sem driver, sem admin)** | CPU Intel i7-13620H `Temperature` (Package, Core Max/Avg, P-Core 1–6, E-Core 1–4) | `None` | `None` | °C | Não | **UNAVAILABLE** | Requer leitura MSR (driver kernel compatível com HVCI, ex.: PawnIO) |
| **LHM 0.9.6 (sem driver, sem admin)** | CPU Intel i7-13620H `Clock` (P-Core 1–6, E-Core 1–4) | `None` | `None` | MHz | Não | **UNAVAILABLE** | Requer acesso MSR |
| **LHM 0.9.6 (sem driver, sem admin)** | CPU Intel i7-13620H `Power` (Package, Cores, Memory, Platform) | `0.0` | `0.0` | W | Não (falso zero) | **UNAVAILABLE** | Retorna `0.0 W` fixo sem acesso MSR RAPL — **não deve ser tratado como leitura válida** |
| **LHM 0.9.6 (sem driver, sem admin)** | Motherboard / SuperIO / Storage NVMe | (0 sensores) | (0 sensores) | — | Não | **UNAVAILABLE** | Sem acesso a SuperIO/NVMe SMART sem elevação/driver |
| **Windows CIM (`ProcessorInformation`)** | CPU Base Freq / `% Max Freq` / `% Performance` | `2400 MHz` / `76%` / `174%` | — | MHz, % | **Sim** | **AVAILABLE** | Permite derivar frequência efetiva Turbo (~`4176 MHz`) sem elevação |
| **Windows CIM (`ThermalZoneInformation`)** | `\_TZ.TZ00` | `27.85` (`301 K`) | `27.85` (`301 K`) | °C | **Não (estático/dummy)** | **UNAVAILABLE (não confiável)** | Valor fixo de 301 K (27,85 °C) típico de DSDT ACPI — não reflete CPU real |
| **WMI `root\wmi:MSAcpi_ThermalZoneTemperature`** | Zonas térmicas ACPI | — | — | °C | — | **UNAVAILABLE (sem elevação)** | Retornou `Acesso negado` sem elevação |
| **Windows Storage (`Get-StorageReliabilityCounter`)** | NVMe Temp & Wear (`WD PC SN740`, `WDC PC SN530`) | `null` | `null` | °C, % | — | **UNAVAILABLE (sem elevação)** | Erro CIM de acesso sem elevação (NVMe SMART exige Admin/`LocalSystem`) |
| **SMBIOS (`Win32_TemperatureProbe`, `Win32_Fan`)** | Sondas SMBIOS | `null` | `null` | — | Não | **NOT_SUPPORTED** | Firmware não popula `CurrentReading` nem `DesiredSpeed` |

---

## 2. Principais Conclusões Técnicas

1. **Grande descoberta prática sem instalar nenhum driver:**  
   A interface oficial da ASUS **`\\.\ATKACPI`** (`AsusWmiAcpi.sys`, já presente no sistema) abriu com **`GENERIC_READ` sem elevação** e entregou em tempo real, com atualização confirmada em 2 segundos:
   - **CPU Fan RPM** (`4700 -> 4500 RPM`)
   - **GPU Fan RPM** (`0 RPM`, sensor presente e funcional)
   - **CPU Temperature (EC)** (`80 -> 72 °C`, variando junto com a rotação da ventoinha!)
   - **Thermal Throttle Policy** (`3`)

   Isso significa que **já é possível investigar a correlação CPU/Processos <-> Temperatura CPU (EC) <-> CPU/GPU Fan RPM <-> GPU NVML sem instalar PawnIO, WinRing0 ou qualquer driver de terceiros**, mantendo HVCI 100% intacto!

2. **Sensores que ainda ficam de fora sem novos drivers:**
   - **Temperatura individual por núcleo da CPU** (P-Core #1–#6, E-Core #1–#4) e **Potência RAPL da CPU (Watts)**: exigem leitura de MSR (via PawnIO no LibreHardwareMonitor 0.9.6).
   - **Clocks individuais por P-Core/E-Core**: exigem MSR (embora `ProcessorInformation` já entregue clock efetivo agregado com Turbo Boost sem elevação!).
   - **Temperatura SMART dos SSDs NVMe (`WD SN740` / `WDC SN530`)**: requerem elevação (`LocalSystem` / Admin) — ou seja, **poderão funcionar nativamente quando o `MonitorEngine` rodar como Serviço `LocalSystem` na Etapa 4, sem instalar nenhum driver adicional!**

3. **Sobre `LibreHardwareMonitorLib` vs. custo de memória (8 GB RAM):**
   - Sem PawnIO, o `LibreHardwareMonitorLib 0.9.6` só acrescenta sensores extras reais de **GPU Hot Spot / Memory Junction / Voltage (NVAPI)**, **Intel UHD iGPU** e **Bateria**, ao custo de carregar o runtime `.NET` (`coreclr` + `pythonnet`) dentro do `MonitorEngine` (o que adiciona ~35–55 MB de RAM).
   - Já o coletor direto em Python puro **`NVML + \\.\ATKACPI + Windows Perf/Storage`** não precisa carregar `.NET` na memória do `MonitorEngine` caso você opte por não usar PawnIO — mantendo o `MonitorEngine` em ~60 MB RSS!
