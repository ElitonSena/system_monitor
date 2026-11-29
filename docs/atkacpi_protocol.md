# Protocolo de Leitura ASUS ATKACPI (`\\.\ATKACPI`) — Especificação Técnica

**Objetivo:** Documentar formalmente a interface somente-leitura utilizada pelo módulo `AsusAtkAcpiMonitor` no notebook ASUS TUF Gaming F15 FX507VU (e notebooks ASUS compatíveis com `ASUS System Control Interface` / `ATKWMIACPIIO`), garantindo rastreabilidade e segurança operacional.

---

## 1. Dispositivo, Driver e Privilégios

| Parâmetro | Valor | Observação |
|---|---|---|
| **Caminho do dispositivo** | `\\.\ATKACPI` | Exposto pelo driver oficial WHQL da ASUS já instalado no sistema |
| **Driver de kernel** | `ATKWMIACPIIO` (`AsusWmiAcpi.sys`) | Parte do pacote oficial `asussci2.inf` (ASUS System Control Interface) |
| **Modo de abertura (`CreateFileW`)** | `dwDesiredAccess = GENERIC_READ` (`0x80000000`) | **Apenas leitura** — nunca solicita `GENERIC_WRITE` |
| **Compartilhamento** | `FILE_SHARE_READ \| FILE_SHARE_WRITE` (`0x3`) | Não bloqueia o serviço oficial ASUS / Armoury Crate |
| **Disposição** | `OPEN_EXISTING` (`3`) | Nunca cria dispositivo |
| **Compatibilidade HVCI** | 100% compatível | Driver oficial assinado pela ASUS/Microsoft; nenhum driver novo é instalado |
| **Privilégios no FX507VU** | Funciona sem elevação (`Admin: False`) e como `LocalSystem` | Validado em ambiente real na Etapa 3 |

---

## 2. Código IOCTL e Garantia Exclusiva de Leitura

| Campo | Valor | Descrição |
|---|---|---|
| **IOCTL Code** | `0x0022240C` | `CTL_CODE(FILE_DEVICE_UNKNOWN=0x22, Function=0x903, METHOD_BUFFERED=0, FILE_ANY_ACCESS=0)` |
| **Método ACPI invocado** | **`DSTS` (`0x53545344`, ASCII `'D','S','T','S'`)** | **Device Status — operação exclusivamente de consulta (read-only)** |
| **Operações proibidas** | `DEVS` (`0x53564544`), `INIT`, escrita em EC/curvas/perfis | **NÃO implementadas e NÃO permitidas** no código do `WindowsSystemMonitor` |

> **Garantia arquitetural:** `AsusAtkAcpiMonitor` valida que o cabeçalho do buffer de entrada contém exclusivamente `DSTS_MAGIC = 0x53545344` antes de cada chamada `DeviceIoControl`. Nenhum comando de escrita (`DEVS`) existe no módulo.

---

## 3. Layout dos Buffers (Little-Endian)

### Buffer de Entrada (12 bytes — `struct.pack("<III", method_id, arg_len, device_id)`)

| Offset | Tamanho | Tipo | Valor | Significado |
|---:|---:|---|---|---|
| `0x00` | 4 bytes | `uint32` | `0x53545344` | Assinatura ASCII `"DSTS"` (Device Status — leitura) |
| `0x04` | 4 bytes | `uint32` | `4` | Tamanho em bytes do argumento seguinte (`sizeof(uint32)`) |
| `0x08` | 4 bytes | `uint32` | `device_id` | Identificador ACPI do sensor consultado |

### Buffer de Saída (16 bytes alocados; `uint32` principal em `offset 0x00..0x03`)

| Bits | Máscara | Significado |
|---|---|---|
| Bit `16` | `0x00010000` | **`present_bit`**: `1` indica sensor presente e leitura válida retornada pelo firmware ACPI |
| Bits `0..15` | `0x0000FFFF` | **`value_low16`**: valor inteiro sem sinal retornado pelo EC/ACPI |

---

## 4. Tabela de `device_id` Consultados e Interpretação (Validados no FX507VU)

| Sensor | `device_id` | Exemplo Bruto (FX507VU) | `present_bit` | `value_low16` | Fórmula de Conversão | Unidade | Comportamento em Erro / Ausência |
|---|---|---|---|---:|---|---|---|
| **CPU Fan RPM** | `0x00110013` | `0x0001002F` -> `0x0001002D` | `True` | `47` -> `45` | `value_low16 * 100` (`4700` -> `4500`) | RPM | Se `present_bit == False` -> `UNAVAILABLE` (`None`) |
| **GPU Fan RPM** | `0x00110014` | `0x00010000` | `True` | `0` | `value_low16 * 100` (`0`) | RPM | **`present_bit == True` e `val == 0` -> `AVAILABLE` com `0.0 RPM`** (ventoinha parada, distinto de indisponível!) |
| **Mid Fan RPM** | `0x00110031` | `win32_error=1` | `False` | `None` | `value_low16 * 100` | RPM | `ERROR_INVALID_FUNCTION (1)` -> **`NOT_SUPPORTED`** (`None`) |
| **CPU Temperature (EC)** | `0x00120094` | `0x00010050` -> `0x00010048` | `True` | `80` -> `72` | `float(value_low16)` (faixa de sanidade `0..125 °C`) | °C | Fora de faixa ou `present_bit == False` -> `READ_ERROR` / `UNAVAILABLE` |
| **Thermal Throttle Policy** | `0x00120075` | `0x00010003` | `True` | `3` | `float(value_low16)` (código de perfil térmico EC) | code | `present_bit == False` -> `UNAVAILABLE` (`None`) |

---

## 5. Proteções de Estabilidade e Isolamento de Falhas

1. **Encerramento seguro do handle:** O handle Win32 é mantido fechado fora de uso ativo ou fechado deterministicamente em `shutdown()` / `__del__` / context manager, protegido por `threading.RLock`.
2. **Proteção contra travamento (Timeout + Circuit Breaker):** Cada chamada IOCTL tem monitoramento de duração; além disso, se ocorrerem falhas consecutivas de dispositivo (ex.: após suspensão/retomada), o handle é fechado com segurança e a reconexão respeita backoff (`retry_interval_seconds = 30 s`).
3. **Execução com timeout em thread dedicada (opcional / fail-safe):** Caso uma chamada `DeviceIoControl` exceda o limite configurado (`ioctl_timeout_seconds`), o coletor marca erro sem bloquear o loop principal do `MonitorEngine`.
4. **Isolamento total:** Exceções ou falhas em `AsusAtkAcpiMonitor` retornam `SensorReading` com `SensorStatus.READ_ERROR` / `UNAVAILABLE` e **nunca** interrompem CPU, RAM, GPU NVML, Disco, Rede ou Processos.
5. **Auditoria de valores brutos:** Cada `SensorReading` inclui no campo `detail` a string estruturada `device_id=0x... raw=0x... present=1 low16=...` para permitir conferência exata entre valor bruto e convertido.
