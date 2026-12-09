# frida-code-mode

Escribe instrumentación en **TypeScript** para **Frida 17**, compílala en un único paquete con `frida-compile` y ejecútala en Android o iOS con telemetría atribuida, consultas RPC y recarga en caliente con reversión automática.

[English](README.md) · Español

- **Compatible con Frida 17**: integra `frida-java-bridge`, `frida-objc-bridge` y `frida-swift-bridge` una sola vez por agente, y detecta APIs de GumJS obsoletas durante la compilación.
- **Recarga y reversión**: reemplaza hooks en un proceso activo sin reiniciar la aplicación. Si falla la inicialización, se restaura el último paquete funcional.
- **Dos canales de comunicación**: eventos asíncronos de `send()` con el sobre `_fcm` y consultas RPC síncronas con control de generación mediante `call_export`.
- **Tres formas de uso**: servidor MCP para agentes de IA, CLI/REPL para pruebas interactivas o SDK de Python para flujos de seguridad.

---

## Demostraciones en Mobile Hacking Lab

Las capturas se hicieron en dispositivos reales con `Secure Notes` en Android API 31 y `No Escape` en un iPhone X con iOS 16.7.16. Cada sesión inicia la aplicación, captura eventos de hooks, consulta el estado con `call_export`, recarga hooks en el mismo proceso y se recupera automáticamente cuando falla un hook. Consulta la [matriz de verificación de versiones](docs/REAL_DEVICE_TESTING.md#verified-support-matrix).

| Android API 31 · Secure Notes | iOS 16.7.16 · No Escape |
|---|---|
| ![Captura MCP de Secure Notes en Android: inicio, hook, consulta RPC, recarga y reversión automática](docs/assets/android-code-mode.gif) | ![Captura MCP de No Escape en iOS: hook nativo temprano, consulta RPC, recarga y reversión automática](docs/assets/ios-code-mode.gif) |

---

## 1. Servidor MCP para agentes de IA

Funciona con Claude Code, Antigravity, Cursor y Gemini CLI mediante stdio (`frida-code-mode-mcp`). Requiere Python 3.10 o posterior y Node.js/npm.

```json
{
  "mcpServers": {
    "frida-code-mode": {
      "command": "uvx",
      "args": ["--from", "frida-code-mode[mcp]", "frida-code-mode-mcp"]
    }
  }
}
```

Para registrar el servidor en Claude Code con un comando:

```bash
claude mcp add frida-code-mode -- uvx --from "frida-code-mode[mcp]" frida-code-mode-mcp
```

Añade `-s user` para habilitarlo en todos tus proyectos o `-s project` para guardar un `.mcp.json` compartido con quienes clonen el repositorio.

<details>
<summary>Herramientas MCP</summary>

| Herramienta | Función |
|---|---|
| `use_frida` | Compila TypeScript (`code` o `entry`), inicia o conecta al proceso y mantiene una sesión opcional para recargar hooks en caliente |
| `call_export` | Descubre o ejecuta consultas RPC registradas y asociadas a la generación activa |
| `drain_session` | Lee los eventos en cola después de una interacción manual o automatizada con la aplicación |
| `close_session` | Cierra la sesión y libera recursos. `kill_process=True` también termina la aplicación |
| `list_sessions` | Lista sesiones abiertas con `pid`, `generation` y `agent_sha256` |
| `list_devices` | Muestra dispositivos Android y el estado de su frida-server |
| `ensure_server` | Instala frida-server en Android mediante ADB o verifica y, si se solicita, instala en iOS por SSH |

</details>

### Flujo MCP de ejemplo

Inicia una sesión persistente con `keep_alive=True`:

```python
use_frida(
    package="com.mobilehackinglab.securenotes",
    description="Rastrear consultas de SecretDataProvider",
    keep_alive=True,
    code="""
    const Prov = Java.use("com.mobilehackinglab.securenotes.SecretDataProvider");
    Prov.query.implementation = function (uri: any, proj: any, sel: any, args: any, sort: any) {
      t.hit({ uri: String(uri), selection: String(sel) });
      return this.query(uri, proj, sel, args, sort);
    };
    """,
)
```

Para recargar hooks en el mismo proceso, reutiliza el `session_id` devuelto. Si el nuevo script falla al inicializarse, `use_frida` responde `ok: false, rolled_back: true` y conserva el último paquete funcional. Usa `drain_session` para leer eventos y `close_session` para cerrar la sesión.

Para módulos TypeScript con consultas RPC, pasa `entry="path/to/agent.ts"` y llama a `call_export(session_id, name="...", expected_generation=generation)`. Consulta [Integración](docs/INTEGRATING.md#query-a-live-bundle).

---

## 2. CLI y REPL en vivo

Instala la CLI con `uv`:

```bash
uv tool install "frida-code-mode"
```

### Ejecutar código en línea

Puedes ejecutar un fragmento TypeScript sin crear un proyecto. `Java` en Android u `ObjC` en iOS, junto con `t` (`Telemetry`) y `config`, están disponibles en el fragmento:

```bash
frida-code-mode devices
frida-code-mode server --serial emulator-5554

frida-code-mode exec \
  --package com.mobilehackinglab.securenotes \
  --serial emulator-5554 \
  --duration 6 \
  -c 'const p = Module.findGlobalExportByName("openat");
      if (p) Interceptor.attach(p, {
        onEnter(args) { t.hit({ path: args[1].readUtf8String() }); }
      });'
```

Los eventos de `run` y `exec` se imprimen en `stdout` como NDJSON. El comando termina con código 1 si el agente informa un error.

### Crear un proyecto y recargar en caliente

```bash
frida-code-mode init ./my-hooks --install
frida-code-mode repl src/index.ts \
  --project ./my-hooks \
  --package com.mobilehackinglab.securenotes \
  --serial emulator-5554
```

Al guardar cambios en `src/`, el REPL recompila y recarga el paquete en el proceso activo. Si la compilación o el inicio del hook falla, restaura el paquete anterior.

### iOS y conexiones remotas

Las opciones de verificación e instalación de iOS por SSH descritas aquí requieren usar este repositorio. La versión `1.0.0` de PyPI es anterior a estas opciones. Instala el checkout en tu entorno:

```bash
python -m pip install -e ".[mcp]"
```

Para MCP, configura el cliente para ejecutar el binario `frida-code-mode-mcp` de ese entorno.

```bash
# iOS por USB
frida-code-mode run src/ios_probe.ts --platform ios --package com.mobilehackinglab.No-Escape

# Verificar frida-server por SSH antes de ejecutar en iOS
frida-code-mode run src/ios_probe.ts --platform ios --package com.mobilehackinglab.No-Escape \
  --transport ssh --host 192.168.1.50 --verify-ios

# Conectarse a un servidor remoto por TCP, por ejemplo con adb forward
frida-code-mode run src/index.ts --package com.mobilehackinglab.securenotes \
  --transport remote --host 127.0.0.1 --remote-port 27042 --no-server
```

En dispositivos iOS con jailbreak, instala `re.frida.server` desde
[build.frida.re](https://build.frida.re) mediante Sileo o Cydia. La comprobación
usa SSH como `mobile` por defecto e informa las versiones del paquete y del
binario, el estado del proceso y de launchd, y si Frida respondió a través de
un túnel SSH nuevo.

```bash
frida-code-mode server --platform ios --host "${IOS_SSH_HOST:?Configura IOS_SSH_HOST}"
```

El comando devuelve código 0 si el servidor está activo, coincide con la
versión esperada y responde por el túnel. Usa `--local-port` si el puerto
local predeterminado está ocupado y `--version` para indicar la versión
esperada.

La instalación requiere SSH como root y debe solicitarse explícitamente.
Usa `--force` junto con `--install` para reemplazar una versión distinta que
esté en ejecución.

```bash
frida-code-mode server --platform ios --host "${IOS_SSH_HOST:?Configura IOS_SSH_HOST}" --ssh-user root --install
```

En `run`, `exec` o `repl`, usa `--verify-ios` para comprobar el servidor antes
de conectarte o `--provision-ios` para permitir la instalación. En MCP,
`ensure_server(platform="ios", host=...)` devuelve el informe y acepta
`install=True`. Las ejecuciones MCP y el SDK aceptan `verify_ios=True` o
`provision_ios=True`.

#### SSH mediante un puente USB administrado por el operador

Si el servicio SSH del iPhone acepta conexiones por USB, ejecuta `iproxy` en
una terminal. Define `IOS_SSH_PORT` como un puerto local disponible. Define
`IOS_DEVICE_SSH_PORT` solo si el iPhone usa un puerto SSH distinto de 22.

```bash
iproxy --local --source 127.0.0.1 "${IOS_SSH_PORT:?Configura IOS_SSH_PORT}:${IOS_DEVICE_SSH_PORT:-22}"
```

En otra terminal, verifica el acceso SSH y la clave del host del iPhone:

```bash
ssh -p "${IOS_SSH_PORT:?Configura IOS_SSH_PORT}" "${IOS_SSH_USER:?Configura IOS_SSH_USER}@127.0.0.1"
```

Para verificar el servidor a través del puente:

```bash
frida-code-mode server --platform ios --host 127.0.0.1 \
  --ssh-port "${IOS_SSH_PORT:?Configura IOS_SSH_PORT}" \
  --ssh-user "${IOS_SSH_USER:?Configura IOS_SSH_USER}"
```

Para instalar a través del puente, añade `--install` y usa una cuenta SSH
con UID 0 y autenticación por clave. `--ssh-port` selecciona el puerto SSH
del dispositivo. `--local-port` selecciona el puerto local para el túnel de
Frida. Si SSH directo funciona, puedes usar la dirección de red del dispositivo.

---

## 3. Hooks TypeScript y SDK de Python

Instala la biblioteca con `pip install frida-code-mode`.

### Un hook TypeScript con consulta RPC

```ts
import Java from "frida-java-bridge";
import { defineHook, runHooks } from "./runtime.js";

let hits = 0;

const queryHook = defineHook("provider-trace", (t) => {
  const Prov = Java.use("com.mobilehackinglab.securenotes.SecretDataProvider");
  Prov.query.implementation = function (uri: any, proj: any, sel: any, args: any, sort: any) {
    hits += 1;
    t.hit({ uri: String(uri), selection: String(sel) });
    return this.query(uri, proj, sel, args, sort);
  };
  t.installed({ target: "SecretDataProvider.query" });
});

runHooks([queryHook], {
  java: Java as any,
  queries: {
    stats: {
      description: "Devuelve el total de consultas observadas",
      handler: () => ({ ok: true, value: { hits } }),
    },
  },
});
```

Los hooks nativos que deban instalarse antes de reanudar un proceso iniciado con spawn pueden usar `defineHook(id, fn, { early: true })`. En iOS, pasa `objc: ObjC as any` desde `frida-objc-bridge` para instalar hooks diferidos en la cola principal.

### SDK de Python

```python
from pathlib import Path
from frida_code_mode import (
    CodeModeRunner,
    Platform,
    RunConfig,
    TargetConfig,
    TransportConfig,
    TransportKind,
)

runner = CodeModeRunner(agent_project_dir=Path("agent"))
agent = runner.compile("agent.ts", "build/agent.js")

result = runner.run(
    RunConfig(
        target=TargetConfig(platform=Platform.ANDROID, package="com.mobilehackinglab.securenotes"),
        transport=TransportConfig(kind=TransportKind.USB, serial="emulator-5554"),
        duration=8.0,
    ),
    agent,
)

for event in result.hits():
    print(event.hook, event.data)
```

Para sesiones persistentes con `call_export()` y recarga en caliente, consulta [Integración](docs/INTEGRATING.md).

---

## Por qué Frida 17 requiere hooks compilados

1. **Los puentes son paquetes independientes**: `Java`, `ObjC` y `Swift` ya no son globales de GumJS. Importa los puentes y compila con `frida-compile`.
2. **Las APIs eliminadas se detectan antes de ejecutar**: Frida 17 reemplazó `Module.findExportByName(null, name)` por `Module.findGlobalExportByName(name)`. Los tipos de `@types/frida-gum` ayudan a detectar incompatibilidades antes de conectarte al dispositivo.
3. **Un solo paquete evita conflictos entre puentes**: varios paquetes compilados de `frida-java-bridge` en un mismo proceso pueden impedir que los hooks funcionen. `runHooks([...], { java })` compone los hooks en un único paquete.

## Eventos y consultas RPC

- **Telemetría**: las llamadas a `t.installed`, `t.hit`, `t.error`, `t.log` y `t.custom` generan eventos con el sobre `_fcm`, que asigna una secuencia y atribuye cada evento al hook.
- **Consultas RPC**: `call_export` realiza llamadas JSON síncronas y acotadas. Tienen un límite de 2 segundos, argumentos de 8 KiB y resultados de 64 KiB. Cada llamada usa una generación para detectar referencias obsoletas tras una recarga o reversión.

Consulta [docs/CONTRACT.md](docs/CONTRACT.md) para ver el contrato público y las categorías de error.

## Arquitectura y documentación

![Android puede preparar frida-server mediante ADB. En iOS, el servidor suele ser administrado por el operador y puede instalarse explícitamente por SSH.](https://raw.githubusercontent.com/0x15k/frida-code-mode/main/docs/assets/architecture-dark.gif)

Android puede preparar frida-server por ADB. En iOS, las ejecuciones usan el
servidor administrado por el operador. SSH permite comprobarlo antes de la
sesión o solicitar su instalación.

- [Contrato público](docs/CONTRACT.md)
- [Guía de integración](docs/INTEGRATING.md)
- [Pruebas en dispositivos reales](docs/REAL_DEVICE_TESTING.md)
- [Diagrama de arquitectura](docs/architecture/README.md)
- [Política de seguridad](SECURITY.md)

Repositorio del proyecto: Python en `frida_code_mode/`, runtime TypeScript en `agent/src/`, pruebas Python en `tests/` y pruebas TypeScript en `agent/test/`.
