# tyrecon

Encuentra los subdominios de un sitio web y te dice qué revisar primero.

Creado por **TyZero**, bajo la marca **TyZero Security**.

[Read in English](README.md)

## Qué hace

Das un dominio, por ejemplo `miempresa.com`. tyrecon busca las direcciones que cuelgan de él (como `tienda.miempresa.com` o `correo.miempresa.com`), comprueba cuáles están en línea hoy y marca señales que merecen atención: programas viejos, paneles de administración abiertos, avisos de correo mal configurados, entre otras. Al terminar guarda un informe en PDF y HTML que puedes abrir y compartir.

Los hallazgos proceden de comprobaciones automáticas y no se validan manualmente.

## Úsalo con responsabilidad

Usa tyrecon **solo en sitios tuyos o con permiso por escrito** de su dueño. Los autores no se hacen responsables del mal uso. Lee [DISCLAIMER.md](DISCLAIMER.md) antes de empezar.

## Instalar

Necesitas el paquete de tu sistema. Su nombre dice cuál es:

| Tu equipo | Paquete |
|---|---|
| Linux (la mayoría de PC) | `tyrecon_…_linux_amd64.tar.gz` |
| Mac con chip Apple (M1, M2, M3…) | `tyrecon_…_darwin_arm64.tar.gz` |
| Mac con chip Intel | `tyrecon_…_darwin_amd64.tar.gz` |
| Windows (la mayoría de PC) | `tyrecon_…_windows_amd64.zip` |

Consíguelo en la página de descargas del proyecto, o por el canal por el que te lo compartió el autor. Si el autor te dio una **huella (SHA-256)** del paquete, compárala antes de seguir: es la forma de saber que nadie lo alteró.
En Linux: `sha256sum archivo`. En Mac: `shasum -a 256 archivo`. En Windows (PowerShell): `Get-FileHash archivo`.

### Linux

1. Abre una terminal en la carpeta donde descargaste el paquete.
2. Descomprímelo y entra a la carpeta:
   ```sh
   tar -xzf tyrecon_*_linux_*.tar.gz
   cd tyrecon_*_linux_*
   ```
3. Instálalo:
   ```sh
   ./install.sh
   ```
4. Si el mensaje final te pide un paso más (añadir una carpeta a tu `PATH`), copia y ejecuta la línea que te muestra, y abre una terminal nueva.
5. Comprueba que funciona: `tyrecon version`

### Mac

Igual que Linux, pero con el paquete `darwin`:

```sh
tar -xzf tyrecon_*_darwin_*.tar.gz
cd tyrecon_*_darwin_*
./install.sh
```

El instalador quita la marca de «descargado de internet». Si macOS aun así dice que no puede verificar al desarrollador, haz clic derecho sobre el programa y elige **Abrir**.

### Windows

1. Haz clic derecho sobre el `.zip` y elige **Extraer todo**.
2. Abre la carpeta que se creó. Haz clic en la barra de direcciones de arriba, escribe `powershell` y pulsa Enter.
3. Ejecuta el instalador:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\install.ps1
   ```
   (Esa opción solo permite ejecutar este instalador una vez; Windows bloquea los scripts por defecto.)
4. Cierra la ventana, abre **PowerShell o cmd** de nuevo y escribe: `tyrecon version`

Si Windows muestra «Windows protegió su PC», pulsa **Más información** y luego **Ejecutar de todas formas**. Aparece porque el programa aún no tiene firma de pago; por eso conviene comparar la huella.
Si no quieres instalar nada, también puedes ejecutarlo directamente desde la carpeta: `.\tyrecon.exe`

### Compilarlo tú mismo

Si prefieres compilar el código (necesitas [Go](https://go.dev/dl/) 1.27 o superior):

```sh
go build -o tyrecon ./cmd/tyrecon
```

En Linux y Mac, `make install` lo deja en `~/.local/bin`.

## Usar

1. **Crea una carpeta para tus resultados y entra en ella.** Los informes se guardan en la carpeta desde la que ejecutes el programa, así que conviene usar siempre la misma.
   - Linux y Mac: `mkdir -p ~/tyrecon && cd ~/tyrecon`
   - Windows: `mkdir $HOME\tyrecon; cd $HOME\tyrecon`
2. Escribe `tyrecon` y pulsa Enter. Se abre la pantalla del programa.
3. Escribe el dominio (por ejemplo `miempresa.com`) y pulsa Enter. También acepta una URL. Mientras escribes, te muestra qué dominio va a escanear.
   Después te pregunta si tienes autorización para escanearlo. Responde `s` para el escaneo completo, o `p` para escanear sin conectarte a los puertos de los servidores a los que apuntan sus nombres. `esc` vuelve atrás.
4. La primera vez te pide tu nombre; saldrá en el informe como analista.
5. Espera. Verás el avance en vivo. Con `Esc` cancelas y se guarda lo que ya se encontró.
6. Al terminar verás los resultados. `Tab` cambia entre **activos**, **hallazgos** e **IP**; `/` busca; `q` sale.
7. Abre el informe: dentro de tu carpeta, en `reports/`, hay una subcarpeta como `ana-2026-12-07-1430-miempresa.com` (nombre, fecha, hora y dominio, para no confundir escaneos). Dentro hay solo cuatro archivos: `report.pdf` y `report.html` para leer, `inventory.csv` para abrir en una hoja de cálculo y `results.json` con todos los datos.

Si prefieres no usar la pantalla: `tyrecon scan miempresa.com`

Hay un [informe de ejemplo](examples/demo-report.pdf) con datos inventados para ver cómo queda.

### Idioma

El programa y sus informes están disponibles en español e inglés. Sigue el idioma de su sistema (`LANG`) y, si no lo reconoce, usa español. Para elegir uno:

- En la pantalla del programa, pulse `ctrl+l` en cualquier momento para cambiar entre español e inglés.
- `tyrecon --lang en scan miempresa.com` (o `--lang es`) para una sola ejecución.
- `language: en` en el archivo de configuración, o `TYRECON_LANG=en` en el entorno.

El idioma del informe es el que está activo al generarlo, así que un escaneo guardado se puede regenerar en el otro idioma con `tyrecon --lang en report ID`. Los datos guardados (`results.json`) conservan siempre los identificadores en español, por lo que no cambian con el idioma. El informe HTML se adapta a teléfonos y tabletas.

## Qué significan los resultados

| Verás | Significa |
|---|---|
| **vivo** / confirmado | El nombre existe y respondió durante este escaneo. |
| **candidato** | Una fuente lo mencionó, pero no se pudo confirmar hoy. |
| **nxdomain** / sin resolución | Ya no existe, o no se pudo comprobar. |
| **Riesgo** alta / media / baja | Una pista de qué mirar primero. No es una calificación oficial. |

Un puerto abierto de riesgo (por ejemplo Redis o una base de datos) aparece como **confirmado** cuando tyrecon leyó el saludo propio del servicio, y como **sin confirmar** cuando el puerto solo aceptó la conexión. Algunas direcciones aceptan conexiones en todos los puertos (un firewall o proxy que responde por todo); tyrecon las marca como *catch-all*, conserva sus puertos pero no se fía de ellos, e informa un solo hallazgo medio en vez de muchos altos.

Detrás de una VPN, NAT o máquina virtual el resolvedor del sistema puede agotar el tiempo con la mayoría de los nombres. Use `tyrecon scan example.com --dns 1.1.1.1,8.8.8.8` (o `dns:` en la configuración) para usar sus propios resolvedores en todo el escaneo; sin ello, tyrecon reduce solo el ritmo cuando se acumulan tiempos agotados y, si el resolvedor del sistema falla en masa, reintenta una vez solo los nombres fallidos con resolvedores públicos. Los errores técnicos repetitivos (timeouts, 52x de Cloudflare) se agrupan en un "Resumen técnico" final de los informes; `results.json` e `inventory.csv` los conservan todos.

### Si se cae la conexión

tyrecon comprueba que hay Internet antes de un escaneo `passive` o `standard` y vigila la conexión durante las fases de puertos, web y rangos declarados. Si se cae, la fase espera (hasta `--espera-red`, 60 segundos por defecto; `0` no espera) y vuelve a comprobar solo lo que falló. Lo que no se pudo comprobar nunca se informa como cerrado ni como "sin servicio web": el escaneo termina `parcial` y la primera limitación dice qué falta. Un objetivo que simplemente filtra sus sondeos no es una conexión perdida. Tras cada fase limpia se guarda un punto de control junto a la base de historial (`--sin-checkpoint` lo desactiva); si el proceso murió, se pulsó Ctrl+C o la conexión no volvió, continúe con `tyrecon scan example.com --reanudar` (o `--reanudar=ID`). Un punto de control de más de 24 horas se marca como posiblemente desactualizado.

El **estado del escaneo** puede ser *completo*, *completo con avisos*, *parcial* o *interrumpido*. *Completo con avisos* es lo habitual: una fuente pública (casi siempre un archivo histórico como crt.sh o Wayback) estaba caída, pero las demás funcionaron, así que el resultado es fiable; el informe indica qué fuente falló. *Parcial* significa que fallaron todas las fuentes, que el DNS no respondió en la mitad o más de al menos 20 consultas, que el dominio raíz no existe (NXDOMAIN) y no hay activos conocidos (probablemente un error al escribirlo), o que algunos nombres no se pudieron comprobar a tiempo, así que puede faltar algo.

## Actualizar

No hay servidor de actualizaciones: la actualización es manual y verificada.

1. Consigue el paquete nuevo y su huella (SHA-256) **por un canal distinto al de la descarga**, por ejemplo un mensaje directo del autor.
2. Ejecuta:
   ```sh
   tyrecon update tyrecon_VERSION_sistema.tar.gz --sha256 LA_HUELLA
   ```
   (En Windows, el archivo es el `.zip`.)

Guarda la versión anterior; para volver atrás: `tyrecon update --rollback`. Tu historial y configuración no se tocan.

## Desinstalar

- **Linux y Mac:** borra `~/.local/bin/tyrecon` (y `tyrecon.old` si existe).
- **Windows:** borra la carpeta `%LOCALAPPDATA%\tyrecon` y quítala del `PATH` en *Configuración → Variables de entorno*.
- Tus informes y el historial (`reports/` y `.tyrecon/`) están en la carpeta donde ejecutaste el programa; bórralos si ya no los quieres.

## Problemas comunes

- **«tyrecon» no se reconoce como comando:** cierra la terminal y abre una nueva. Si sigue igual, el instalador te indicó un paso final con el `PATH`; repítelo.
- **Los acentos o el logo se ven mal en Windows:** usa **Windows Terminal** en lugar de la ventana clásica de cmd.
- **La pantalla se mueve demasiado:** `TYRECON_NO_MOTION=1` quita las animaciones.
- **Windows o macOS bloquean el programa:** ver los pasos de instalación de tu sistema arriba.

## Estado del proyecto

Versión 0.1.0. Se ha probado a fondo en Linux. En Windows se ha comprobado que compila y que el escaneo, los informes y la actualización funcionan bajo el emulador Wine, pero no en un Windows real todavía. En macOS solo se ha comprobado que compila. Si algo falla en tu sistema, cuéntalo (ver [SECURITY.md](SECURITY.md) para problemas de seguridad y [CONTRIBUTING.md](CONTRIBUTING.md) para el resto).

## Más información

- [Referencia técnica](docs/technical.md): comandos, configuración, qué hace cada escaneo y variables de entorno.
- [Pruebas y plataformas](docs/verification.md) y [hoja de ruta](ROADMAP.md).
- Licencia: [GNU AGPL-3.0](LICENSE). Las dependencias conservan sus licencias en [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
