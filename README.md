# SecureLens

**[Analyze a file locally](https://sacris21.github.io/SecureLens/analyze.html?lang=en) · [Analizar en español](https://sacris21.github.io/SecureLens/analyze.html?lang=es)**

[Try the one-minute challenge](https://sacris21.github.io/SecureLens/?lang=en#challenge) · [Reto en español](https://sacris21.github.io/SecureLens/?lang=es#challenge) · [Live report](https://sacris21.github.io/SecureLens/demo.html?v=0.2.1)

Review SSH and Windows authentication logs offline. Find repeated failures, check whether a login succeeded soon afterwards, and jump back to the original line numbers. The Python 3.11+ command line uses only the standard library.

![Synthetic sample with three flagged sources, 22 failures, four successes and one skipped line](docs/overview.svg)

## How one missing date changes an alert

[Try the syslog exercise](https://sacris21.github.io/SecureLens/analyze.html?sample=syslog&lang=en) · [Reto syslog en español](https://sacris21.github.io/SecureLens/analyze.html?sample=syslog&lang=es)

Keep the default five failures in 300 seconds. Four failures count because line 1 lacks a year and time zone. Select **Show complete timestamp** to count all five and trigger the alert. Switch back to see which line was skipped. Both samples are synthetic. SecureLens never fills in dates in your own files.

Con el umbral inicial de cinco fallos en 300 segundos, solo cuentan cuatro. Pulsa **Ver fecha completa** para incluir la línea 1 y activar la alerta. Vuelve a **Ver fecha incompleta** para consultar la causa en la cobertura. El ejercicio alterna entre dos ejemplos ficticios. Tus archivos mantienen sus fechas originales.

## Compare two windows

[29 seconds](https://sacris21.github.io/SecureLens/analyze.html?sample=ssh&compare=29&lang=en) · [30 seconds](https://sacris21.github.io/SecureLens/analyze.html?sample=ssh&compare=30&lang=en)

At the SSH login on line 8, lines 4–7 count in 29 seconds. At 30 seconds, line 3 falls exactly on the inclusive boundary, reaching the threshold of five. The peak in the table can occur earlier. Only the built-in SSH exercise shows this walkthrough.

[29 segundos](https://sacris21.github.io/SecureLens/analyze.html?sample=ssh&compare=29&lang=es) · [30 segundos](https://sacris21.github.io/SecureLens/analyze.html?sample=ssh&compare=30&lang=es)

En el acceso de la línea 8 cuentan las líneas 4–7 con 29 segundos. Con 30 entra la línea 3, justo en el límite, y se alcanzan cinco fallos. El pico de la tabla puede ser anterior. La explicación solo aparece en el ejemplo SSH integrado.


[Try 300 vs 24 seconds](https://sacris21.github.io/SecureLens/analyze.html?sample=ssh&compare=24&lang=en) · [Comparar en español](https://sacris21.github.io/SecureLens/analyze.html?sample=ssh&compare=24&lang=es)

Both intervals flag three sources. Only the longer one counts a subsequent login after five recent failures. At second 42 the last 24 seconds contain four failures. The login still exists in the original file.

Choose **Compare** on any supported file to try a second interval from 1 to 86,400 whole seconds. The table covers all sources at the current failure threshold. The original report, search, filters and exports keep their original window. The comparison stays on screen and is excluded from print.

## Replay a case

[SSH · 42 seconds](https://sacris21.github.io/SecureLens/analyze.html?sample=ssh&lang=en) · [Windows · 3 events](https://sacris21.github.io/SecureLens/analyze.html?sample=windows&lang=en) · [Caso SSH en español](https://sacris21.github.io/SecureLens/analyze.html?sample=ssh&lang=es)

Expand a flagged source to see the events leading to the first qualifying login or, if none exists, the first alert. UTC times follow event order. Line numbers refer to the original input. For more than ten failures the view shows the first and last five with a count between them. JSON keeps all evidence references. A shared IP and host can represent multiple people.

The Windows example uses two failures to demonstrate an alert. Opening or dropping a file after any example restores the browser defaults of five failures in 300 seconds and a 24-second comparison window. Local files keep your chosen limits between imports. Use *Clear* to restore defaults.

## Browser edition

**Offline in one click** — open the analyzer and choose *Download the offline app*. Save the HTML file and open it in a current browser. No installer or account is required. The downloaded copy contains the application and synthetic examples only. Download it again to get updates.

1. Choose **SSH sample** for 22 failures, four logins and three flagged sources, or **Windows sample** for two failures followed by one login. The Windows example sets the threshold to two.
2. Select a peak bar to isolate its exact host and address. The chart ranks up to eight sources within the search and filter. Select the same bar again to undo. The summary cards always cover the entire input.
3. Choose **Filtered CSV** for all matching rows across pages, **Export JSON** for the complete analysis or **Print page / PDF** for the visible page. Keep identifiers hidden when sharing. Times and evidence line numbers can still be sensitive.

**Guía rápida en español** — pulsa *Descargar la aplicación sin conexión* y abre el HTML guardado. Prueba los ejemplos SSH y Windows. Selecciona una barra para revisar ese equipo y esa IP. El CSV incluye todas las filas filtradas, el JSON conserva el análisis completo y el PDF muestra la página actual. Comprueba los accesos con el responsable del sistema antes de interpretar una alerta como una intrusión.


**Alerts without a matching login.** Try this filter in the [large example](https://sacris21.github.io/SecureLens/analyze.html?sample=large&lang=en). Of 500 sources, 250 reached the threshold without a recorded login meeting it for that IP and host. A login can still occur outside the window. Check skipped lines before drawing conclusions.

**Alertas sin acceso asociado.** En el [ejemplo grande](https://sacris21.github.io/SecureLens/analyze.html?sample=large&lang=es), este filtro muestra 250 de 500 fuentes. Alcanzaron el umbral, pero ningún acceso registrado para esa IP y equipo reunió suficientes fallos previos en el intervalo. Revisa las líneas omitidas y los posibles accesos posteriores.

**Jump between pages.** Select **Last page** in the large example to see rows 481–500. Print/PDF covers those 20 rows. Filtered CSV still includes all 500 matches. Use **First page** to return without clearing filters.

**Navega por los resultados.** Pulsa **Última página** en el ejemplo grande para ver las filas 481–500. El PDF incluye esas 20 filas y el CSV filtrado conserva las 500 coincidencias. **Primera página** vuelve al inicio sin quitar filtros.

**Find a single address.** In the [large example](https://sacris21.github.io/SecureLens/analyze.html?sample=large&lang=en), search for `source-1`. **Contains** matches 111 rows including `source-10`. Switch to **Exact IP** for one row or try **Exact host** with `host-1` for 25 rows. Matching uses the displayed identifier, ignores case and trims outer search spaces. Check the filtered CSV count before saving. JSON still contains all 500 sources.

**Busca una dirección concreta.** En el [ejemplo grande](https://sacris21.github.io/SecureLens/analyze.html?sample=large&lang=es), busca `source-1`. **Contiene** encuentra 111 filas, incluida `source-10`. Elige **IP exacta** para ver una sola fila o **Equipo exacto** con `host-1` para ver 25. Se compara el identificador mostrado sin distinguir mayúsculas y se ignoran los espacios exteriores de la consulta. Revisa el recuento del CSV filtrado antes de guardarlo. El JSON sigue incluyendo las 500 fuentes.

**Check the export counts.** Open the [large example](https://sacris21.github.io/SecureLens/analyze.html?sample=large&lang=en) and select **Login after failures**. CSV includes 250 matches, JSON includes all 500 sources and PDF shows 30 on the first page. Select JSON to see the warning and cancel. Filters do not remove sources from JSON, even when there are no matches.

**Comprueba las cantidades antes de exportar.** Abre el [ejemplo grande](https://sacris21.github.io/SecureLens/analyze.html?sample=large&lang=es) y elige **Acceso tras fallos**. El CSV incluye 250 coincidencias, el JSON las 500 fuentes y el PDF muestra 30 en la primera página. Pulsa **Exportar JSON** y cancela el aviso. El JSON conserva todas las fuentes aunque el filtro no encuentre ninguna.

**Read a partial PDF.** With the same filter, go to the last results page and open print preview. The summary covers all 500 sources. The PDF includes rows 241–250 of 250 matches (results page 9 of 9). The results page number is independent of paper pagination. The heading omits your search text.

**Cómo leer un PDF parcial.** Con el mismo filtro, ve a la última página de resultados y abre la vista previa de impresión. El resumen abarca las 500 fuentes. El PDF incluye las filas 241–250 de 250 coincidencias (página de resultados 9 de 9). La numeración de resultados es independiente de las hojas impresas. El encabezado omite el texto de búsqueda.

**Back button privacy.** Open a local copy of [demo.log](examples/demo.log), show identifiers, search for an IP, then navigate away in the same tab and go back. On `pagehide` the analyzer clears the local report and search, cancels pending imports and restores masking. Built-in exercises can remain open. Switching tabs does not clear a report. Some browsers may skip the event, so select **Clear** before handing over the device. Saved files are unaffected.

**Privacidad al volver atrás.** Abre una copia local de [demo.log](examples/demo.log), muestra los identificadores, busca una IP, navega a otra página en la misma pestaña y vuelve. Al recibir `pagehide`, el analizador descarta el informe y la búsqueda, cancela lecturas pendientes y vuelve a ocultar los identificadores. Los ejemplos integrados pueden seguir abiertos. Cambiar de pestaña conserva el informe. El navegador puede omitir el evento, así que pulsa **Borrar** antes de prestar el equipo. Los archivos guardados se conservan.

**While a local file is loading.** Settings pause until the read finishes. Select **Clear** to discard the pending result or open a replacement file. An earlier read can finish in the background without replacing your latest report.

**Before sharing a local file report.** With identifiers visible, the web app asks before each CSV, JSON or Print / PDF action. Cancel and select **Hide identifiers** to redact the report. With identifiers visible in a local report, Ctrl+P or Cmd+P should show only a privacy notice in browsers that honor print CSS. Use **Print page / PDF** and confirm for one print. Check the shortcut again afterwards to verify that the notice returns. Check the preview and timestamps. Built-in samples skip the prompt.

**Antes de compartir un informe de un archivo local.** Si hay identificadores visibles, la web pide confirmación cada vez que usas CSV, JSON o Imprimir / PDF. Cancela y activa **Ocultar identificadores** para ocultarlos. Con identificadores visibles en un informe local, Ctrl+P o Cmd+P debería mostrar solo un aviso de privacidad en navegadores que respetan los estilos de impresión. Usa **Imprimir página / PDF** y confirma para imprimir una vez. Vuelve a probar el atajo para comprobar que reaparece el aviso. Revisa la vista previa y las horas. Los ejemplos integrados no muestran el aviso.

**One log at a time.** Drop [demo.log](examples/demo.log) and [windows.jsonl](windows.jsonl) together into the web panel. The page now reports two files and reads neither. It clears the previous report, cancels any pending result and restores the default settings. Drop one file to continue.

**Un registro cada vez.** Suelta [demo.log](examples/demo.log) y [windows.jsonl](windows.jsonl) juntos en el panel web. Verás un aviso de dos archivos. La página no lee ninguno, borra el informe anterior, descarta los resultados pendientes y recupera los ajustes iniciales. Suelta un solo archivo para continuar.

Open **docs/analyze.html** offline or use the links above. Choose a UTF-8 file or a UTF-16 file with a byte order mark (LE or BE), or drag it into the panel. The page processes it in memory without uploading the log. Use Try sample to explore the included data. Identifiers are hidden by default for each new file. Clear drops the current results. The JSON export contains every source, including those outside the current filter. Printing includes the current page of up to 30 sources and overall totals.

The browser accepts ISO 8601 timestamps with T and an explicit zone for OpenSSH, and Windows JSONL as described below. It skips unsupported lines, lines longer than 16,384 characters and fields over 512 characters. Use the Python version for classic syslog or files over 5 MiB or 50,000 lines. Time and line numbers remain in redacted reports.

**Shared IPs / IP compartida.** Open a login after failures to see how many failures in the active window used the exact same username (case-sensitive). A dash means an unknown login name. A match alone cannot identify a person. The count stays in the browser.

Abre un acceso tras fallos para ver cuántos fallos del intervalo coinciden exactamente con el nombre de usuario, incluidas las mayúsculas. Una IP puede ser compartida. Si el usuario de acceso es `-`, se muestra como desconocido. Si se omiten líneas, despliega la cobertura para ver los motivos y hasta diez números de línea por motivo, sin mostrar su contenido.

**Unsupported files.** The web analyzer recognizes common ZIP, gzip and EVTX headers even if the filename changes. It never unpacks archives. To try it, gzip a copy of `examples/demo.log`, open the compressed file and check for the extraction hint. Open the original to see 22 failures and 4 logins. For Windows, [export local events as JSONL](#windows-security-events). The script reads the local Security log and cannot convert a saved EVTX file.

**Formatos no admitidos.** La web reconoce cabeceras habituales de ZIP, gzip y EVTX aunque cambies el nombre. Descomprime el registro en tu equipo y abre el texto original. Para Windows, [exporta los eventos locales a JSONL](#windows-security-events). El script lee el registro local de seguridad y no convierte archivos EVTX guardados.

**JSON array or JSONL?** The [web analyzer](https://sacris21.github.io/SecureLens/analyze.html?sample=windows&lang=en) stops when the whole file is a valid JSON array. Otherwise, a final event without a trailing comma could appear alone in the report. Export one event object per line with no surrounding array or commas between events. Renaming a file does not convert it.

**¿Lista JSON o JSONL?** El [analizador web](https://sacris21.github.io/SecureLens/analyze.html?sample=windows&lang=es) detiene el análisis si el archivo completo es una lista JSON válida. Así evita contar solo el último evento, que suele ir sin coma final. Exporta un objeto por línea sin corchetes exteriores ni comas entre eventos. Cambiar la extensión no convierte el archivo.

**Nested events.** The browser also stops on a single multi-line JSON object. To reproduce, wrap the three lines from [windows.jsonl](windows.jsonl) in `{"events":[` and `]}` on separate lines, adding commas after the first two events. Expect a format warning. Reopen the original to see two failures and one login.

**Eventos anidados.** La web también detiene el análisis de un único objeto JSON de varias líneas. Para probarlo, añade `{"events":[` antes de las tres líneas de [windows.jsonl](windows.jsonl) y `]}` después, en líneas independientes. Añade comas tras los dos primeros eventos. Verás un aviso de formato. Al abrir el original verás dos fallos y un acceso.

**Windows login on line 3.** Compare [61 seconds](https://sacris21.github.io/SecureLens/analyze.html?sample=windows&compare=61&lang=en) with [62 seconds](https://sacris21.github.io/SecureLens/analyze.html?sample=windows&compare=62&lang=en). Both windows contain a peak of two failures. At login, only line 2 is still recent at 61 seconds. At 62 seconds line 1 counts too. The original 300-second report and exports stay unchanged.

**Acceso de Windows en la línea 3.** Abre el [ejemplo de 61 segundos](https://sacris21.github.io/SecureLens/analyze.html?sample=windows&compare=61&lang=es), cambia «Alternativo (s)» a [62](https://sacris21.github.io/SecureLens/analyze.html?sample=windows&compare=62&lang=es) y pulsa «Comparar». El pico sigue siendo de dos fallos. Al acceder, con 61 segundos solo cuenta la línea 2. Con 62 entra también la línea 1 y se alcanza el umbral. El informe de 300 segundos y sus exportaciones se conservan.

**Windows files in the browser.** Try [windows.jsonl](windows.jsonl) with a threshold of 2 and a window of 300 seconds. Save a copy as UTF-16 with a BOM. Both copies should show two failures and a login on line 3. Empty files, malformed encodings and text containing null characters produce an error and clear the previous report. The 5 MiB limit applies to the original bytes. Desktop and CLI accept both encodings.

**Archivos de Windows en el navegador.** Prueba [windows.jsonl](windows.jsonl) con 2 fallos y 300 segundos. Guarda una copia en UTF-16 con BOM. Ambas deben mostrar dos fallos y un acceso en la línea 3. Si el archivo está vacío, tiene errores de codificación o contiene caracteres nulos, se borra el informe anterior y aparece un aviso. El límite de 5 MiB se aplica al archivo original. Escritorio y terminal admiten ambas codificaciones.

**Analysis coverage / Cobertura del análisis.** When lines are skipped, expand the coverage panel to see the recognized proportion, counts grouped by reason and up to ten original line numbers per reason. This helps distinguish unrelated events from unreadable timestamps, invalid JSON or addresses, and input limits. A quiet report with low coverage does not establish that a system is safe. The panel is local and contains no raw log text or identifiers; existing JSON and CSV export formats remain unchanged.


## Desktop · 0.3.2

CSV files use UTF-8 with a BOM and one CRLF per record on every platform. Terminal output uses UTF-8 without a BOM. For a private demo export, run `python3 securelens.py --csv --redact -o example.csv` with a new filename. Expect a header and seven rows. On Windows use `py -3` instead of `python3`.

Los CSV se guardan sin filas vacías adicionales en Windows. Con el ejemplo y sin filtros se obtienen siete filas más la cabecera.

**macOS** · The arm64 package targets Apple Silicon, including M1. It is not Developer ID signed or notarized. macOS may block it. Keep Gatekeeper enabled and use the [browser analyzer](https://sacris21.github.io/SecureLens/analyze.html) if blocked or on Intel. The CI check starts the bundled app before packaging, not an installed copy.

**Linux** (Debian 12+, Ubuntu 24.04+ with Python 3.11+ and Tk). Build with `sh build-linux.sh` or download the verified .deb from Releases when available. Run `sudo apt install ./SecureLens-Linux-all.deb` in the download directory. Launch `securelens` or try `securelens-cli --redact --json`. Remove with `sudo apt remove securelens`.

**Startup checks** · From a graphical session run `securelens --self-test` on Debian/Ubuntu or `/Applications/SecureLens.app/Contents/MacOS/SecureLens --self-test` on supported Macs. Exit code 0 means the private example loaded with seven rows. Use `--check-data` instead to test the bundled sample and report template without a display. For terminal-only Linux use `securelens-cli --redact --json`. If Tk is missing, install python3-tk from your distribution. Do not remove dependency checks.

**Privacy.** Opening another file restores redaction. Clear (Ctrl+L) discards the active report, search and file selection. It does not erase source files or exported reports. UTF-8 and BOM-marked UTF-16 are supported for desktop, CLI and web. Invalid encodings now stop import instead of replacing unknown characters.

**Privacidad.** Al abrir otro archivo se vuelven a ocultar los identificadores. Clear (Ctrl+L) descarta el informe activo, la búsqueda y la selección sin borrar archivos del disco. Se aceptan UTF-8 y UTF-16 con BOM.

**Coverage** shows the fraction of recognized lines and the first ten line numbers per skip reason. Open **Example** to check 26 of 27 recognized lines. Select the first source to see seven exact username matches out of seven failures. Matching is case-sensitive and limited to the active time window. A shared IP cannot identify an individual. These diagnostics stay out of JSON and HTML exports.

En **Example**, pulsa **Coverage** para ver por qué se omitió la línea 27. Selecciona la primera alerta para ver cuántos fallos corresponden al mismo nombre de usuario. Los diagnósticos se calculan localmente y se borran al cambiar de archivo.

**Report fix.** A chart selection now matches exactly one host and IP. Earlier reports could include similarly named sources in the printed results. Regenerate existing HTML reports with 0.2.1 to apply the fix. Selecting the same bar again clears the selection.

[Releases](https://github.com/sacris21/SecureLens/releases) · [Contributing](CONTRIBUTING.md) · [Tests](https://github.com/sacris21/SecureLens/actions/workflows/tests.yml)

Run **python3 desktop.py** with Python 3.11+ and Tk, or **py -3 desktop.py** on Windows. The desktop app starts in dark mode with synthetic events. Click **Open log** to load a local file. Set Failures and Seconds, then click Apply. Redaction is on by default in the desktop app. The command line requires **--redact**.

**HTML / PDF** saves the entire analysis to a new HTML file. The report opens in your browser. Select a chart bar to isolate the exact host and IP. Typing in the search box clears that selection and uses partial text matching. Switch color schemes or choose **Print / Save PDF** and save as PDF in the system dialog. The printed report expands all matching rows. Summary totals cover all events. Use Reset filters to print every source.

## Windows Security events

Try **python3 securelens.py windows.jsonl --threshold 2 --redact --json**. The synthetic input contains two failed logons and an accepted logon from one source.

To export a local Security log you have permission to read, use PowerShell in this folder with a new output file name.

    ./export-windows.ps1 | Out-File -Encoding utf8 -NoClobber -FilePath local.jsonl

The script reads up to 5,000 recent events. Keep the export private. Load local.jsonl with the desktop app or CLI. Direct EVTX input is unsupported. Each JSON line needs EventID (4624 or 4625), TimeCreated with zone, Computer, TargetUserName and IpAddress. Records without a usable IP are skipped. IPv4-mapped IPv6 addresses share a bucket with their IPv4 equivalent. Mixed logs are grouped by host and source across protocols.

## Try it in under a minute

Download and extract the project. Open **docs/demo.html** in a browser with JavaScript enabled. Choose **Success after failures** and expand **192.0.2.11**. Lines 1–5 triggered the alert and line 8 records an accepted login. All sample events are synthetic.

To generate a fresh report, open a terminal in the project directory.

**macOS and Linux**

```sh
python3 securelens.py --open
```

**Windows PowerShell**

```powershell
py -3 securelens.py --open
```

The default input is [examples/demo.log](examples/demo.log). The command creates report.html. Use a new output name for each run. Existing files are protected against overwriting.

## Analyze your own file

Replace the sample path below with a local log you are authorized to review. On Windows substitute `py -3` for `python3`.

```sh
python3 securelens.py examples/demo.log --threshold 3 --window 120 -o review.html --open
python3 securelens.py examples/demo.log --json -o summary.json
python3 securelens.py examples/demo.log --redact --csv -o summary.csv
```

Omit `-o` with `--json` to print the summary to standard output. Reports can include addresses, hostnames and account names. Keep them private.

## Supported input

Use UTF-8 or BOM-marked UTF-16 text with one event per line and an ISO timestamp with a UTC offset or Z.

```text
2026-03-01T10:00:00Z edge-01 sshd[100]: Failed password for demo from 192.0.2.11 port 4242 ssh2
```

The parser recognizes Failed and Accepted messages for password, publickey, keyboard-interactive (including PAM) and gssapi-with-mic authentication from sshd or sshd-session, including IPv6. Desktop and CLI also read `.gz` compressed log archives directly (up to 100 MiB decompressed). Unrelated messages, malformed entries and traditional syslog dates without explicit settings count as skipped. Check this count before interpreting a quiet report.

### Traditional syslog and privacy

**Try it in the browser.** In a copy of the [sample](examples/demo.log), replace only the first timestamp with `Mar  1 10:00:00`. Open the copy in the analyzer and expand **Analysis coverage**. Line 1 now appears separately as classic SSH syslog. Only 25 of 27 lines count. The browser never guesses the missing year or offset.

**Prueba en la web.** En una copia del [ejemplo](examples/demo.log), sustituye solo la primera fecha completa por `Mar  1 10:00:00`. Abre la copia y despliega **Cobertura del análisis**. La línea 1 aparece como SSH con fecha syslog clásica. Se reconocen 25 de 27 líneas. Para recuperarla, confirma el año y el desfase UTC de origen antes de usar el comando siguiente. Separa los registros si cambia el año o el horario de verano.

For lines beginning with a date such as **Mar  1 10:00:00**, give both the year and the UTC offset that applied on the source machine. Split files that cross a year boundary or daylight saving change. Dates with their own time zone keep it.

    python3 securelens.py auth.log --year 2026 --offset=+01:00 --redact -o local.html

The optional **--redact** flag replaces hosts, IP addresses and usernames with consistent labels in HTML or JSON. Times, line numbers and counts remain visible. Review reports before sharing. A warning on standard error means no supported events were found.

## How to read an alert

- A source is a host and IP address pair. Events are ordered by UTC timestamp and then by line number.
- The default threshold is five failures in any 300-second window, including both endpoints. Peak is the largest failure count in a window.
- Each source gets one row. The first alert lists the triggering lines. A success is highlighted when the preceding window still contains enough failures. Its own evidence list shows exactly which failures were in that window, even if the first alert happened hours earlier.
- Shared addresses and different accounts can produce the same pattern. Check the original logs before drawing conclusions. SecureLens does not block connections or monitor live traffic.

Processing holds events in memory. Start with a small log extract. The HTML report runs locally without a server or external assets.

## Development

Run `python3 -m unittest -v` and `node --test report.test.cjs browser.test.cjs` from the project directory. Node.js is only needed to test the HTML interface. GitHub Actions is configured for Python 3.11 and 3.13 on Linux, Windows and macOS. For parser changes, include a synthetic input and the expected result. If the template changes, regenerate the example with `python3 securelens.py -o new-demo.html`, inspect it and replace docs/demo.html.

Please keep real logs and personal information out of issues and pull requests.

[MIT license](LICENSE)

### Try 10,000 synthetic events

[Open the mixed sample](https://sacris21.github.io/SecureLens/analyze.html?sample=large&lang=en) or select **10,000 synthetic events**. This replaces the current input and resets privacy and filters. The browser generates SSH and Windows records locally. With five failures in 300 seconds expect 500 flagged groups, 250 with a subsequent login. Compare with 24 seconds to see zero flagged groups. A login alone does not establish compromise.

Desktop and CLI now require ISO timestamps like 2026-12-15T08:00:00Z or 2026-12-15T09:00:00+01:00, with optional fractional seconds. Invalid offsets such as +00:60 are skipped instead of shifting event times.
