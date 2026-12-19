# Responsible use and disclaimer / Uso responsable y exención de responsabilidad

## English

tyrecon is a reconnaissance tool for security professionals, system owners and researchers.

- **Authorization.** Use it only against domains, networks and systems you own or have explicit written permission to assess. Scanning systems without permission may be illegal in your jurisdiction.
- **No warranty.** The software is provided "as is", without warranty of any kind, express or implied, including merchantability, fitness for a particular purpose and non-infringement. Results can be incomplete, outdated or wrong (wildcard DNS, CDNs, rate limits); verify before acting on them.
- **No liability.** To the maximum extent permitted by law, the authors and contributors are not liable for any claim, damage, loss, legal action or consequence arising from the use or misuse of this software, including use against third parties without permission.
- **Your responsibility.** You alone are responsible for how you use it, for complying with applicable laws, contracts and the terms of third-party services it queries, and for protecting the reports it creates, which may contain sensitive information.
- **Third parties.** Public sources (certificate transparency logs, search and DNS services) are queried under their own terms. The authors are not affiliated with them.
- **Not for abuse.** The tool is not designed for denial of service, intrusion or data theft, and it must not be used for them. Requests are rate-limited and never exploit vulnerabilities; standard scans only perform bounded web, TLS and service-port checks on resolved addresses (use `--sin-puertos` or passive mode to skip port checks).

This notice complements the GNU AGPL-3.0 license (sections 15 and 16 also disclaim warranty and liability). It is not legal advice.

## Español

tyrecon es una herramienta de reconocimiento para profesionales de seguridad, propietarios de sistemas e investigadores.

- **Autorización.** Úsela solo contra dominios, redes y sistemas propios o con permiso expreso por escrito. Analizar sistemas sin permiso puede ser ilegal en su jurisdicción.
- **Sin garantía.** El software se entrega "tal cual", sin garantía de ningún tipo, expresa o implícita, incluida la comerciabilidad, la idoneidad para un fin concreto y la no infracción. Los resultados pueden ser incompletos, desactualizados o erróneos (DNS comodín, CDN, límites de tasa); verifíquelos antes de actuar.
- **Sin responsabilidad.** En la máxima medida que permita la ley, los autores y colaboradores no responden por reclamaciones, daños, pérdidas, acciones legales ni consecuencias derivadas del uso o mal uso de este software, incluido su uso contra terceros sin permiso.
- **Su responsabilidad.** Usted es el único responsable de cómo lo usa, de cumplir las leyes, contratos y condiciones de los servicios de terceros que consulta, y de proteger los informes que genera, que pueden contener información sensible.
- **Terceros.** Las fuentes públicas (registros de transparencia de certificados, servicios de búsqueda y DNS) se consultan bajo sus propias condiciones. Los autores no tienen relación con ellas.
- **No para abuso.** La herramienta no está diseñada para denegación de servicio, intrusión ni robo de datos, y no debe usarse para ello. Las peticiones tienen límite de tasa y nunca explotan vulnerabilidades; los escaneos estándar solo realizan comprobaciones acotadas de web, TLS y puertos de servicio sobre direcciones resueltas (usa `--sin-puertos` o modo pasivo para omitir la comprobación de puertos).

Este aviso complementa la licencia GNU AGPL-3.0 (las secciones 15 y 16 también excluyen garantía y responsabilidad). No constituye asesoría legal.
