# Respuestas reales de las sondas (internal/recon/probe.go)

Capturadas el 2026-12-08 enviando los bytes de cada sonda a un servicio real en 127.0.0.1 y guardando lo recibido (solo banners/handshake). Las reproduce `probe_fixtures_test.go`; no hace falta Docker.

| Fixture | Servicio real (imagen) |
|---|---|
| redis.bin | redis:7-alpine, `PING` |
| memcached.bin | memcached:alpine (1.6.46), `version` |
| postgres.bin | postgres:17, SSLRequest (respuesta `N`) |
| ftp.bin | fauria/vsftpd (vsFTPd 3.0.2), banner |
| telnet.bin | busybox:1.36 `telnetd -F -l /bin/true`, negociación IAC |
| vnc.bin | alpine:3.20 + x11vnc/Xvfb (apk), `RFB 003.008` |
| rdp.bin | alpine:3.20 + xrdp 0.9.24 (apk), X.224 Connection Confirm |
| mysql.bin | mysql:8.0.36 (Docker Hub oficial), saludo inicial del servidor (78 bytes, `MySQL 8.0.36`); contenedor con `MYSQL_ALLOW_EMPTY_PASSWORD=yes`, `-p 127.0.0.1:43306:3306` |
| elasticsearch.bin | elasticsearch:8.13.4 (Docker Hub oficial), `-e discovery.type=single-node -e xpack.security.enabled=false`, `GET /` HTTP/1.0 (512 bytes: 200, `X-elastic-product`, `cluster_name`) |
| elasticsearch-tls.bin | elasticsearch:8.13.4, seguridad por defecto (`-e discovery.type=single-node -e ES_JAVA_OPTS="-Xms512m -Xmx512m"`, `-p 127.0.0.1:49200:9200`), capturado con la sonda TLS real (`GET /` HTTP/1.0 tras handshake TLS sin verificar certificado): 512 bytes, 401 con `WWW-Authenticate: Basic realm="security"`. Lo reproduce `TestElasticsearchTLSProbeConfirmsRealCapture` con un servidor TLS falso. |
| docker.bin | demonio local (Docker 29.9.2) por socket unix, `GET /version` HTTP/1.0 (512 bytes, como la sonda). La sonda real usa TCP 2375; aquí solo se capturó por socket. |

Comando tipo: `docker run -d --name tyrecon-fx-X -p 127.0.0.1:<alto>:<puerto> <imagen>` y volcado de lo que lee la sonda tras enviar `probe.send`.

Elasticsearch con seguridad por defecto (8.13.4, sin `xpack.security.enabled=false`): HTTP plano a 9200 recibe cierre de conexión con 0 bytes (el log del nodo dice `received plaintext http traffic on an https channel`); solo por TLS responde 401 con `WWW-Authenticate: ... realm="security"`. Por tanto la sonda en claro no confirma ese caso (lo cubre un test de respuesta vacía) y la sonda TLS (`tlsProbes`) lo confirma; solo se intenta si la de texto claro no confirmó.

SSH (22), SMTP (25, 587), POP3 (110) e IMAP (143) son lecturas pasivas (no se envía nada). Sus respuestas positivas en `probe_test.go` son **sintéticas** (saludos mínimos según los RFC 4253, 5321, 1939 y 3501), no capturas reales; sustitúyalas por capturas de OpenSSH/Postfix/Dovecot cuando haya contenedores a mano.
