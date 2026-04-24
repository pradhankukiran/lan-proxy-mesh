# LanProxyMesh

LanProxyMesh is a local Windows controller plus authorized Ubuntu/WSL worker
utility. Workers connect back to the controller, authenticate, send heartbeats,
and relay browser/app traffic only to explicitly allowed `host:port` targets.

It is designed as a safe LAN systems-programming demo:

```text
+-----------------------------+
| Windows 11                  |
| mesh-controller             |
|                             |
| local proxy: 127.0.0.1:8080 |
+-------------^---------------+
              |
              | workers back-connect
              |
      +-------+--------+
      |                |
+-----+-----+    +-----+------+
| WSL Node  |    | Ubuntu Node|
| mesh-node |    | mesh-node  |
+-----------+    +------------+
      |                |
      v                v
 allowed targets  allowed targets
```

## Safety Model

- The controller proxy binds to `127.0.0.1` by default.
- Workers authenticate with HMAC challenge-response using a shared secret.
- Workers deny every destination unless it appears in `--allow host:port`.
- There is no stealth, persistence, wildcard allowlist, or unauthenticated open
  proxy mode.

## Build

Ubuntu / WSL:

```bash
cmake -S . -B build
cmake --build build
```

Windows with CMake and a C++20 compiler:

```powershell
cmake -S . -B build
cmake --build build --config Release
```

## Example: Windows Controller + Ubuntu Worker

On Windows, start the controller. Use `0.0.0.0:7000` for the control listener
so workers on the same Wi-Fi can reach it. The local proxy remains localhost
only.

```powershell
.\build\Release\mesh-controller.exe run --control 0.0.0.0:7000 --proxy 127.0.0.1:8080 --secret dev-secret
```

You can also use config files:

```powershell
.\build\Release\mesh-controller.exe run --config configs\controller.conf.example
```

On Ubuntu/WSL, start a worker. Replace `WINDOWS_IP` with the Windows machine's
LAN IP.

```bash
./build/mesh-node join --controller WINDOWS_IP:7000 --id ubuntu-01 --secret dev-secret --allow example.com:80 --allow example.com:443
```

Or:

```bash
./build/mesh-node join --config configs/node.conf.example
```

You can inspect resolved config without starting network listeners:

```powershell
.\build\Release\mesh-controller.exe show-config --config configs\controller.conf.example
```

```bash
./build/mesh-node show-config --config configs/node.conf.example
```

In the controller console:

```text
nodes
use ubuntu-01
```

The selected worker is saved in `mesh-controller.state` by default, so the
controller remembers it on the next start. Use `--state path` to choose another
state file or `--state ""` to disable persistence.

Then configure a browser/app on Windows to use:

```text
HTTP proxy: 127.0.0.1
Port:       8080
```

Or test with curl:

```powershell
curl.exe -x http://127.0.0.1:8080 http://example.com/
```

For HTTPS through `CONNECT`, the target must be allowed:

```bash
--allow example.com:443
```

```powershell
curl.exe -x http://127.0.0.1:8080 https://example.com/
```

If Windows Firewall prompts you, allow inbound access for the controller control
port, for example `7000`. Do not expose the local proxy port publicly; keep it
bound to `127.0.0.1`.

## Optional TLS

The controller-worker tunnel can run over TLS. For a local LAN demo, create a
self-signed certificate with a subjectAltName for your Windows LAN IP:

```bash
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout server.key -out server.crt \
  -subj "/CN=WINDOWS_IP" \
  -addext "subjectAltName=IP:WINDOWS_IP,DNS:localhost" \
  -days 30
```

Controller:

```powershell
.\build\Release\mesh-controller.exe run --control 0.0.0.0:7000 --proxy 127.0.0.1:8080 --secret dev-secret --tls-cert server.crt --tls-key server.key
```

Worker:

```bash
./build/mesh-node join --controller WINDOWS_IP:7000 --id ubuntu-01 --secret dev-secret --tls-ca server.crt --allow example.com:443
```

For quick self-signed testing you can use `--tls-insecure` on the worker, but
prefer `--tls-ca server.crt` when demonstrating the project.

For a WSL worker on the same Windows machine, the Windows host is often reachable
from WSL through the default gateway:

```bash
WINDOWS_IP=$(ip route show default | awk '{print $3}')
./build/mesh-node join --controller "$WINDOWS_IP:7000" --id wsl-01 --secret dev-secret --allow example.com:80
```

## Controller Commands

```text
help            show commands
nodes           list connected workers
use <worker>    select active worker
status          show current selected worker
quit            stop the controller process
```

## Protocol

Frames use a simple custom binary header:

```text
+------+-----------+--------+
| type | stream_id | length |
+------+-----------+--------+
  1B      4B BE      4B BE
```

Message types:

```text
HELLO
AUTH_CHALLENGE
AUTH_RESPONSE
HELLO_OK
HEARTBEAT
OPEN
OPEN_OK
DATA
CLOSE
ERROR
```
