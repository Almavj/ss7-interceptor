# SS7 / SIGTRAN SMS Parsing & Lab Ingestion Service



## Architecture

```
                    ┌─────────────────────────────┐
  raw TCP frame ───►│ Interceptor                 │
  (lab only)        │  SCCP → TCAP → MAP → TPDU   │──► OTP extractor
                    │  session + SRI correlation  │──► SMS reassembly
                    └──────────────▲──────────────┘
                                   │ asyncio hand-off
                    ┌──────────────┴──────────────┐
  SCTP / M3UA ─────►│ M3UABridge (thread)         │
  (authorized lab)  │  ASP state machine + codec   │
                    └─────────────────────────────┘
                                   │
                    ┌──────────────▼──────────────┐
                    │ FastAPI  ←→  SQLite store   │
                    │  queries, auth, health      │
                    └─────────────────────────────┘
```

The decode path is:

`SCCP UDT/XUDT → TCAP Begin/Continue/End → MAP invoke/result → SMS TPDU → text → OTP scoring`

## Requirements

- Python 3.10+ (tested with 3.14)
- Linux host for live SCTP (kernel SCTP + `pysctp`)
- No SCTP is required for the API, parser, tests, or the raw TCP lab listener.

### SCTP / kernel setup (live M3UA only)

`pysctp` is a Python binding; the operating system must also provide SCTP.

Debian/Ubuntu:

```bash
sudo apt install libsctp-dev lksctp-tools
sudo modprobe sctp
lsmod | grep sctp
```

Fedora/RHEL:

```bash
sudo dnf install lksctp-tools-devel
sudo modprobe sctp
```

Verify:

```bash
python -c "import sctp; print('pysctp ok')"
```

If `import sctp` fails, the API and parser still run; the health endpoint
reports `m3ua: UNAVAILABLE` instead of pretending the transport is usable.

## Install

```bash
python -m venv venv
. venv/bin/activate
pip install -r requirements.txt
# optional, live SIGTRAN only (host SCTP packages required):
pip install -r requirements-sctp.txt
# or, with packaging metadata:
pip install -e '.[test]'          # parser + API + tests
pip install -e '.[test,sctp]'     # adds pysctp for live M3UA
```

`pyproject.toml` and `pytest.ini` make the project importable from the project
root, so `pytest` works without manually setting `PYTHONPATH`.

## Run

```bash
python main.py
```

The default `config.yaml` is intentionally local-only:

- `server.api_host: "127.0.0.1"`
- `m3ua.enabled: false`
- `server.raw_tcp_enabled: false`

A fresh checkout starts the API without attempting a live carrier connection.

API docs: <http://127.0.0.1:8080/docs>

## Configuration

Edit `config.yaml`, or copy `config.example.lab.yaml` for an authorized lab.

### Local development (default)

```yaml
server:
  api_host: "127.0.0.1"
  api_port: 8080
  api_key: ""                 # empty = rely on loopback binding
m3ua:
  enabled: false
```

This lets you exercise the API, database, parser, and tests without SCTP.


```yaml
m3ua:
  enabled: true
  peer_ip: "192.0.2.10"       # lab STP / SG
  peer_port: 2905
  local_ip: "192.0.2.20"
  local_port: 2905
  local_point_code: 12345     # assigned by the lab operator
  remote_point_code: 1234     # assigned by the lab operator
  routing_context: 100
  network_indicator: 2
  asp_id: "LAB-ASP-01"
  traffic_mode: 2             # 2 = loadshare, 1 = override
```

Set only values assigned by the peer operator. `routing_context` may be
omitted/null for PC-only routing.

### Storage path

`storage.db_path` may be absolute or relative. Relative paths are resolved
against the project directory (the directory containing `config.yaml`), not the
process working directory. `:memory:` is supported for tests.

### Raw TCP lab listener (optional)

`server.raw_tcp_enabled: true` opens a length-prefixed SCCP-over-TCP listener.
This is a lab convenience, not an SS7 link. Frame format:

```
4-byte big-endian length | SCCP message bytes
```

The listener binds `raw_tcp_host:raw_tcp_port` (default `127.0.0.1:2905`) and
rejects zero-length or oversized frames (`MAX_FRAME = 65535`).

## Expected packet formats

### Inbound M3UA DATA (RFC 4666)

The bridge accepts standard M3UA DATA. Routing label fields and SCCP user data
are carried together in the **Protocol Data** parameter (`0x0210`):

```
Parameter Tag      0x0210
Parameter Length   includes tag + length + value, excludes 4-byte padding
Value:
  OPC              4 octets
  DPC              4 octets
  SI               1 octet
  NI               1 octet
  MP               1 octet
  SLS              1 octet
  User data        SCCP message (UDT/XUDT/LUDT)
```

Parameter alignment padding is not included in the declared length. The
decoder skips padding using the declared length, so padding never leaks into
decoded values. The legacy separate `OPC/DPC/SI/NI/SLS` parameters are accepted
only as a tolerant fallback.

### Inbound SCCP

- UDT: 1-octet pointers, 5-octet fixed part.
- XUDT/LUDT: 2-octet pointers, 9-octet fixed part, hop counter.
- Supported GTIs: 0, 2, 3, 4 (GTI 1 is tolerated as a legacy NAI variant).
- Truncated pointers, addresses, GTI fields and digit runs raise `SCCPError`.

### Inbound TCAP

- `Begin (0x62)`, `Continue (0x65)`, `End (0x64)`, `Abort (0x67)`.
- Components: invoke, return result, return error, reject.
- Results may omit the opcode; the session manager correlates them by
  transaction ID (`OTID`/`DTID`) and invoke ID.

### Inbound MAP / SMS

- `mt-ForwardSM (44)`, `mo-ForwardSM (46)`, `sendRoutingInfoForSM (45)`,
  `sendAuthenticationInfo (56)` are decoded.
- `ForwardSM` accepts context tags `0x80/0x81/0x82` and has a positional
  fallback for MAP-v1-style encodings.
- SMS TPDU: SMS-DELIVER, SMS-SUBMIT, SMS-STATUS-REPORT; GSM 7-bit, 8-bit and
  UCS2; UDH/UDHI; relative validity period; concatenated-message metadata.
- MAP IMSI values are encoded/decoded as TBCD, with an ASCII fallback for
  synthetic fixtures.

## API

All endpoints except `/health` and `/m3ua/status` are read-only unless noted.
If `server.api_key` is set, send it as `X-API-Key: <token>` or
`Authorization: Bearer <token>`.

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Liveness, M3UA state, queue depth, counters |
| GET | `/m3ua/status` | Peer, point codes, last error, retry state |
| GET | `/messages?limit=100` | Recent messages |
| GET | `/messages/{msisdn}` | Messages for a subscriber |
| GET | `/otps?limit=100` | Recent messages with an OTP |
| GET | `/otp/{msisdn}` | Latest OTP for a subscriber |
| GET | `/search?q=...` | Search text, MSISDN or OTP |
| GET | `/stats` | Counts and queue/drop counters |
| GET | `/signals?limit=100` | SRI, auth-info, MAP errors, API audit events |
| GET | `/correlator` | Recent SRI correlation events |
| GET | `/correlator/{msisdn}` | SRI events for a subscriber |
| POST | `/push/{msisdn}?text=...` | Send an MT ForwardSM via an active M3UA peer |

`POST /push` is rate-limited (default one request per 2 seconds per client),
returns `400` when M3UA is disabled, `503` when the bridge is present but the
ASP is not active, and writes an `API-PUSH` audit event.
Put a reverse proxy with TLS in front of the API if you expose it beyond
loopback.

## Correlation

- `SessionManager` tracks TCAP transactions by OTID/DTID and invoke ID.
- SRI-SM requests and results populate `Correlator`; results bind MSISDN↔IMSI
  and MSISDN↔MSC when the response is present.
- Concatenated SMS parts are reassembled in `SmsAssembler` (UDH IEI `0x00` and
  `0x08`) with a TTL.
- Background GC removes stale transactions, correlation entries and partial
  SMS groups.

## Data and security notes

This service stores sensitive lab data in plaintext SQLite by default:

- MSISDN, IMSI, SMS text, extracted OTP, SMSC/MSC, source/destination GTs and
  optional raw SCCP hex.
- There is no field-level encryption. The database file must be protected by
  filesystem permissions and full-disk encryption.
- `storage.store_raw_hex: false` disables raw payload storage.
- `storage.keep_days` controls retention; the purge loop runs hourly.
- The default API bind is loopback. The process refuses to bind a non-loopback
  interface unless `server.api_key` is set.
- The optional webhook receives OTPs; treat its URL and logs as sensitive.
- If M3UA is enabled and `/push` is reachable, the service can send SMS through
  the lab peer. Restrict access accordingly.

This is suitable for a controlled synthetic/lab environment, not for
untrusted production traffic.

## Tests

```bash
pytest
```

The suite covers GSM 7-bit, SCCP/TCAP round-trips, MAP argument codecs, OTP
scoring, M3UA parameter framing, M3UA DATA layout, TPDU UDH/status reports,
concatenated-SMS reassembly and malformed-input handling.

For an explicit path:

```bash
PYTHONPATH=. pytest -q
```

`PYTHONPATH` is no longer required for a normal run from the project root.

## Troubleshooting

| Symptom | Check |
|---|---|
| `ModuleNotFoundError: ss7` | Run `pytest` from the project root; `pyproject.toml`/`pytest.ini` are present. |
| `pysctp is not installed` | Install host SCTP packages and `pip install -r requirements-sctp.txt`. |
| `m3ua: UNAVAILABLE` | Kernel SCTP missing, `libsctp` not installed, or `import sctp` fails. |
| M3UA stays `DISCONNECTED` | Peer unreachable, wrong point codes/routing context, or firewall. Check `/m3ua/status` `last_error`. |
| `database is closed` at shutdown | The store writer drains before close; check logs for dropped writes or queue pressure. |
| Database created in the wrong place | Relative paths resolve against the directory containing `config.yaml`; use an absolute `storage.db_path` to override. |
| No frames decoded | Verify the frame starts with a valid SCCP message type and the 4-byte TCP length prefix for the lab listener. |

## Project layout

```
api/routes.py          FastAPI app, auth, rate limiting, health
core/interceptor.py    SCCP/TCAP/MAP decode path and write pipeline
core/store.py          SQLite store + async writer queue + retention
core/session.py        TCAP transaction and MSISDN/IMSI/MSC correlation
core/correlator.py     Bounded SRI event correlation
core/assembler.py      Concatenated SMS reassembly
core/otp_extractor.py  Regex + context scoring
sigtran/m3ua.py        M3UA codec (RFC 4666)
sigtran/asp.py         ASP state machine and heartbeat
sigtran/bridge.py      Threaded SCTP ↔ asyncio bridge, health/backoff
sigtran/sctp_transport.py  pysctp transport and dependency detection
ss7/                   SCCP, TCAP, BER, MAP, TPDU, GSM7, TBCD
tests/                 Unit and protocol robustness tests
```

## Known limitations

- MAP coverage is intentionally narrow: ForwardSM, SRI-SM and
  sendAuthenticationInfo. It is not a full MAP stack.
- No SS7 routing control plane, STP, MTP3 or SCCP connection-oriented modes.
- No lawful-interception interface and no carrier signaling link.
- TPDU support covers common SMS-DELIVER/SUBMIT/STATUS-REPORT cases, but not
  every national language table, enhanced validity period, or vendor DCS
  extension.
- No authentication on `/messages`, `/otps`, `/search`, `/stats` unless
  `server.api_key` is set; keep the API on loopback.
