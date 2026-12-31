# ip_checker_xethhung12

Check IP addresses against locally synced threat-intelligence lists and
IP2Location data, from the command line or a REST API.

| Data | Used by | Credential |
|---|---|---|
| [FireHOL level1](https://github.com/firehol/blocklist-ipsets) | `check` | none |
| [IPsum](https://github.com/stamparm/ipsum) (score 3 or higher) | `check` | none |
| [AbuseIPDB](https://www.abuseipdb.com/) blacklist | `check` | `ABUSEIPDB_API_KEY` |
| [IP2Location LITE](https://lite.ip2location.com) location (DB11), proxy (PX12), ASN | `info` | `IP2LOCATION_TOKEN` |

Lookups are local: checked addresses are not sent to these providers.

## Contents

- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Command line](#command-line)
- [REST API](#rest-api)
- [Docker](#docker)
- [Development](#development)

## Quick start

Requires Python 3.11 or later. From the project root:

```shell
python -m venv .venv && source .venv/bin/activate
pip install .

export ABUSEIPDB_API_KEY=your-key        # optional
export IP2LOCATION_TOKEN=your-token      # optional

ip-checker-xethhung12 sync --all
ip-checker-xethhung12 check --ip 8.8.8.8
ip-checker-xethhung12 info --ip 8.8.8.8
```

## Configuration

Commands read `./config.yaml`; use `--config <path>` (before the command) for
another file. Generate a sample with:

```shell
ip-checker-xethhung12 config-gen
ip-checker-xethhung12 config-gen --output ./my-config.yaml --force
```

| Key | Meaning |
|---|---|
| `storage.dir` | Where data is stored. Relative paths start from the current directory. |
| `sources.<name>` | A threat list: `enabled`, `url`, `format`, and optionally `api_key`, `min_score`, `params`. |
| `ip2location.enabled` | Turns IP2Location sync and lookup on or off. |
| `ip2location.token` | Download token from your IP2Location LITE account. |
| `ip2location.databases` | File codes for `location`, `proxy` and `asn`. Only CSV editions work; IPv6 editions also cover IPv4. |

`${NAME}` in `api_key` and `token` is read from the environment, so secrets
stay out of the file.

## Command line

### `sync`: download data

```shell
ip-checker-xethhung12 sync --all                      # everything enabled
ip-checker-xethhung12 sync --from abuse-ip-db         # one source
ip-checker-xethhung12 sync --from ip2location         # all three IP2Location databases
ip-checker-xethhung12 sync --from ip2location-asn     # or -location, -proxy
```

`sync --all` skips sources whose key or token is unset, with a warning.
IP2Location files are large and free downloads have a daily quota.

### `check`: threat lists

```shell
ip-checker-xethhung12 check --ip 151.243.11.104
# [FLAGGED] 151.243.11.104 (2 of 3 matched: firehol_level1, ipsum)

ip-checker-xethhung12 check --ip 151.243.11.104 --json   # per-source details
ip-checker-xethhung12 check -f ips.txt                   # batch summary
ip-checker-xethhung12 check -f ips.txt --json
```

- A flagged address does not change the exit code; read the output.
- Sources that have not been synced are not counted, so `0 of 0 matched` means
  nothing was checked.
- FireHOL level1 includes private and reserved ranges, so addresses such as
  `192.168.x.x` can be flagged.
- IP2Location proxy data is not part of this verdict.

### `info`: location, ASN and proxy

```shell
ip-checker-xethhung12 info --ip 8.8.8.8                  # CSV: header + one line
ip-checker-xethhung12 info --ip 8.8.8.8 --json           # detailed JSON
ip-checker-xethhung12 info -f ips.txt > info.csv         # header + one line per IP
ip-checker-xethhung12 info -f ips.txt --json
```

`location_status` and `asn_status` are `FOUND`, `NOT_FOUND`, `UNSYNCED`,
`UNSUPPORTED` (IPv6 address with an IPv4 database) or `ERROR`. `is_proxy` is
`yes` or `no`, or one of those statuses when unknown.

### Input files

`-f` takes one IP address or `/32` (IPv4) / `/128` (IPv6) entry per line.
Blank lines and `#` comments are ignored. One invalid line stops the run.

To build a list from an access log whose lines start with the client IP:

```shell
python scripts/extract_ips.py access.log > ips.txt
```

## REST API

```shell
export API_READ_TOKEN=$(openssl rand -hex 32)
export API_UPDATE_TOKEN=$(openssl rand -hex 32)
ip-checker-xethhung12 server --host 127.0.0.1 --port 8000
ip-checker-xethhung12 server --read-only                 # disable sync endpoints
```

### Authentication

Send `Authorization: Bearer <token>`.

| Endpoints | Token (environment variable) |
|---|---|
| `/api/v1/sync/...` | `API_UPDATE_TOKEN` |
| all others | `API_READ_TOKEN` |

A missing or wrong token returns `404`, and the reason is logged to the
server's stderr. If a variable is unset, its endpoints always return `404`.
The server speaks plain HTTP, so put it behind a TLS proxy before exposing it
to a network.

### Endpoints

| Method and path | Description |
|---|---|
| `POST /api/v1/sync/all` | Sync everything enabled. |
| `POST /api/v1/sync/ip2location` | Sync the IP2Location databases (also `ip2location-location`, `-proxy`, `-asn`). |
| `GET /api/v1/check/{ip}` | Threat-list result for one address. |
| `POST /api/v1/check` | Batch check: a JSON array of IP or `/32`, `/128` strings, or `{"ips": [...]}`. |
| `GET /api/v1/info/{ip}` | IP2Location details for one address. |

With `--read-only`, sync requests with a valid update token return `403`.

```shell
curl -H "Authorization: Bearer $API_UPDATE_TOKEN" -X POST http://127.0.0.1:8000/api/v1/sync/all
curl -H "Authorization: Bearer $API_READ_TOKEN" http://127.0.0.1:8000/api/v1/check/8.8.8.8
curl -H "Authorization: Bearer $API_READ_TOKEN" http://127.0.0.1:8000/api/v1/info/8.8.8.8
curl -H "Authorization: Bearer $API_READ_TOKEN" -d '["8.8.8.8", "1.1.1.1"]' http://127.0.0.1:8000/api/v1/check
```

### Postman

Import `postman_collection.json`, then set `api_read_token` and
`api_update_token` (and `base_url` if the server is not on
`http://127.0.0.1:8000`).

## Docker

The image runs the server. Set the variables above, then:

```shell
docker build -t ip-checker-xethhung12 .
docker run -d --name ip-checker -p 127.0.0.1:8000:8000 \
  -e ABUSEIPDB_API_KEY -e IP2LOCATION_TOKEN \
  -e API_READ_TOKEN -e API_UPDATE_TOKEN \
  -v ip-checker-data:/app/data ip-checker-xethhung12
```

- The image ships without data. Call `POST /api/v1/sync/all` once, and again
  whenever you want updates; nothing syncs on a schedule.
- If you use `sudo`, add
  `--preserve-env=ABUSEIPDB_API_KEY,IP2LOCATION_TOKEN,API_READ_TOKEN,API_UPDATE_TOKEN`
  to `sudo docker run`, or the variables are not passed on.
- To disable sync, append `server --host 0.0.0.0 --read-only` to `docker run`.
- `config.yaml` is copied into the image. To override it, add
  `-v "$PWD/config.yaml:/app/config.yaml:ro"`.

## Attribution

This product uses IP2Location LITE data from https://lite.ip2location.com.
The other data sources have their own terms; check them before redistributing
results.

## Development

### Project structure

```text
.
├── Dockerfile
├── config.yaml
├── pyproject.toml
├── requirements.txt          # runtime dependencies (source of truth)
├── dev-requirements.txt
├── install-dependencies.sh
├── build.sh
├── build-and-deploy.sh
├── scripts/
│   ├── extract_ips.py
│   └── sync-requirements.py
└── src/ip_checker_xethhung12/
    ├── __init__.py
    ├── __main__.py           # python -m entry point
    ├── _cmd/run.py           # command-line parser
    ├── _module_app.py        # CLI commands
    ├── server.py             # REST API
    ├── auth.py               # API tokens
    ├── config.py
    ├── ip2location.py
    ├── metadata.py
    ├── output.py
    ├── registry.py
    └── sources/              # one module per threat-list format
```

### Development and release call routes

![Development and production calling routes](https://puml.webutils.space/svg/VLHDSvim5BphLxonB-qXT0YsO_kG2M3ezD1Efkd7eUam2WXR3KWQIIJDTFBVAmbXupYjJvYtks-r2rmfZQNksWOrfDQWEKYwtMceg2IbffmXTK-Pm1AtS8VB-wta7QjItd09qtoPntawGgWThlWZPLkeSQF8Q5AH6dUDpZdJdt1Bu0OpTKCahL_7-0LXThwAaX4abf8_-k5YTZ5RdWo_x6XvpuXI40RpqH2Ncik4ouf8pu-YMJW_WVnlkuq4isr3u0y2I4xYS3yx6Qz9ayqy2ytTpprKCY8XNABdaN2dI8dLlsJ3V9wlNigkPd6KBCtTKyFFo9q4DkI1D5mGwVzFhYMlEjUgtIWdW1LyDHVeSB39UsByOKqgk7xIEuCKalyouuapDnYT54MBAIkAG3pTiez6rd3DYehSTLiWJCidf-udqqsInNas5jXatq0HtObRfcG90kiTO5O15zOVRep8Gs30JiQSvCPYOPhb-S9bV71IjjKxsJ7dn9fwyzPnKjwsLd2QRRBLyUwYe8ngRzwz00KM0iXlmQLsvCnTlifjtP4iuPZkryP2x6dFQ4_xO85DOs8jUr-tx54Qbc_XUtzjWahpDBj0--hWxCVqVBw8ikJdsUKGvzhdNDC-TT4tTTOYswQbX8iuciMMCYYlmMG4zAKDv2M3_PhWyX3t6cWDjYcgR5a3-CZJaBDR4FG5e67haPK3qZzJWIeb5Lhr3mmQvePqaKPnjh4atyI8SmWS-U4HmHQmzbsQSzOTwxzZLuHLzZlt5m00)

<details>
<summary>PlantUML source</summary>

```plantuml
@startuml
left to right direction
skinparam backgroundColor #F8FAFC
skinparam shadowing false
skinparam defaultFontName SansSerif
skinparam defaultFontColor #1E293B
skinparam ArrowColor #64748B
skinparam ArrowThickness 1.5
skinparam actorBorderColor #334155
skinparam actorFontColor #1E293B
skinparam rectangle {
  BackgroundColor #FFFFFF
  BorderColor #CBD5E1
  RoundCorner 18
}
skinparam usecase {
  BackgroundColor #F1F5F9
  BorderColor #94A3B8
  FontColor #1E293B
}
actor Developer
actor "Production user" as User
rectangle "Generated Python project" {
  usecase "__main__.py\nModule or debug entry" as Module #DBEAFE
  usecase "DEV setup\nsrc path and optional env.sec" as DevSetup #EFF6FF
  usecase "_cmd/run.py\nmain()" as Command #EDE9FE
  usecase "__init__.py\nstart_app export" as Export #EDE9FE
  usecase "_module_app.py\nstart_app()" as App #EDE9FE
}
usecase "Installed command\nwrapper" as Wrapper #DCFCE7
Developer -[#2563EB]-> Module : debug file or python -m
User -[#16A34A]-> Wrapper : run installed command
Module .[#2563EB].> DevSetup : if DEV is set
Module -[#2563EB]-> Command : run.main()
Wrapper -[#16A34A]-> Command : project.scripts entry
Command -[#7C3AED]-> Export : project.start_app()
Export -[#7C3AED]-> App : exported function
@enduml
```

</details>

The SVG URL contains the compressed PlantUML source; regenerate the URL after
editing the diagram.

`__init__.py` exports `start_app` from `_module_app.py`; `_cmd/run.py` imports
the package and calls that export. Both routes run the same command and
application code. The module route also works after installation; it is not
restricted to development.

#### Source development and debugging

Install the development tools and dependencies with
`./install-dependencies.sh`. In a debugger, run
`src/ip_checker_xethhung12/__main__.py` as a Python file, set the working
directory to the project root, and set `DEV=1` in the debug configuration.
The `DEV` block adds the `src` directory to `sys.path`, allowing imports from
the source tree, and loads `env.sec` if present (see below). `DEV` is enabled
whenever the variable is present, even if its value is empty; it is not a
Python debugger switch.

Alternatively, make the source package discoverable before starting Python:

```shell
DEV=1 PYTHONPATH=src python -m ip_checker_xethhung12
```

An editable installation (`python -m pip install -e .`) also makes the source
package discoverable for `python -m`. Python resolves the package and executes
its `__init__.py` before `__main__.py` when using `-m`. Consequently,
`__main__.py` cannot fix package discovery for that invocation, and its
secrets loading occurs after `__init__.py` and `_module_app.py` have been
imported. Avoid reading secrets at their import time; read them inside
`start_app()` or later instead.

#### Build and release

`./build.sh` first runs `scripts/sync-requirements.py`, then clears `dist/` and builds
distributions, including a wheel. `./build-and-deploy.sh` calls `build.sh`,
so it uses the same sync step. A sync or build failure stops the scripts
before building or uploading, respectively.
Install the resulting wheel with `python -m pip install <wheel-file>`; the
installer creates `ip-checker-xethhung12` from this configuration:

```toml
[project.scripts]
ip-checker-xethhung12 = "ip_checker_xethhung12._cmd.run:main"
```

The wheel is an installation archive, not a command that runs by itself. The
installed command invokes `_cmd.run.main` directly and does not execute
`__main__.py`, so it neither changes `sys.path` nor loads `env.sec`, even if
`DEV` is set. Supply release configuration through the environment or your
own configuration mechanism. Running `python -m ip_checker_xethhung12` after
installation still uses `__main__.py` and its `DEV` behavior.

`./build-and-deploy.sh` builds and uploads the distributions with Twine.
Review the package metadata, version, license, dependencies, and publication
target before uploading.

#### Runtime dependency synchronization

Edit `requirements.txt`, not `project.dependencies` in `pyproject.toml`.
Each build replaces that dependency array, preserving the remaining TOML
configuration and comments. An empty requirements file clears runtime
dependencies. Development dependencies are not copied into wheel metadata.
To sync without building, run `python scripts/sync-requirements.py`.

Use one PEP 508 requirement per line, for example:

```text
requests>=2.32
httpx[http2]>=0.28
importlib-metadata>=8; python_version < "3.12"
```

Blank lines, full-line comments, and inline comments separated by whitespace
are supported. Pip-specific options (`-r`, `-e`, index URLs, hashes), bare
paths, and line continuations are not supported; invalid entries stop the
sync without changing `pyproject.toml`. Install development dependencies
first: the sync script uses `packaging` for validation and `tomlkit` to
preserve TOML formatting.

#### Customizing the starter

- Replace or extend `start_app()` in `_module_app.py` with application logic.
  Update its export in `__init__.py` and the call in `_cmd/run.py` if you
  change its name or signature.
- Put shared command-line parsing and startup logic in `_cmd/run.py` so both
  entry routes use it. If you change the installed entry point, update
  `[project.scripts]` in `pyproject.toml`.
- Keep development-only setup in `__main__.py`; move any setup required by
  both routes into shared code instead. Do not rely on `DEV` or `env.sec`
  for the installed command.
- Declare packages needed at runtime in `requirements.txt`; the build sync
  updates `pyproject.toml` so wheel installation installs them.
  Put development-only tools in `dev-requirements.txt`.

### Environment secrets
When running `python -m ip_checker_xethhung12` with `DEV` set, the application
loads key-value pairs from `env.sec` in the current working directory into
the process environment if the file exists, replacing existing values with
the same names. The file must be encrypted using
[py-secrets-xethhung12](https://github.com/xh-dev/py-secrets-xethhung12).
The encryption key is resolved through the default OS keyring, or the
`SECRETS_KEY` environment variable if no keyring key is available. For example:

```shell
py-secrets-xethhung12 -f env.sec set MY_SETTING my-value
DEV=1 python -m ip_checker_xethhung12
```

Without `DEV`, or when `env.sec` is absent, no secrets are loaded. The
installed project script does not use this module entry point and does not
load `env.sec`. The secrets package is a development dependency, not a
runtime dependency.

### Requirements and tools
The project requires `python` (3+ version) installed and `pip` ready for use on adding manage dependencies

#### Tool list
|Name|Platform|Type|Description|
|---|---|---|---|
|install-dependencies.sh|shell|script| The scripts for installing dependencies required|
|build.sh|shell|script| The scripts for build the package|
|scripts/sync-requirements.py|Python|script| Sync runtime dependencies into pyproject.toml before builds|
|build-and-deploy.sh|shell|script| The scripts for build and deploy the package|

* install-dependencies.sh
The script will install dependencies listed in `dev-requirements.txt` and `requirements.txt`. The first requirement file contains the dependencies for development like build and deploy tools. The second requirement file defined all required dependencies for the making the package works (**actual dependencies**).

### Project Versioning
For version update in `pyproject.toml`.
This project use package [`xh-py-project-versioning`](https://github.com/xh-dev/xh-py-project-versioning) to manipulate the project version.

Simple usage includes:\
Base on current version, update the patch number with dev id
`python -m xh_py_project_versioning --patch` \
In case current version is `0.0.1`, the updated version will be `0.0.2-dev+000` 

To prompt the dev version to official version use command.
`python -m xh_py_project_versioning -r`.
Through the command, version `0.0.2-dev+000` will be prompt to `0.0.2` official versioning.

Base on current version, update the patch number directly
`python -m xh_py_project_versioning --patch -d` \
In case current version is `0.0.1`, the updated version will be `0.0.2` 

Base on current version, update the minor number directly
`python -m xh_py_project_versioning --minor -d` \
In case current version is `0.0.1`, the updated version will be `0.1.0` 

Base on current version, update the major number directly
`python -m xh_py_project_versioning --major -d` \
In case current version is `0.0.1`, the updated version will be `1.0.0`
