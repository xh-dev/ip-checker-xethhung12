
# ip_checker_xethhung

Threat-intelligence IP/CIDR list syncer, lookup CLI, and RESTful API server.

This project was generated in its own subfolder. Run the commands below from
this project root, where `pyproject.toml` is located, rather than from the
parent directory used to run the generator.

## Project structure

```text
.
├── .gitignore
├── LICENSE
├── README.md
├── design.md
├── config.yaml
├── pyproject.toml
├── requirements.txt
├── dev-requirements.txt
├── install-dependencies.sh
├── build.sh
├── build-and-deploy.sh
├── scripts/
│   ├── extract_ips.py
│   └── sync-requirements.py
├── tests/
│   ├── fixtures/
│   ├── test_cli.py
│   ├── test_config.py
│   ├── test_metadata.py
│   ├── test_server.py
│   └── test_sources.py
└── src/
    └── ip_checker_xethhung/
        ├── __init__.py
        ├── __main__.py
        ├── _module_app.py
        ├── config.py
        ├── metadata.py
        ├── output.py
        ├── registry.py
        ├── server.py
        ├── _cmd/
        │   └── run.py
        └── sources/
            ├── __init__.py
            ├── base.py
            ├── firehol.py
            ├── ipsum.py
            └── abuseipdb.py
```

- `pyproject.toml` defines package metadata, runtime dependencies, and the
  `ip-checker-xethhung` installed command. `requirements.txt` is the source
  of truth for runtime dependencies; `scripts/sync-requirements.py` copies them into
  `project.dependencies` before builds.
- `dev-requirements.txt` lists development tools. `install-dependencies.sh`
  installs both requirements files.
- `build.sh` builds distributions; `build-and-deploy.sh` builds and uploads
  them. `LICENSE`, `.gitignore`, and this `README.md` provide the initial
  license, ignore rules, and project documentation.
- `_module_app.py` contains the starter `start_app()` function, which is
  exported by `__init__.py`. `_cmd/run.py` calls it and is the installed
  command's entry point.
- `__main__.py` supports `python -m ip_checker_xethhung` and calls the same
  command entry point. Its optional development secrets loading is described
  below.

## Development and release call routes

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

### Source development and debugging

Install the development tools and dependencies with
`./install-dependencies.sh`. In a debugger, run
`src/ip_checker_xethhung/__main__.py` as a Python file, set the working
directory to the project root, and set `DEV=1` in the debug configuration.
The `DEV` block adds the `src` directory to `sys.path`, allowing imports from
the source tree, and loads `env.sec` if present (see below). `DEV` is enabled
whenever the variable is present, even if its value is empty; it is not a
Python debugger switch.

Alternatively, make the source package discoverable before starting Python:

```shell
DEV=1 PYTHONPATH=src python -m ip_checker_xethhung
```

An editable installation (`python -m pip install -e .`) also makes the source
package discoverable for `python -m`. Python resolves the package and executes
its `__init__.py` before `__main__.py` when using `-m`. Consequently,
`__main__.py` cannot fix package discovery for that invocation, and its
secrets loading occurs after `__init__.py` and `_module_app.py` have been
imported. Avoid reading secrets at their import time; read them inside
`start_app()` or later instead.

### Build and release

`./build.sh` first runs `scripts/sync-requirements.py`, then clears `dist/` and builds
distributions, including a wheel. `./build-and-deploy.sh` calls `build.sh`,
so it uses the same sync step. A sync or build failure stops the scripts
before building or uploading, respectively.
Install the resulting wheel with `python -m pip install <wheel-file>`; the
installer creates `ip-checker-xethhung` from this configuration:

```toml
[project.scripts]
ip-checker-xethhung = "ip_checker_xethhung._cmd.run:main"
```

The wheel is an installation archive, not a command that runs by itself. The
installed command invokes `_cmd.run.main` directly and does not execute
`__main__.py`, so it neither changes `sys.path` nor loads `env.sec`, even if
`DEV` is set. Supply release configuration through the environment or your
own configuration mechanism. Running `python -m ip_checker_xethhung` after
installation still uses `__main__.py` and its `DEV` behavior.

`./build-and-deploy.sh` builds and uploads the distributions with Twine.
Review the package metadata, version, license, dependencies, and publication
target before uploading.

### Runtime dependency synchronization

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

### Customizing the starter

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

## Execution

Run through python interpreter:
```shell
python -m ip_checker_xethhung --help
```

Run through python project script:
```shell
ip-checker-xethhung --help
```

### CLI Commands

All commands accept `--config <path>` (defaults to `./config.yaml`).

#### `config-gen` — Generate sample configuration
```shell
ip-checker-xethhung config-gen
ip-checker-xethhung config-gen --output ./my-config.yaml --force
```

#### `sync` — Download threat lists
```shell
# Sync all enabled sources (skips API-key sources with a warning if key is unset)
ip-checker-xethhung sync --all

# Sync a single named source
ip-checker-xethhung sync --from abuse-ip-db
```

#### `check` — Check single IP or batch file
```shell
# Check a single IP
ip-checker-xethhung check --ip 151.243.11.104
# Output: [FLAGGED] 151.243.11.104 (2 of 3 matched: firehol_level1, ipsum)

# Check a single IP with full per-source JSON details
ip-checker-xethhung check --ip 151.243.11.104 --json

# Check a file of IPs or /32|/128 host CIDRs (one per line)
ip-checker-xethhung check -f ips.txt
ip-checker-xethhung check -f ips.txt --json
```

#### `server` — RESTful HTTP API server
```shell
ip-checker-xethhung server --host 127.0.0.1 --port 8000

# Disable /api/v1/sync endpoints
ip-checker-xethhung server --read-only
```

Endpoints:
- `POST /api/v1/sync/all` — Sync all enabled sources (returns `403` when `--read-only` is set).
- `GET /api/v1/check/{ip}` — Check a single IPv4/IPv6 address and return JSON details.
- `POST /api/v1/check` — Check a JSON array of IP or `/32`|`/128` CIDR strings (or `{"ips": [...]}`).

#### Helper script: `scripts/extract_ips.py`
Extract distinct client IPs from access logs for batch checking:
```shell
python scripts/extract_ips.py access.log > ips.txt
ip-checker-xethhung check -f ips.txt
```

### Environment secrets
When running `python -m ip_checker_xethhung` with `DEV` set, the application
loads key-value pairs from `env.sec` in the current working directory into
the process environment if the file exists, replacing existing values with
the same names. The file must be encrypted using
[py-secrets-xethhung12](https://github.com/xh-dev/py-secrets-xethhung12).
The encryption key is resolved through the default OS keyring, or the
`SECRETS_KEY` environment variable if no keyring key is available. For example:

```shell
py-secrets-xethhung12 -f env.sec set MY_SETTING my-value
DEV=1 python -m ip_checker_xethhung
```

Without `DEV`, or when `env.sec` is absent, no secrets are loaded. The
installed project script does not use this module entry point and does not
load `env.sec`. The secrets package is a development dependency, not a
runtime dependency.

## Development
The project requires `python` (3+ version) installed and `pip` ready for use on adding manage dependencies

#### Tools
|Name|Platform|Type|Description|
|---|---|---|---|
|install-dependencies.sh|shell|script| The scripts for installing depencies required|
|build.sh|shell|script| The scripts for build the package|
|scripts/sync-requirements.py|Python|script| Sync runtime dependencies into pyproject.toml before builds|
|build-and-deploy.sh|shell|script| The scripts for build and deploy the package|

* install-dependencies.sh
The script will install dependencies listed in `dev-requirements.txt` and `requirements.txt`. The first requirement file contains the dependencies for development like build and deploy tools. The second requirement file defined all required dependencies for the making the package works (**actual dependencies**).

## Useful Scripts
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

Base on current version, update the minor number directly
`python -m xh_py_project_versioning --minor -d` \
In case current version is `0.0.1`, the updated version will be `1.0.0` 