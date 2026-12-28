# S4nt3t

S4nt3t finds likely bugs in bug bounty programs you are allowed to test, confirms them with harmless checks, and drafts the report. It never exploits a bug and never submits a report for you. Use it from a dashboard in your browser or from the terminal.

Only scan targets whose rules allow automated scanning, or that you own.

## Install

You need Linux, macOS, or Windows with [WSL](https://learn.microsoft.com/windows/wsl/install), plus Git, GCC, [Go](https://go.dev/doc/install) and [uv](https://docs.astral.sh/uv/).

```sh
git clone https://github.com/Emmanuel-Timothy/s4nt3t && cd s4nt3t
uv tool install .
s4nt3t setup     # installs subfinder, httpx, katana, nuclei and its templates
s4nt3t doctor    # checks that everything is there
```

## Use the dashboard

```sh
s4nt3t dashboard
```

It opens on your own computer only, at an address that holds a private token.

The menu has an overview, your assets (every site the scans reached), scans, findings and reports. The box above it switches between one program and all of them.

## Use the terminal

```sh
s4nt3t program add acme --allow '*.example.com' --exclude pay.example.com --exclude /logout
s4nt3t scan acme            # Ctrl+C stops it, --resume continues it, --deep runs more checks
s4nt3t map acme             # sites, libraries and addresses it found
s4nt3t findings acme
s4nt3t finding 3            # evidence for one finding
s4nt3t report 3 --edit      # then --reviewed, then --export report.md
```

## Access control testing

Give S4nt3t two of your own test accounts and it checks whether one can read the other's pages, a bug ready-made scanners usually miss. You paste a session you already hold, so S4nt3t never signs in for you.

```sh
# Copy a signed-in Cookie or Authorization header from your browser's dev tools.
s4nt3t account add acme --label A --header 'Cookie: session=...' \
    --check-url https://app.example.com/account --check-contains 'a@example.com'
s4nt3t account add acme --label B --header 'Cookie: session=...' \
    --check-url https://app.example.com/account --check-contains 'b@example.com'
s4nt3t account list acme
s4nt3t scan acme            # the scan now runs the access-control test too
```

During the scan, S4nt3t browses as each account to learn which pages belong to whom, then asks for one account's pages while signed in as the other. A page the second account can read, but a signed-out request cannot, becomes a finding. It sends read-only (GET) requests only, through the same scope and rate limits as every scan, and only ever between your own two accounts. The check address and phrase are optional but recommended: they let S4nt3t confirm both sessions are live and belong to different users. Sessions are encrypted on your computer. You can also manage accounts on a program's page in the dashboard.

## Try it on a practice app

[OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) is vulnerable on purpose.

```sh
docker run --rm -p 127.0.0.1:3000:3000 bkimminich/juice-shop
s4nt3t program add juice --allow 127.0.0.1:3000 --local --rate 40 --rules-ok
s4nt3t scan juice
```

## What it looks for

- **In pages:** exposed Git and settings files, folder listings, unsafe CORS, open redirects and unescaped input, plus the nuclei checks that only read.
- **In scripts:** hidden addresses and leaked keys. A key is masked in the evidence and never tried.
- **In APIs:** endpoints listed by OpenAPI and GraphQL descriptions. Only plain GET addresses are opened. The rest are listed for you to check by hand.
- **In libraries:** JavaScript libraries with published vulnerabilities. A version match alone is never marked as confirmed.

Addresses that sound like they change something, such as `/logout` or `/user/delete`, are listed and not opened by S4nt3t's own checks. The crawler and nuclei can still open them, so exclude the ones that matter.

## How it stays in scope

All scanner web traffic goes through one local gateway, which reads each full request before it leaves.

- Hosts, paths and redirects outside the scope are dropped.
- Only GET, HEAD and OPTIONS requests pass.
- One request limit covers every scanner. The default is 5 per second.
- Private addresses are blocked unless you mark the program as a practice target.
- If the gateway stops, the scan stops.

Three things don't pass through it: subfinder's lookups, which ask public data sources, ordinary DNS lookups, and library lookups, which send only a library's name and version to npm's public advisory service. A GET request can still change something on a badly built site, so exclude paths such as `/logout` or `/delete`.

Data is kept in `~/.s4nt3t`. Set `S4NT3T_HOME` to move it.

## Work on the code

```sh
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check .
```

To include the slow test that runs the real scanners against a built-in test site, after `s4nt3t setup`:

```sh
S4NT3T_REAL=1 S4NT3T_REAL_BIN=~/.s4nt3t/bin S4NT3T_TEMPLATES=~/.s4nt3t/nuclei-templates uv run pytest tests/test_real_scanners.py
```
