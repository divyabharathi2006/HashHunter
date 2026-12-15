<!-- cinematic-vfx-2026:begin -->
<p align="center"><img src="./readme-vfx/cinematic-2026.svg" width="100%" alt="Project-specific animated artwork" /></p>

## Local audit workbench

| Scope | Boundary |
| --- | --- |
| Hash analysis | Authorized samples only |
| Environment | Local workspace |
| Output | Verification and audit documentation |

The visual is a fictional digest display, not a live audit or recovered credential.

<!-- cinematic-vfx-2026:end -->


<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=Orbitron&weight=700&size=42&duration=3000&pause=1000&color=00E5FF&center=true&vCenter=true&width=900&height=90&lines=HASHHUNTER;LOCAL+HASH+AUDIT+DASHBOARD;AUTHORIZED+HASH+VERIFICATION" alt="HashHunter Animated Header" />

<img src="https://capsule-render.vercel.app/api?type=rect&color=0:020024,50:003B5C,100:00E5FF&height=3&section=header" width="100%" />

### `LOCAL SECURITY AUDITING // HASH ANALYSIS // CANDIDATE VERIFICATION`

<p>
  <img src="https://img.shields.io/badge/PROJECT-HASHHUNTER-00E5FF?style=for-the-badge&logo=target&logoColor=white" />
  <img src="https://img.shields.io/badge/PYTHON-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/FASTAPI-BACKEND-009688?style=for-the-badge&logo=fastapi&logoColor=white" />
  <img src="https://img.shields.io/badge/FRONTEND-VANILLA_JS-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black" />
</p>

<p>
  <img src="https://img.shields.io/badge/EXECUTION-LOOPBACK_ONLY-00C853?style=flat-square" />
  <img src="https://img.shields.io/badge/NETWORK-LOCAL_ONLY-00E5FF?style=flat-square" />
  <img src="https://img.shields.io/badge/STORAGE-VOLATILE_MEMORY-8A2BE2?style=flat-square" />
  <img src="https://img.shields.io/badge/AUTHORIZED_USE_ONLY-FF5252?style=flat-square" />
</p>

**An authorized-use-only, loopback-hosted dashboard for bounded candidate verification against hashes you own or have explicit permission to assess.**

<img src="https://capsule-render.vercel.app/api?type=wave&color=0:00E5FF,50:003B5C,100:020024&height=100&section=header" width="100%" />

</div>

---

## <img src="https://readme-typing-svg.demolab.com?font=Orbitron&weight=600&size=22&duration=2500&pause=800&color=00E5FF&vCenter=true&width=550&height=35&lines=%5B+01+%5D+PROJECT+OVERVIEW" />

**HashHunter** is a local hash-auditing dashboard designed for bounded candidate verification against hashes that users own or are explicitly authorized to assess.

### Core characteristics

- Local FastAPI application.
- Vanilla JavaScript dashboard.
- Loopback-only hosting.
- Bounded candidate verification.
- Multiple supported hash formats.
- Local in-memory task management.
- No external network requests.
- No account access or network authentication attempts.
- No application database or third-party service.

> [!CAUTION]
> **Authorization is mandatory.** Use only for hashes you own or are explicitly authorized to test. The authorization checkbox is required for every job, but it does not replace legal or organizational approval.

### Architecture overview

```text
              ┌────────────────────────────┐
              │        HASHHUNTER          │
              │    Local Audit Dashboard  │
              └─────────────┬──────────────┘
                            │
              ┌─────────────▼──────────────┐
              │      VANILLA JS UI        │
              │                            │
              │ Hash Input / Import        │
              │ Candidate Configuration    │
              │ Task Controls               │
              │ Results / CSV Export        │
              └─────────────┬──────────────┘
                            │
              ┌─────────────▼──────────────┐
              │        FASTAPI             │
              │                            │
              │ Validation                 │
              │ Hash Recognition           │
              │ Candidate Verification     │
              │ Job Management             │
              └─────────────┬──────────────┘
                            │
              ┌─────────────▼──────────────┐
              │      LOCAL MEMORY         │
              │                            │
              │ Hashes / Candidates        │
              │ Job State / Results        │
              └────────────────────────────┘

                  127.0.0.1 ONLY
```

<sub>Conceptual architecture based on the supplied project description.</sub>

---

## <img src="https://readme-typing-svg.demolab.com?font=Orbitron&weight=600&size=22&duration=2500&pause=800&color=00E5FF&vCenter=true&width=550&height=35&lines=%5B+02+%5D+TECHNOLOGY+STACK" />

| Technology | Purpose |
|---|---|
| <img src="https://skillicons.dev/icons?i=python" width="22"/> Python 3.10+ | Backend runtime |
| <img src="https://skillicons.dev/icons?i=fastapi" width="22"/> FastAPI | Application API |
| Uvicorn | ASGI server |
| Vanilla JavaScript | Dashboard logic |
| HTML / CSS | Frontend interface |
| Argon2 / bcrypt | Password-hash verification |
| PyCryptodome | MD4 support |
| pytest | Automated testing |

### Runtime dependencies

| Dependency | Version |
|---|---|
| FastAPI / Uvicorn | As specified in requirements |
| `argon2-cffi` | 25.1.0 |
| `bcrypt` | 4.3.0 |
| `pycryptodome` | 3.23.0 |

PyCryptodome supplies MD4 because modern OpenSSL/Python builds do not consistently expose it.

---

## <img src="https://readme-typing-svg.demolab.com?font=Orbitron&weight=600&size=22&duration=2500&pause=800&color=00E5FF&vCenter=true&width=550&height=35&lines=%5B+03+%5D+INSTALLATION+&+SETUP" />

### Requirements

- Python 3.10+ recommended.
- The project is tested with the selected local Python environment.
- Runtime dependencies installed through `requirements.txt`.

### Windows PowerShell

Open PowerShell:

```powershell
cd "D:\Project 12"

# Create virtual environment
py -m venv .venv

# Activate environment
.\.venv\Scripts\Activate.ps1

# Install dependencies
python -m pip install -r requirements.txt

# Start HashHunter on loopback
python -m uvicorn app:app --host 127.0.0.1 --port 8000
```

### Linux / macOS

```sh
cd "/path/to/Project 12"

# Create virtual environment
python3 -m venv .venv

# Activate environment
. .venv/bin/activate

# Install dependencies
python -m pip install -r requirements.txt

# Start HashHunter on loopback
python -m uvicorn app:app --host 127.0.0.1 --port 8000
```

### Open the dashboard

```text
http://127.0.0.1:8000
```

<badge color="success">Loopback only</badge>

> [!IMPORTANT]
> Keep the bind address at `127.0.0.1`. Do not expose the dashboard to a network.

### Run automated tests

```powershell
python -m pytest -q
```

---

## <img src="https://readme-typing-svg.demolab.com?font=Orbitron&weight=600&size=22&duration=2500&pause=800&color=00E5FF&vCenter=true&width=550&height=35&lines=%5B+04+%5D+VERIFIED+HASH+FORMATS" />

The following formats have candidate verifiers in the application.

**Detected** means syntax/family recognition only. It does not imply that the format can be verified.

### Raw cryptographic hashes

| Format | Candidate encoding and computation | Limits / notes |
|---|---|---|
| MD5 | Hex; UTF-8 candidate bytes | Ambiguous 32-character digest |
| SHA-1 | Hex; UTF-8 candidate bytes | 40-character length is unique within this registry, but remains a heuristic |
| SHA-224 | Hex; UTF-8 candidate bytes | Ambiguous 56-character digest |
| SHA-256 | Hex; UTF-8 candidate bytes | Ambiguous 64-character digest |
| SHA-384 | Hex; UTF-8 candidate bytes | Ambiguous 96-character digest |
| SHA-512 | Hex; UTF-8 candidate bytes | Ambiguous 128-character digest |
| SHA3-224 | Hex; UTF-8 candidate bytes; Python `hashlib` | Shared output lengths with SHA-2 |
| SHA3-256 | Hex; UTF-8 candidate bytes; Python `hashlib` | Shared output lengths with SHA-2 |
| SHA3-384 | Hex; UTF-8 candidate bytes; Python `hashlib` | Shared output lengths with SHA-2 |
| SHA3-512 | Hex; UTF-8 candidate bytes; Python `hashlib` | Shared output lengths with SHA-2 |

Raw digest lengths are ambiguous for 32, 56, 64, 96, and 128 hexadecimal characters.

Select the algorithm manually for those lengths.

SHA-1's 40-character length is unique within this registry but remains a heuristic.

### NTLM

| Property | Details |
|---|---|
| Format | NTLM |
| Input | 32-hex digest |
| Computation | MD4 of candidate encoded as UTF-16LE |
| Selection | Separate explicit algorithm selection |
| Salt | Not supported |

NTLM is never inferred as NTLM versus MD5.

Configured salt is rejected for NTLM.

### bcrypt

| Property | Details |
|---|---|
| Supported variants | `$2a$`, `$2b$`, `$2y$` |
| Encoding | Modular crypt string |
| Candidate bytes | UTF-8 |
| Cost range | 4–12 |
| Input limit | bcrypt's 72-byte effective limit |

Inputs exceeding bcrypt's 72-byte effective limit are not evaluated.

There is no silent truncation.

### Argon2

Supported variants:

- Argon2id
- Argon2i
- Argon2d

Supported PHC version:

```text
v=19
```

Expected PHC structure:

```text
$argon2{variant}$v=19$m=...,t=...,p=...$salt$hash
```

| Parameter | Allowed range |
|---|---|
| Memory | 8–32,768 KiB |
| Time | 1–3 |
| Parallelism | 1–8 |
| Salt | 8–64 bytes |
| Output | 16–64 bytes |
| Memory relationship | At least `8*p` KiB |

PHC base64 encoding is used.

### HashHunter scrypt PHC subset

Expected structure:

```text
$scrypt$ln=...,r=...,p=...$salt$derived
```

| Parameter | Allowed range |
|---|---|
| `ln` | 10–20 |
| `r` | 1–16 |
| `p` | 1–8 |
| Calculated memory | Maximum 32 MiB |
| Salt | 8–64 bytes |
| Derived output | 16–64 bytes |

Standard base64 is used, with padding optional.

> [!NOTE]
> This is a deliberately narrow Passlib-style parameter subset, not support for every scrypt string.

### Django PBKDF2-SHA256

Expected structure:

```text
pbkdf2_sha256$iterations$salt$base64-digest
```

| Property | Supported value |
|---|---|
| Candidate encoding | UTF-8 |
| Salt encoding | UTF-8 |
| Iterations | 1–500,000 |
| Digest length | 32 bytes |

---

## <img src="https://readme-typing-svg.demolab.com?font=Orbitron&weight=600&size=22&duration=2500&pause=800&color=00E5FF&vCenter=true&width=550&height=35&lines=%5B+05+%5D+UNSUPPORTED+&+RECOGNIZED+FORMATS" />

### Recognized but not verified

| Format | Status |
|---|---|
| Unix `$1$` md5crypt | Unsupported |
| Unix `$5$` sha256crypt | Unsupported |
| Unix `$6$` sha512crypt | Unsupported |
| Passlib `$pbkdf2-sha256$...` | Unsupported |
| Django PBKDF2-SHA1 | Unsupported |
| Other PBKDF2 encodings | Unsupported |
| bcrypt costs outside safe range | Unsupported |
| Other bcrypt variants | Unsupported |
| Non-v19 Argon2 PHC | Unsupported |
| scrypt outside documented subset | Unsupported |
| LDAP `{SSHA}` | Unsupported |
| MySQL formats | Unsupported |
| PostgreSQL formats | Unsupported |
| Cisco formats | Unsupported |
| Application-specific encodings | Unsupported |

### Recognition limitations

- Python's `crypt` availability and behavior are not portable across Windows and Linux.
- HashHunter does not claim md5crypt, sha256crypt, or sha512crypt support.
- Malformed encodings are not verified.
- A prefix or length resemblance is not treated as verified support.
- Raw SHA-family hexadecimal detection is only a hint.
- Algorithms with equal digest lengths are reported as ambiguous.
- The backend rejects ambiguous raw inputs until a selection is supplied.
- NTLM is always explicitly selected.

---

## <img src="https://readme-typing-svg.demolab.com?font=Orbitron&weight=600&size=22&duration=2500&pause=800&color=00E5FF&vCenter=true&width=550&height=35&lines=%5B+06+%5D+INPUT+&+CANDIDATE+LIMITS" />

### TXT input

- One raw or structured hash per line.
- Blank lines are ignored.
- Lines beginning with `#` are ignored.
- Maximum 5,000 targets.
- Maximum input size: 512 KiB.

### CSV input

- Requires an exact `digest` header.
- Optional exact `algorithm` header for ambiguous raw digests.
- The UI's explicit algorithm selector overrides the CSV value.
- Import remains in browser memory.

### Duplicate and invalid target handling

Duplicate targets are identified in task status.

In a mixed batch:

- Malformed rows are marked `INVALID FORMAT`.
- Unsupported rows are marked `INVALID FORMAT`.
- Valid targets continue.
- Each target reports its own status.

### Target status values

| Status | Meaning |
|---|---|
| `pending` | Waiting for processing |
| `matched` | A candidate matched |
| `not_matched` | No candidate matched within the evaluated work |
| `not_tested_limit` | Candidate limit prevented further testing |
| `cancelled` | Target processing was cancelled |
| `error` | Processing error |
| `invalid_format` | Invalid or unsupported input format |

A batch with no valid target is rejected with line-specific parse reasons.

### Candidate modes

| Mode | Description |
|---|---|
| Dictionary | Streams a UTF-8 wordlist |
| Mask | Generates candidates lazily |
| Manual | Checks exactly one entered candidate |

Dictionary mode limits:

- Maximum wordlist size: 2 MiB.
- Maximum lines: 250,000.
- Optional small common-candidate transforms.

Mask mode supports:

```text
?l  Lowercase
?u  Uppercase
?d  Digits
?s  Special characters
?a  All
?c  Configured candidate character set
```

Manual mode checks exactly one entered candidate.

### Candidate and job limits

| Control | Limit |
|---|---|
| Default candidate ceiling | 250,000 |
| Maximum candidate ceiling | 1,000,000 |
| Job orchestration threads | At most 2 |
| Structured password-hash non-manual jobs | Maximum 100 candidates per task |

The bounded pool is used for job orchestration. It is **not** a claim of CPU parallelism.

Work is cooperative for:

- Pause.
- Resume.
- Cancel.

To bound intentionally slower encoded KDF work, non-manual jobs containing any structured password-hash target are capped at 100 candidates per task.

The API reports the effective cap.

Each encoded format also enforces the work-factor limits documented above.

---

## <img src="https://readme-typing-svg.demolab.com?font=Orbitron&weight=600&size=22&duration=2500&pause=800&color=00E5FF&vCenter=true&width=550&height=35&lines=%5B+07+%5D+SALT+HANDLING+&+ENCODINGS" />

### Structured password hashes

Structured formats carry their own:

- Salts.
- Parameters.
- Encodings.

Raw salt controls do not modify structured formats.

### Raw hash salt behavior

For raw hashes:

- An optional explicit salt is UTF-8 encoded.
- The salt can be prepended or appended as selected.

### Legacy TXT convention

The legacy input format:

```text
algorithm$salt$digest
```

is a HashHunter convention.

It means:

- Use the named raw digest.
- Encode the salt as UTF-8.
- Prepend the UTF-8 salt bytes.

It is not a standard password-hash format.

---

## <img src="https://readme-typing-svg.demolab.com?font=Orbitron&weight=600&size=22&duration=2500&pause=800&color=00E5FF&vCenter=true&width=550&height=35&lines=%5B+08+%5D+RESULTS+&+EXPORTS" />

### Candidate visibility

The current candidate is intentionally never streamed or displayed.

Plaintext appears only after a successful verifier match.

### Export Results CSV

CSV export is:

- Explicitly initiated by the user.
- A browser download.
- Generated with verified candidate values.
- Not persisted by the server.

> [!WARNING]
> Exported results can contain recovered plaintext candidate values. Protect downloaded files appropriately.

### Result handling

| Data | Behavior |
|---|---|
| Current candidate | Never streamed or displayed |
| Successful match | Plaintext shown after verifier match |
| Job state | Volatile task state |
| CSV export | Explicit user-requested browser download |
| Server-side result file | Not persisted |

---

## <img src="https://readme-typing-svg.demolab.com?font=Orbitron&weight=600&size=22&duration=2500&pause=800&color=00E5FF&vCenter=true&width=550&height=35&lines=%5B+09+%5D+DEMO+&+SAMPLE+VECTORS" />

The demo button creates a local SHA-256 digest for the built-in training word:

```text
password
```

This is deliberately weak demo data, not a secure credential.

Tests create their own safe vectors locally.

Tests do not include user-provided hashes.

---

## <img src="https://readme-typing-svg.demolab.com?font=Orbitron&weight=600&size=22&duration=2500&pause=800&color=00E5FF&vCenter=true&width=550&height=35&lines=%5B+10+%5D+HASHING+IS+NOT+ENCRYPTION" />

<blockquote>
  <b>Cryptographic hashing and encryption are different operations.</b>
</blockquote>

### Encryption

Encryption is intended to be reversible with a key.

### Hashing

A cryptographic hash is a one-way digest. It cannot be decrypted.

### How HashHunter works

1. The user supplies a hash.
2. The application identifies or validates its supported format.
3. The selected verifier is applied to each supplied candidate.
4. The computed result is compared with the supplied hash.
5. A successful match displays the tested candidate.

A match shows only a tested candidate.

No match does not establish that the original input is unrecoverable.

---

## <img src="https://readme-typing-svg.demolab.com?font=Orbitron&weight=600&size=22&duration=2500&pause=800&color=00E5FF&vCenter=true&width=550&height=35&lines=%5B+11+%5D+PRIVACY+&+DATA+SECURITY" />

### Local data handling

- Hashes remain in process memory.
- Candidate lists remain in process memory.
- Job state remains in process memory.
- No application database is used.
- No telemetry is used.
- No third-party service is used.
- Request bodies are not logged.
- Recovered values are not logged.
- State disappears when the process exits.

### Confirmed matches

A confirmed matching candidate is retained in volatile task state for:

- Results panel display.
- Optional user-requested CSV export.

### Outside the application memory boundary

The following are outside the app's in-memory boundary:

- Browser downloads.
- Screenshots.
- Crash dumps.
- Browser extensions.
- Operating system storage.

### Shutdown behavior

Jobs are bounded and volatile.

On shutdown:

1. Active work is cancelled.
2. Worker threads are awaited.
3. The application does not retain task state after process exit.

> [!IMPORTANT]
> HashHunter is a local auditing and learning tool, not a general-purpose recovery product.

---

## <img src="https://readme-typing-svg.demolab.com?font=Orbitron&weight=600&size=22&duration=2500&pause=800&color=00E5FF&vCenter=true&width=550&height=35&lines=%5B+12+%5D+PASSWORD+STORAGE+ADVICE" />

### Weak password-storage algorithms

The following are not suitable for password storage:

- MD5.
- SHA-1.
- SHA-224.
- SHA-256.
- SHA-384.
- SHA-512.
- SHA-3.

SHA-family hashes are fast general-purpose digests and are unsuitable alone for password storage.

### Recommended password-storage algorithms

| Algorithm | Guidance |
|---|---|
| Argon2id | Preferred option |
| scrypt | Appropriate alternative |
| bcrypt | Appropriate alternative |
| PBKDF2-HMAC | Appropriate alternative |

### Password-storage best practices

- Prefer Argon2id.
- Generate a unique random salt for every password.
- Calibrate memory and time costs.
- Maintain the selected password-hashing configuration correctly.
- Never invent or reuse salts or work factors based on this tool.

---

## <img src="https://readme-typing-svg.demolab.com?font=Orbitron&weight=600&size=22&duration=2500&pause=800&color=00E5FF&vCenter=true&width=550&height=35&lines=%5B+13+%5D+TESTING+&+VALIDATION" />

### Run the test suite

```powershell
python -m pytest -q
```

### Validation areas

| Area | Requirement |
|---|---|
| Hash parsing | Validate supported and unsupported formats |
| Algorithm selection | Verify ambiguous digest handling |
| Candidate verification | Verify supported candidate encodings |
| Input validation | Enforce documented input limits |
| Job management | Verify bounded task behavior |
| Authorization | Require checkbox for every job |
| Results | Display plaintext only after successful match |
| Export | User-initiated CSV download |
| Shutdown | Cancel active work and wait for worker threads |

<sub>Use the automated test suite and project implementation as the source of actual test results.</sub>

---

## <img src="https://readme-typing-svg.demolab.com?font=Orbitron&weight=600&size=22&duration=2500&pause=800&color=00E5FF&vCenter=true&width=550&height=35&lines=%5B+14+%5D+SECURITY+BOUNDARIES" />

### Network restrictions

HashHunter is designed for local use.

| Security boundary | Behavior |
|---|---|
| Bind address | `127.0.0.1` |
| External requests | None |
| Account access | Not attempted |
| Network authentication | Not attempted |
| Third-party integrations | Not used |
| Database | Not used |
| Telemetry | Not used |
| Task storage | Volatile process memory |

### Authorization requirements

Every job requires the authorization checkbox.

This is an application-level confirmation, not proof of legal permission.

Users remain responsible for obtaining the required authorization before testing any hash.

---

## <img src="https://readme-typing-svg.demolab.com?font=Orbitron&weight=600&size=22&duration=2500&pause=800&color=00E5FF&vCenter=true&width=550&height=35&lines=%5B+15+%5D+PROJECT+SUMMARY" />

<div align="center">

| Component | Implementation |
|---|---|
| Application | HashHunter |
| Backend | FastAPI |
| Frontend | Vanilla JavaScript |
| Runtime | Python 3.10+ |
| Hosting | Loopback only |
| Hash verification | Bounded candidate checks |
| Supported formats | Documented verifier registry |
| Persistence | Volatile memory |
| Reporting | User-requested CSV |
| Network access | No external requests |
| Testing | pytest |

<img src="https://capsule-render.vercel.app/api?type=rect&color=0:00E5FF,50:003B5C,100:020024&height=3&section=footer" width="100%" />

<img src="https://readme-typing-svg.demolab.com?font=Orbitron&weight=700&size=25&duration=3000&pause=1000&color=00E5FF&center=true&vCenter=true&width=750&height=55&lines=HASHHUNTER;LOCAL+AUDITING.+BOUNDED+VERIFICATION.;AUTHORIZED+SECURITY+TESTING." alt="HashHunter Animated Footer" />

**HASHHUNTER — LOCAL HASH AUDIT DASHBOARD**

<sub>Cryptographic Hash Analysis • Authorized Auditing • Local-Only Verification</sub>

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:020024,50:003B5C,100:00E5FF&height=100&section=footer" width="100%" />

</div>
