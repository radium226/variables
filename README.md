# Variables

> [!IMPORTANT]
> If you're watching this page from [the repo in GitHub](https://github.com/radium226/variables), please note it's only a read-only mirror from [the repo in SourceHut](https://git.sr.ht/~radium226/variables). 
> You can follow the tickets in [this tracker](https://todo.sr.ht/~radium226/variables).


## Overview

The `variables` tool helps you to store (sensitive or not) variables next to your code  in a standardized format. 

Those variables can the be exported to multiple formats ([ConfigMap](https://kubernetes.io/docs/concepts/configuration/configmap/), [.env](https://www.dotenv.org/docs/security/env.html), etc.) or directly injected as environment variables.


## Usage

### File Format

Variables are stored in YAML files (default: `variables.yaml`) with the following structure:

```yaml
---
variables:
- name: DATABASE_URL
  value: postgres://localhost:5432/mydb
  visibility: plain
  type: text
- name: API_KEY
  value: encrypted:YWJjZGVm...
  visibility: secret
  type: text
- name: CONFIG
  value: '{"setting": "value"}'
  visibility: secret
  type: file
```

- `visibility`: `plain` (unencrypted) or `secret` (should be encrypted)
- `type`: `text` (passed as env var) or `file` (written to a temp file, env var set to the file path)

The file path argument is optional for all commands — when omitted, the tool searches for `variables.yaml` by walking up from the current directory to the git root.

### Commands

#### Encrypt secrets

```bash
variables encrypt
variables encrypt secrets.yaml
```

#### Decrypt secrets

```bash
variables decrypt
variables decrypt secrets.yaml
```

#### Execute a command with variables

```bash
# Uses variables.yaml by default
variables exec -- env

# Specify one or more files
variables exec -v secrets.yaml -- env
variables exec -v secrets.yaml -v config.yaml -- env

# Jinja2 interpolation (variable is not passed as env var)
variables exec -v secrets.yaml -- my-command --config {{ CONFIG }}

# Auto-prefix variable names from the file stem
variables exec -a -v app.yaml -v db.yaml -- env
# → APP_VAR, DB_VAR, ...
```

#### Export variables

```bash
# Export to bash-sourceable format
variables export -t bash
variables export -t bash secrets.yaml

# Export to Kubernetes ConfigMap / Secret manifests
variables export -t kubectl secrets.yaml
variables export -t kubectl -c name=my-app secrets.yaml

# Only export variables whose name matches a regexp
variables export -t bash -i '^DB_' secrets.yaml

# Skip variables whose name matches a regexp
variables export -t bash -e '^DB_' secrets.yaml
```

#### Set a variable

```bash
# Set a plain text variable (uses variables.yaml by default)
variables set MY_VAR "my-value"
variables set -v secrets.yaml MY_VAR "my-value"

# Set a secret (auto-encrypted)
variables set --visibility secret API_KEY "secret-value"

# Read value from stdin
echo "secret" | variables set PASSWORD -
```

#### Check encryption

Verify that all `secret` variables are encrypted:

```bash
variables check
variables check secrets.yaml
```

#### Migrate between backends

Re-encrypt variables from one backend to another:

```bash
variables migrate --to-backend age secrets.yaml
```

### Override Files

Variables can be overridden by a secondary file. When loading `secrets.yaml`, the tool automatically looks for `secrets.local.yaml` and merges variables from it (override takes precedence).

```bash
# Uses variables.yaml + variables.local.yaml (default)
variables exec -- env

# Disable override
variables exec --no-override -- env

# Use custom suffix (looks for variables.dev.yaml)
variables exec --override-suffix dev -- env
```

This is useful for local development overrides that shouldn't be committed to version control.

### Backend Configuration

By default, the `age` backend is used for encryption. It automatically discovers a `variables.key` file by walking up from the current directory to the git root.

```bash
# Use a specific backend
variables -b age encrypt

# Pass backend configuration explicitly
variables -b age -c passphrase=mysecret encrypt secrets.yaml
```

#### Post-quantum keys

Both classic X25519 keys (`AGE-SECRET-KEY-1...`) and post-quantum hybrid ML-KEM-768 + X25519 keys (`AGE-SECRET-KEY-PQ-1...`) are supported. Post-quantum keys require age >= 1.3.0, where `age-keygen` generates them by default:

```bash
age-keygen -o variables.key
```

A warning is displayed when a classic (non post-quantum) key pair is used. Note that values encrypted with a classic key can only be decrypted with that same key.

### Global Options

```
-b, --backend TEXT         Backend to use (default: age)
-c, --backend-config       Backend configuration as key=value pairs
-l, --log-level LEVEL      Log level: trace, debug, info, warning, error, critical (default: warning)
```

