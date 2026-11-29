# SecretManagement.KeePassXC

A [SecretManagement](https://github.com/PowerShell/SecretManagement) extension vault that reads and writes
secrets in a KeePassXC database through `keepassxc-cli`. It works with any mix of key file, password and
YubiKey challenge-response.

- Passwords never go on a command line. The database password and the secret value go to
  `keepassxc-cli` on stdin. Only the entry path, the user name and a type marker are passed as arguments.
- There are no extra dependencies beyond KeePassXC (2.7+) and PowerShell 7.2+. It runs on Windows, macOS and Linux.

## Install

```powershell
Install-PSResource Microsoft.PowerShell.SecretManagement -Repository PSGallery -Scope CurrentUser
```

The vault module needs no install step. `Register-SecretVault` points at this folder. If you'd rather register
by name, copy the folder into a `$env:PSModulePath` directory.

The module looks for `keepassxc-cli` on `PATH` first, then in these install locations:

| OS      | Location |
| ------- | -------- |
| Windows | `C:\Program Files\KeePassXC\keepassxc-cli.exe` |
| macOS   | `/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli`, Homebrew `/opt/homebrew/bin` |
| Linux   | `/usr/bin`, `/usr/local/bin`, snap |

To use a different copy, set the `CliPath` vault parameter.

## Register

```powershell
$module = 'C:\src\SecretManagement.KeePassXC'   # this folder, or just the name once it's on PSModulePath

# key file + password file
Register-SecretVault -Name work -ModuleName $module -VaultParameters @{
    Path         = '~\Documents\work.kdbx'
    KeyFile      = '~\.keepass\work.keyx'
    PasswordFile = '~\.keepass\work.pw'
}

# key file only
Register-SecretVault -Name personal -ModuleName $module -VaultParameters @{
    Path    = '~\Documents\personal.kdbx'
    KeyFile = '~\.keepass\personal.keyx'
}

# password + YubiKey (slot 2; add ":<serial>" to pin one key)
Register-SecretVault -Name hardware -ModuleName $module -VaultParameters @{
    Path         = '~\Documents\hardware.kdbx'
    PasswordFile = '~\.keepass\hardware.pw'
    YubiKey      = '2'
}

# password typed once per session instead of a password file
Register-SecretVault -Name typed -ModuleName $module -VaultParameters @{
    Path = '~\Documents\typed.kdbx'; RequirePassword = $true
}
Unlock-SecretVault -Name typed      # prompts for the password

Test-SecretVault -Name personal
```

| Vault parameter   | Meaning |
| ----------------- | ------- |
| `Path`            | Database (`.kdbx`). Required. |
| `KeyFile`         | Key file. |
| `PasswordFile`    | File whose **first line** is the database password. |
| `YubiKey`         | Challenge-response slot: `"2"` or `"2:12345678"`. |
| `RequirePassword` | `$true` if the database has a password but no `PasswordFile`. Run `Unlock-SecretVault` once per session to supply it. |
| `Group`           | Group that holds the secrets. Default `SecretManagement`. `''` means the whole database. |
| `CliPath`         | Path to `keepassxc-cli`, if it isn't found automatically. |

Paths may use `~` and environment variables, and they must be absolute; keep key and password files somewhere only you can read. Without `PasswordFile`,
`RequirePassword` or an unlocked password, the module passes `--no-password`.

The CLI's "touch your YubiKey" prompt only shows once the command has finished. So for YubiKey vaults the
module prints its own hint before each call, and you tap a key that needs touch when it
flashes. Keys with the same slot-2 secret can stand in for each other unless you pin a serial.

## Use

```powershell
Set-Secret -Vault personal -Name github/token -Secret 'ghp_...'
Get-Secret -Vault personal -Name github/token -AsPlainText

Set-Secret -Vault personal -Name sql/prod -Secret (Get-Credential)
(Get-Secret -Vault personal -Name sql/prod).UserName

Set-Secret -Vault personal -Name api/config -Secret @{ url = 'https://x'; key = (Read-Host -AsSecureString) }
Set-Secret -Vault personal -Name certs/pfx -Secret ([IO.File]::ReadAllBytes('C:\certs\app.pfx'))

Get-SecretInfo -Vault personal -Name 'github/*'
Remove-Secret -Vault personal -Name github/token
```

## How secrets map to entries

**Names → paths.** A secret name is a path below `Group`, with `/` between groups. With the default group,
`github/token` is the entry titled `token` in group `SecretManagement/github`. `Set-Secret` creates any
missing groups. With `Group = ''`, names are full paths from the root, like `Internet/github`, and
`Get-SecretInfo` lists the whole database except the Recycle Bin.

**Types.** The secret value always goes in the entry's **Password** field, because only that field can be
sent over stdin. A line in **Notes** records the type:

```
SecretManagement-Type: Hashtable
```

| Type           | UserName  | Password field | Notes marker |
| -------------- | --------- | -------------- | ------------ |
| `String`       | –         | the string     | `String` |
| `SecureString` | –         | the plain text | `SecureString` |
| `PSCredential` | user name | the password   | `PSCredential` |
| `ByteArray`    | –         | base64         | `ByteArray` |
| `Hashtable`    | –         | compact JSON (below) | `Hashtable` |
| *(no marker)*  | set       | password       | → read as `PSCredential` |
| *(no marker)*  | empty     | password       | → read as `SecureString` |

The last two rows cover entries you made by hand in KeePassXC, so existing logins can be read with no changes.

Hashtable values can be strings, numbers, booleans, `SecureString`, `PSCredential` or `byte[]`. Values that
aren't plain JSON are tagged:

```json
{"user":"svc","port":5432,"token":{"$type":"SecureString","value":"tok"},
 "login":{"$type":"PSCredential","username":"db","password":"pw"},"blob":{"$type":"ByteArray","value":"AQID"}}
```

**Limits and side effects**

- A `String`, `SecureString` or credential password can't contain a line break, because the CLI reads
  stdin one line at a time. Put multi-line text in a Hashtable or a `byte[]`.
- `Set-Secret` on an existing entry edits it in place, so KeePassXC keeps its history. It replaces the
  entry's **Notes** with the type marker. Changing a credential to another type keeps the old user name,
  but the marker decides the type when the secret is read.
- `Remove-Secret` moves the entry to the Recycle Bin, as KeePassXC does.
- `Get-SecretInfo` unlocks the database once and reads an in-memory XML export. That export briefly holds
  every value in process memory, but only titles, user names, URLs, notes and times are kept from it.
  The metadata it returns has `EntryPath`, `UserName`, `URL` and `Modified`. `Set-Secret -Metadata` isn't
  supported.
- Every call unlocks the database, which takes as long as the database's KDF time. Each call also asks the
  YubiKey again.
- If the KeePassXC app has the database open, it notices the file has changed and reloads or merges it.

## Tests

```powershell
Invoke-Pester ./tests -Output Detailed
```

The tests run against the fixture databases in [`tests/fixtures`](tests/fixtures). These are throwaway
databases protected with test-only passwords. Their auth combinations and seeded entries are described in
[`fixtures.json`](tests/fixtures/fixtures.json):

| Fixture            | Auth | Made by |
| ------------------ | ---- | ------- |
| `key-password`     | key file + password | `New-Fixtures.ps1` |
| `key-only`         | key file | `New-Fixtures.ps1` |
| `password-only`    | password (via `PasswordFile` and via `Unlock-SecretVault`) | `New-Fixtures.ps1` |
| `password-yubikey` | password + YubiKey slot 2 | `New-Fixtures.ps1 -Name password-yubikey`, then the KeePassXC app |

Each test opens a temp copy, so the committed files never change. Every fixture holds the same seeded
entries: one of each type in the format above, two hand-made entries without a marker, and one entry
outside the `SecretManagement` group. Reading those entries checks that the on-disk format stays stable.
The suite also builds a fresh database with `db-create`.

To rebuild the CLI-made fixtures, run `./tests/fixtures/New-Fixtures.ps1 -Force`.

`keepassxc-cli` can't add a YubiKey, so the YubiKey fixture needs one manual step. Run
`./tests/fixtures/New-Fixtures.ps1 -Name password-yubikey` and follow the printed instructions: in KeePassXC,
open **Database Security** and add **YubiKey Challenge-Response** on slot 2. Its tests are skipped unless the
file exists and `$env:KPXC_TEST_YUBIKEY` is set (`'2'`, or `'2:<serial>'` to pin a key):

```powershell
$env:KPXC_TEST_YUBIKEY = '2'; Invoke-Pester ./tests -Output Detailed
```

The tests register vaults under random `KpxcTest*` names and unregister them afterwards. Your default vault
is left unchanged.

## License

[MIT](LICENSE)

## Credits

Written by Dimiter Todorov with help from [Claude Code](https://claude.com/claude-code).
