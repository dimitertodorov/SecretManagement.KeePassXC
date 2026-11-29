# SecretManagement.KeePassXC

[![Test](https://github.com/dimitertodorov/SecretManagement.KeePassXC/actions/workflows/test.yml/badge.svg)](https://github.com/dimitertodorov/SecretManagement.KeePassXC/actions/workflows/test.yml)

A [SecretManagement](https://github.com/PowerShell/SecretManagement) extension vault that reads and writes
secrets in a KeePassXC database through `keepassxc-cli`. It works with any mix of key file, password and
YubiKey challenge-response.

- Passwords never go on a command line. The database password and the secret value go to
  `keepassxc-cli` on stdin. Only the entry path, the user name and a type marker are passed as arguments.
- It needs only KeePassXC (2.7+) and PowerShell 7.2+, and runs on Windows, macOS and Linux. The optional
  [password cache](#password-cache) uses the OS keystore, which on Linux means `secret-tool`.

## Install

```powershell
Install-PSResource SecretManagement.KeePassXC -Repository PSGallery -Scope CurrentUser
```

This also installs `Microsoft.PowerShell.SecretManagement`. To run from a clone instead, give
`Register-SecretVault` the path of the clone in place of the module name.

The module looks for `keepassxc-cli` on `PATH` first, then in these install locations:

| OS      | Location |
| ------- | -------- |
| Windows | `C:\Program Files\KeePassXC\keepassxc-cli.exe` |
| macOS   | `/Applications/KeePassXC.app/Contents/MacOS/keepassxc-cli`, Homebrew `/opt/homebrew/bin` |
| Linux   | `/usr/bin`, `/usr/local/bin`, snap |

To use a different copy, set the `CliPath` vault parameter.

## Register

```powershell
$module = 'SecretManagement.KeePassXC'   # or the path of a clone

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

# password typed once every 8 hours, across sessions (see "Password cache")
Register-SecretVault -Name cached -ModuleName $module -VaultParameters @{
    Path = '~\Documents\cached.kdbx'; PasswordCache = '8h'
}

Test-SecretVault -Name personal
```

| Vault parameter   | Meaning |
| ----------------- | ------- |
| `Path`            | Database (`.kdbx`). Required. |
| `KeyFile`         | Key file. |
| `PasswordFile`    | File whose **first line** is the database password. |
| `YubiKey`         | Challenge-response slot: `"2"` or `"2:12345678"`. |
| `RequirePassword` | `$true` if the database has a password but no `PasswordFile`. Run `Unlock-SecretVault` once per session to supply it. |
| `PasswordCache`   | Opt-in. How long `Unlock-SecretVault` keeps the password in the OS keystore for later sessions: `'30m'`, `'8h'`, `'1d'` or `'08:00:00'`. Implies `RequirePassword`. See [Password cache](#password-cache). |
| `Group`           | Group that holds the secrets. Default `SecretManagement`. `''` means the whole database. |
| `CliPath`         | Path to `keepassxc-cli`, if it isn't found automatically. |

Paths may use `~` and environment variables, and they must be absolute. Keep key and password files
somewhere only you can read. Without `PasswordFile`, `RequirePassword`, `PasswordCache` or an unlocked
password, the module passes `--no-password`.

The CLI's "touch your YubiKey" prompt only shows once the command has finished. So for YubiKey vaults the
module prints its own hint before each call, and you tap a key that needs touch when it
flashes. Keys with the same slot-2 secret can stand in for each other unless you pin a serial.

### Password cache

By default the password you give `Unlock-SecretVault` lives in that PowerShell session and nowhere else.
With `PasswordCache` set, a successful unlock also stores it in your user account's keystore, and later
sessions use it until the time is up. After that the vault is locked again.

| OS      | Where the password goes |
| ------- | ----------------------- |
| Windows | A DPAPI-protected file in `%LOCALAPPDATA%\SecretManagement.KeePassXC` |
| macOS   | The login Keychain, through `security` |
| Linux   | The Secret Service (GNOME Keyring, KWallet), through `secret-tool` |

The password goes to those tools on stdin, like everything else. If there is no keystore, as on a Linux
machine without a desktop session or without `secret-tool`, the unlock still works and warns that the
password is kept for the session only.

- The time runs from the unlock and does not extend with use. The session that ran the unlock keeps the
  password until it ends, as it does without the cache.
- The time limit is enforced by this module when it reads the entry. It does not stop other software
  running as you from reading the keystore, so anything that can act as your user account can open the
  database for as long as the entry exists. With a key file on the same disk, that is the whole key.
- To lock early, give `Unlock-SecretVault` a wrong password: a failed unlock deletes the cached one.
  `Unregister-SecretVault` deletes it too.
- Add `-Verbose` to any command to see when the cached password is used and when it expires, for example
  `Test-SecretVault -Name cached -Verbose`.
- If the database password changes, run `Unlock-SecretVault` again to replace the cached one.
- Only Windows is covered by the tests so far. The macOS and Linux backends have not been run.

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
- KeePassXC lets several entries in one group share a title, which gives them the same secret name.
  `Get-SecretInfo` lists such a name once and warns about it. Only the first entry can be read or
  changed, so rename the others in KeePassXC. This mostly shows up with `Group = ''`.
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
The suite also builds a fresh database with `db-create`. The `PasswordCache` tests start a second `pwsh`
to act as a later session, and are skipped when the OS has no keystore.

To rebuild the CLI-made fixtures, run `./tests/fixtures/New-Fixtures.ps1 -Force`.

`keepassxc-cli` can't add a YubiKey, so the YubiKey fixture needs one manual step. Run
`./tests/fixtures/New-Fixtures.ps1 -Name password-yubikey` and follow the printed instructions: in KeePassXC,
open **Database Security** and add **YubiKey Challenge-Response** on slot 2. The result only opens with
your key, so it is git-ignored and each machine makes its own. Its tests are skipped unless the
file exists and `$env:KPXC_TEST_YUBIKEY` is set (`'2'`, or `'2:<serial>'` to pin a key):

```powershell
$env:KPXC_TEST_YUBIKEY = '2'; Invoke-Pester ./tests -Output Detailed
```

The tests register vaults under random `KpxcTest*` names and unregister them afterwards. Your default vault
is left unchanged.

## CI

[`test.yml`](.github/workflows/test.yml) runs on every push to `main`, on pull requests, and by hand. It runs
the Pester suite on Ubuntu, Windows and macOS against the KeePassXC each OS's package manager installs
(Chocolatey, Homebrew, apt), plus PSScriptAnalyzer. While the repository is private, macOS is left out
unless you start the workflow by hand with **Include macOS**, because private macOS minutes cost ten times as
much. Once the repository is public, every OS runs on every push at no cost. The YubiKey tests never run in
CI. The `PasswordCache` tests run on Windows and macOS, and are skipped on the Linux runner, which has no
Secret Service.

## Releasing

Push a tag `v<ModuleVersion>` on a commit that is on `main`, and [`release.yml`](.github/workflows/release.yml)
does the rest:

```powershell
git tag -a v0.1.0 -m 'SecretManagement.KeePassXC 0.1.0'
git push origin v0.1.0
```

1. It runs the whole test workflow.
2. It checks that the tag matches `ModuleVersion`, then runs `Build.ps1 -SkipTests` to stage, analyze and
   smoke-test the package.
3. It creates a GitHub release named after the tag, with the package zip and the `CHANGELOG.md` section as
   its notes.
4. It publishes to the PowerShell Gallery only when the repository is public, the `PSGALLERY_API_KEY`
   repository secret is set, the tag isn't a prerelease (`v0.2.0-beta1`), and that version isn't on the
   gallery yet.

A tag with a suffix such as `v0.2.0-beta1` makes a GitHub prerelease and is never published to the gallery.

You can also release from your own machine with [`Build.ps1`](Build.ps1):

```powershell
./Build.ps1                                   # dry run: checks, tests, package, install test
./Build.ps1 -Publish -ApiKeyVault <vault>     # publish to PSGallery, then tag v<version>
```

The dry run changes nothing outside `./out` and a temp folder. It checks that the two manifests agree on the
version and that `CHANGELOG.md` has a section for it, runs the tests and PSScriptAnalyzer (when installed),
stages the package without tests or fixtures, and installs it from a throwaway local repository to open a
fixture database by module name.

`-Publish` also requires a clean tree on `main` that matches `origin/main`, a version that isn't on the
gallery or tagged yet, and passing tests. It asks before publishing, reads the API key with
`Get-Secret -Name PSGalleryApiKey` (`-ApiKeySecret` and `-ApiKeyVault` change where from), and tags the
commit locally. When you push that tag, the release workflow creates the GitHub release and sees that the
version is already on the gallery, so it doesn't publish again.

Either way, first bump `ModuleVersion` in both manifests, add a `## <version>` section to `CHANGELOG.md`, and
commit and push.

## License

[MIT](LICENSE)

## Credits

Written by Dimiter Todorov with help from [Claude Code](https://claude.com/claude-code).
