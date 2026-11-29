# Changelog

## 0.1.0

First release.

- SecretManagement extension vault for KeePassXC databases, driven through `keepassxc-cli`.
- Any mix of key file, password (from a file or `Unlock-SecretVault`) and YubiKey challenge-response.
- Stores `String`, `SecureString`, `PSCredential`, `byte[]` and `Hashtable` secrets, and reads entries made
  by hand in KeePassXC as credentials or passwords.
- Optional `PasswordCache` keeps an unlocked password in the OS keystore (DPAPI, Keychain, Secret Service)
  for a set time. Use `-Verbose` to see when it is used.
- `Get-SecretInfo` warns about entries that share a title instead of failing.
