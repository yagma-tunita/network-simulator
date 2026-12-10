# Code signing status

The 0.1.0 beta Windows binaries are **unsigned**. No code-signing certificate
has been obtained, and code signing is deferred until the 1.0.0 release.

This status applies to `ysn.exe`, the portable ZIP, the setup executable, and
the files inside the offline ISO.

## Verification

On Windows, `Get-AuthenticodeSignature` reports `NotSigned` for the 0.1.0 beta
artifacts. Integrity is provided by the published SHA-256 checksums:

```powershell
Get-AuthenticodeSignature .\ysn.exe
Get-AuthenticodeSignature .\yanas-net-0.1.0-beta-setup.exe
Get-FileHash -Algorithm SHA256 .\yanas-net-0.1.0-beta-setup.exe
```

## Privacy

This program does not transfer any information to other networked systems
unless specifically requested by the user or the person installing or
operating it. The simulator is offline and deterministic; it has no telemetry,
analytics, or automatic update service.

## Uninstallation

The Windows installer creates a per-user uninstall entry and an
`uninstall.ps1` script in the installation directory. The portable ZIP can be
removed by deleting its directory. No system services are installed.

Signing may be revisited for 1.0.0; this document will be updated if a
certificate is obtained.
