# Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by [SignPath Foundation](https://signpath.org).

This policy applies to Windows release artifacts: `ysn.exe`, the portable ZIP,
the setup executable, and the files inside the offline ISO.

## Signing status

The 0.1.0 beta packages are currently unsigned while the SignPath Foundation
application is pending. Signed builds will use the SignPath Foundation
certificate and will be published only after their signing request is approved.

## Team roles

- Committers and reviewers: [@yagma-tunita](https://github.com/yagma-tunita)
- Approvers: [@yagma-tunita](https://github.com/yagma-tunita)

All changes are made through the project repository. Release signing requests
are manually approved by the approver after the CI build and test gates pass.

## Build and signing process

1. GitHub Actions builds the Windows binary from this repository on a
   GitHub-hosted runner.
2. `ysn.exe` is submitted to SignPath.io; the returned signed executable is
   used for the installer payload.
3. The setup executable is submitted separately so both the CLI and the
   installer carry Authenticode signatures.
4. Artifacts are published only after SignPath completes the signing request.

See `packaging/signpath/README.md` for the integration details.

## Privacy

This program does not transfer any information to other networked systems
unless specifically requested by the user or the person installing or
operating it. The simulator is offline and deterministic; it has no telemetry,
analytics, or automatic update service.

## Uninstallation

The Windows installer creates a per-user uninstall entry and an
`uninstall.ps1` script in the installation directory. The portable ZIP can be
removed by deleting its directory. No system services are installed.

## Verification

On Windows:

```powershell
Get-AuthenticodeSignature .\ysn.exe
Get-AuthenticodeSignature .\yanas-net-0.1.0-beta-setup.exe
```

A signed release reports a valid Authenticode signature and a timestamp.
Checksums are published next to each release and can be verified with
`SHA256SUMS*.txt`.
