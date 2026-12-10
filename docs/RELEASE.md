# Release checklist

## 1. Freeze the tree

- Update `VERSION` (currently `0.1.0`) and `RELEASE_NOTES.md`.
- Update `CHANGELOG.md` and `DEVELOPMENT_LOG.md`.
- Confirm `git status` is clean and the intended commit is pushed.

## 2. Run the gate

```sh
make check
```

This covers unit/scenario tests, Go tools, coverage, soak, performance, and the
offline TCP PCAP gate.

## 3. Build packages

Linux/macOS:

```sh
bash packaging/build-release.sh
```

Windows:

```powershell
powershell -ExecutionPolicy Bypass -File packaging\build-win.ps1
```

Artifacts are written to `dist/` with `-0.1.0-beta` names.

## 4. Verify packages

```sh
bash packaging/verify-release.sh
```

On Windows:

```powershell
powershell -File packaging\verify-release.ps1
```

Checks the SHA-256 files and confirms the Linux/macOS archives contain `ysn`
and `RELEASE_NOTES.md`; the Windows check also verifies the ZIP contains
`ysn.exe`, release notes, and the quick-start guide.

Windows signing uses the free SignPath Foundation flow described in
`packaging/signpath/README.md` and `CODE_SIGNING.md`. The signed CLI is built
first, then the installer is created from it and signed separately. The legacy
bring-your-own-certificate path remains available:

```powershell
powershell -File packaging\sign.ps1 -Pfx cert.pfx -Password ...
```

## 5. Publish

Create a tag such as `v0.1.0-beta` and push it. The `release` workflow builds
Linux, macOS, and Windows packages, uploads checksums, and publishes a
prerelease using `RELEASE_NOTES.md`.

Verify the GitHub Release contains:

- per-platform binary archives
- source archives
- `SHA256SUMS-<platform>.txt`
- release notes and license notices

## 6. Post-release checks

- Download one artifact from GitHub and verify its checksum.
- Run `guide list` and `doctor` from the downloaded binary.
- Confirm the source archive is available for GPLv3 compliance.
