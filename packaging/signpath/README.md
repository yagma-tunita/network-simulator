# SignPath Foundation setup

This directory contains the artifact configurations for free open-source code
signing through [SignPath.io](https://about.signpath.io) and the
[SignPath Foundation](https://signpath.org). Signing is not active until the
Foundation approves the project.

## 1. Apply

1. Create a SignPath account and sign in with GitHub.
2. Open <https://signpath.org/apply> and apply with:
   - repository: `https://github.com/yagma-tunita/network-simulator`
   - license: GNU GPLv3 or later
   - release page: the repository's GitHub Releases page
   - maintainers: `@yagma-tunita`
3. Install the [SignPath GitHub App](https://github.com/apps/signpath) for the
   repository.
4. Wait for Foundation approval. The policy in `CODE_SIGNING.md` must remain
   published on the project home and release pages.

The Foundation certificate is issued to SignPath Foundation, not to yanas net.
Every release requires manual approval in SignPath.

## 2. Create the SignPath project

After approval, create a project named `yanas-net` and link the trusted build
system `GitHub.com`. Add two artifact configurations using the XML files in
this directory:

| Configuration slug | File | Purpose |
| --- | --- | --- |
| `windows-ysn` | `ysn.xml` | signs `ysn.exe` |
| `windows-setup` | `setup.xml` | signs the installer |

Create a signing policy such as `release-signing` with manual approval. The
artifact configuration requires a `version` parameter; use the PE version
`0.1.0.0`.

## 3. Repository settings

Add these Actions variables in GitHub (`Settings -> Secrets and variables ->
Actions -> Variables`):

- `SIGNPATH_ORGANIZATION_ID`
- `SIGNPATH_PROJECT_SLUG` (`yanas-net`)
- `SIGNPATH_SIGNING_POLICY_SLUG` (`release-signing`)
- `SIGNPATH_ARTIFACT_YSN` (`windows-ysn`)
- `SIGNPATH_ARTIFACT_SETUP` (`windows-setup`)

Add the SignPath API token as a secret:

- `SIGNPATH_API_TOKEN`

The signing workflow is dormant unless `SIGNPATH_ORGANIZATION_ID` is set.

## 4. Signing flow

1. Build `ysn.exe` on a GitHub-hosted Windows runner.
2. Upload it as a workflow artifact and submit it with `windows-ysn`.
3. Replace the local binary with the signed result.
4. Build the setup executable using the signed `ysn.exe`.
5. Upload and submit the setup executable with `windows-setup`.
6. Publish only the returned signed artifacts.

Both files are timestamped by SignPath. Verify locally with:

```powershell
Get-AuthenticodeSignature .\ysn.exe
Get-AuthenticodeSignature .\yanas-net-0.1.0-beta-setup.exe
```
