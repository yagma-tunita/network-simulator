# Future code signing preparation

This directory is inactive preparation for a possible 1.0.0 code-signing
setup. No account has been created and no application has been submitted.
Nothing here is used by the 0.1.0 beta build, and the current packages are
unsigned.

## 1. Apply

1. Create a SignPath account and sign in with GitHub.
2. Open <https://signpath.org/apply> and apply with:
   - repository: `https://github.com/yagma-tunita/network-simulator`
   - license: GNU GPLv3 or later
   - release page: the repository's GitHub Releases page
   - maintainers: `@yagma-tunita`
3. Install the [SignPath GitHub App](https://github.com/apps/signpath) for the
   repository.
4. Wait for Foundation approval. A code-signing policy must be published on
   the project home and release pages before an application is submitted.

The Foundation certificate would be issued to SignPath Foundation, not to
yanas net. Every release would require manual approval.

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
