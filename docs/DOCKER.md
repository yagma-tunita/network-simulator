# Docker and CI

`ysn` is deterministic and offline, so it works well in containers and CI.

## Build and run

```sh
docker build -t yanas-net .
docker run --rm yanas-net --version
docker run --rm -it -v "$PWD:/work" yanas-net
docker run --rm -v "$PWD:/work" yanas-net examples/01_two_hosts.txt
docker run --rm -v "$PWD:/work" yanas-net --expect-digest <sha256> tests/ospf6.txt
```

`docker compose run --rm ysn` starts an interactive shell on the repository
mounted at `/work`.

## GitHub Actions

This repository ships a composite action at `.github/actions/ysn`.

```yaml
- uses: actions/checkout@v4
- uses: ./.github/actions/ysn
  with:
    scenario: tests/ospf6.txt
    args: --quiet
```

For external repositories, publish the image first (the release workflow pushes
`ghcr.io/<owner>/<repo>:<tag>` on `v*` tags) and run:

```yaml
- run: docker run --rm -v "$PWD:/work" ghcr.io/OWNER/REPO:latest tests/ospf6.txt
```

## Why containers help

- Reproducible Linux environment for scenario regression tests
- No host toolchain or Lua installation
- Same deterministic output in local CI and hosted CI
- Easy to pin a release image for training or lab material
