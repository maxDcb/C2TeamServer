# Release Packaging

## Prepare a Coordinated Release

Keep `C2Core` and both implant repositories on `master`. Update and pin the
same published `C2Core` commit in C2TeamServer, C2Implant, and C2LinuxImplant;
check the pins with `python3 scripts/check-submodule-alignment.py` as described
in [Submodule release policy](submodule-release-policy.md). Build and test the
TeamServer and both implant parents before creating release tags. The Windows
implant requires the Windows CI matrix (x64, x86, ARM64); the Linux implant
requires its Linux build, CTest suite, and deliverable validation.

Publish and verify the implant release archives first. Only then update
`packaging/release_inputs.json` with the new tag, exact commit and SHA-256 for
each archive, import them into clean TeamServer staging, and run the complete
bundle validation below. Keep the existing manifest unchanged while the new
archives are not yet available. A TeamServer tag must match `release_tag` in
that manifest; tagging a commit with the old manifest would combine different
versions. Verify the MCP client and generated gRPC bindings come from the same
TeamServer revision as the server in the bundle.

## Stage TeamServer Release

```bash
cmake --build build \
  --target validate_release_bundle \
  --config Release
```

Output:

```text
build/release-staging/Release
```

Base layout:

```text
Release/
  TeamServer/
  TeamServerModules/
  Client/
  install/
    exploration.py
```

## Validate Base Staging

```bash
python packaging/validate_release.py \
  --release-root build/release-staging/Release
```

Validation checks:

- `TeamServer/TeamServer`
- TeamServer config and certificates
- `TeamServer/logs`
- full `TeamServerModules` list
- Python client launchers and generated protocol files
- client `uv.lock` and the Linux/WSL installer
- no `.gitignore`
- no `__pycache__`

## Add Implant Assets

See [Implant asset contract](implants.md).

```bash
python packaging/import_implant_releases.py \
  --stage-root build/release-staging/Release \
  --import-root build/release-imports \
  --manifest packaging/release_inputs.json

python packaging/validate_release.py \
  --release-root build/release-staging/Release \
  --require-implants
```

The importer accepts the known GitHub beacon artifacts in Windows implant
archives, and GitHub/SMB beacon artifacts in Linux implant archives, but does
not include them in the TeamServer bundle. These transports are excluded from
the current release contract. Unknown artifacts still fail import validation.
For publication, `release_inputs.json` pins the two implant release tags, their
Git commit IDs, and the SHA-256 of every downloaded archive. The import rejects
a changed tag or asset before modifying the staged bundle. The CD workflow also
requires the TeamServer tag to match the manifest's `release_tag`.

## Create Archive

Only archive validated staging, then publish its checksum and `install.sh`:

```bash
tar -C build/release-staging -czf Release.tar.gz Release
sha256sum Release.tar.gz > Release.tar.gz.sha256
```

## Rules

- Build and test before packaging.
- Package from staging only.
- Do not rename source directories.
- Do not delete source directories.
- Do not mutate source directories during CD.
- Publish the validated `Release.tar.gz`, its checksum and `install.sh`.
