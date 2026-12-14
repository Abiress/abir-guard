# Abir-Guard Publishing Guide

**Organization:** Artificial Quantum Dyson Intelligence Private Limited (AQDI) — https://aqdi.world  
**Repository:** https://github.com/Abiress/abir-guard

## Prerequisites

### PyPI Publishing

1. Create a PyPI account at https://pypi.org
2. Create an API token at https://pypi.org/manage/account/token/
3. Install required tools:
   ```bash
   pip install --upgrade build twine
   ```

### crates.io Publishing

1. Create a crates.io account at https://crates.io
2. Generate an API token at https://crates.io/settings/tokens
3. Login with cargo:
   ```bash
   cargo login <your-token>
   ```

## Publishing Steps

### 1. Update Version Numbers

Update version in both files:

**pyproject.toml:**
```toml
[project]
version = "4.3.1"  # Update this
```

**Cargo.toml:**
```toml
[package]
version = "4.3.1"  # Update this
```

### 2. Run Full Test & Audit Suite

```bash
# Reproducible local cross-language audit verification harness
./scripts/verify_reproducible_audit.sh

# Or run individual ecosystem gates:
ruff check abir_guard/
ruff format --check abir_guard/
mypy abir_guard/ --ignore-missing-imports --no-site-packages
python3 -m pytest tests/ -v
pip-audit --skip-editable

# Rust lint, tests & advisory audit
cargo fmt -- --check
cargo clippy -- -D warnings
cargo test --lib --release
cargo audit

# Go SDK PQC, race & fuzz tests
(cd sdk/go && go test -v -race ./... && go test -fuzz=FuzzDecryptDoesNotPanic -fuzztime=3s ./...)

# JavaScript / TypeScript SDK tests & npm audit
(cd sdk/js && npm ci && npm test && npm audit --audit-level=high)
```

### 3. Build Packages

**Python (PyPI):**
```bash
# Clean old builds
rm -rf dist/ build/ *.egg-info

# Build
python3 -m build

# Verify
twine check dist/*
```

**Rust (crates.io):**
```bash
# Verify package
cargo verify-package  # Optional

# Dry run
cargo publish --dry-run
```

### 4. Publish to Test Servers (Optional but Recommended)

**TestPyPI:**
```bash
twine upload --repository testpypi dist/*
pip install --index-url https://test.pypi.org/simple/ abir-guard
```

**Crates.io (no test environment)**

### 5. Publish to Production

**PyPI:**
```bash
twine upload dist/*
```

**crates.io:**
```bash
cargo publish
```

### 6. Create GitHub Release

```bash
# Tag the release (triggers tag-gated publish steps in CI/CD)
git tag -a v4.3.1 -m "Release v4.3.1"
git push origin v4.3.1
```

## Automated Publishing (GitHub Actions)

The repository includes `.github/workflows/ci-cd.yml` and `.github/workflows/publish.yml`:

1. **On GitHub Release / Tag (`v*`):** Runs full build, tests, audits, and publishes to PyPI and crates.io
2. **Manual Trigger:** `.github/workflows/publish.yml` supports `workflow_dispatch`

### Setup Required

1. **PyPI:** Configure OIDC Trusted Publishing for `Abiress/abir-guard` in your PyPI project settings (`pypi` environment)
2. **crates.io:** Add `CRATES_IO_TOKEN` secret to the GitHub repository (`crates-io` environment)

## Version Bumping Checklist

- [ ] Update `pyproject.toml` version
- [ ] Update `Cargo.toml` and `Cargo.lock` version
- [ ] Update `abir_guard/__init__.py` (`VERSION`), `sdk/go/abirguard.go` (`Version`), and `sdk/js/abir_guard.js` (`VERSION`)
- [ ] Update `CITATION.cff` (`version`, `date-released`), `CHANGELOG.md`, `SECURITY.md`, and `README.md`
- [ ] Update expected test counts in `.github/workflows/ci-cd.yml` if test counts changed
- [ ] Verify all CI/CD checks, security audits (`cargo audit`, `pip-audit`), and Doc Drift Check pass
- [ ] Build and verify packages (`python3 -m build && twine check dist/*`, `cargo publish --dry-run`)
- [ ] Create annotated git tag (`vX.Y.Z`) and push to GitHub
- [ ] Create GitHub Release and verify PyPI / crates.io listings

Note: Never claim external FIPS 140-3 laboratory validation, NSA approval, or third-party certification in release notes without verified laboratory certificates.

## Troubleshooting

### PyPI Issues

**Package already exists:**
```bash
# You cannot overwrite versions
# Bump version and rebuild
```

**Missing classifiers:**
```bash
twine check dist/*  # Will show warnings
```

### crates.io Issues

**Dependency not published:**
```bash
# Ensure all dependencies are on crates.io first
cargo tree  # Check dependency tree
```

**Version already exists:**
```bash
# crates.io does not allow republishing
# Bump version and republish
```

**Missing README:**
```bash
# Ensure README.md is in the package root
# and included in Cargo.toml
```

## Post-Publishing Verification

```bash
# PyPI
pip install abir-guard
python -c "import abir_guard; print(abir_guard.VERSION)"
python examples/quick_start.py

# crates.io
cargo add abir_guard
cargo test --lib

# Go
go get github.com/Abiress/abir-guard/sdk/go
go test github.com/Abiress/abir-guard/sdk/go/...
```

## Support

For publishing issues:
- PyPI: https://pypi.org/help/
- crates.io: https://crates.io/policies
- GitHub Issues: https://github.com/Abiress/abir-guard/issues
