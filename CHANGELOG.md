# Changelog

## [1.0.1](https://github.com/meysam81/inspect-certificate/compare/v1.0.0...v1.0.1) (2026-12-25)


### Build & Dependencies

* **deps:** pin dependencies ([#22](https://github.com/meysam81/inspect-certificate/issues/22)) ([905fc79](https://github.com/meysam81/inspect-certificate/commit/905fc79a28daa389289a4e99d4426ec9c4ce0ff6))
* **deps:** update actions/checkout action to v7 ([#12](https://github.com/meysam81/inspect-certificate/issues/12)) ([2af2156](https://github.com/meysam81/inspect-certificate/commit/2af21561c8ab12b913502c38e9424f71d92c2613))
* **deps:** update actions/setup-go action to v7 ([#13](https://github.com/meysam81/inspect-certificate/issues/13)) ([a42a7ff](https://github.com/meysam81/inspect-certificate/commit/a42a7fff2e7ec692c49c4da7cc975fdd6e4c60b0))
* **deps:** update dependency prettier to v3.10.2 ([#23](https://github.com/meysam81/inspect-certificate/issues/23)) ([f5de997](https://github.com/meysam81/inspect-certificate/commit/f5de9973a28d1bd3877f0dd3c51a4f56445ac466))
* **deps:** update docker/login-action action to v4 ([#7](https://github.com/meysam81/inspect-certificate/issues/7)) ([035874f](https://github.com/meysam81/inspect-certificate/commit/035874f240009c0f6aad51fcbb8942f45d3afc0c))
* **deps:** update docker/setup-buildx-action action to v4 ([#8](https://github.com/meysam81/inspect-certificate/issues/8)) ([92acd21](https://github.com/meysam81/inspect-certificate/commit/92acd211652b05e696c772b519454cc3a353ff0e))
* **deps:** update docker/setup-qemu-action action to v4 ([#9](https://github.com/meysam81/inspect-certificate/issues/9)) ([bb93739](https://github.com/meysam81/inspect-certificate/commit/bb93739fd1b01c9cb76be9fe2f5df8e3f235dfca))
* **deps:** update go module directive to v1.27.5 ([#24](https://github.com/meysam81/inspect-certificate/issues/24)) ([3b76827](https://github.com/meysam81/inspect-certificate/commit/3b768277500628b809350bd0624e94d4bbe3d841))
* **deps:** update non-major dependencies ([#16](https://github.com/meysam81/inspect-certificate/issues/16)) ([e35b76b](https://github.com/meysam81/inspect-certificate/commit/e35b76b27d93b964d10bb02ee83c7982412f921d))
* **deps:** update pre-commit hooks ([#25](https://github.com/meysam81/inspect-certificate/issues/25)) ([5c864f8](https://github.com/meysam81/inspect-certificate/commit/5c864f80fc0a1aea5844886b95002209c3aadcd0))
* **deps:** update sigstore/cosign-installer action to v4 ([#11](https://github.com/meysam81/inspect-certificate/issues/11)) ([d9b6be7](https://github.com/meysam81/inspect-certificate/commit/d9b6be758b3a88cb7c7e7870031bfb1e1b571650))
* **release:** drop per-binary signatures, the checksums bundle covers them ([#27](https://github.com/meysam81/inspect-certificate/issues/27)) ([1ffe96c](https://github.com/meysam81/inspect-certificate/commit/1ffe96cf24e323a09c52f3a45b028203490d433e))
* **release:** every platform, SBOMs, signed checksums, provenance, brew and nix ([#20](https://github.com/meysam81/inspect-certificate/issues/20)) ([c0d3d6c](https://github.com/meysam81/inspect-certificate/commit/c0d3d6c4bb8a093d684690fb4547c96581d7de9f))


### Chores

* **deps:** update golang docker tag to v1.26 ([#3](https://github.com/meysam81/inspect-certificate/issues/3)) ([07994d1](https://github.com/meysam81/inspect-certificate/commit/07994d1e03778c9bf360970fed1c6428dbcf54b5))
* **docs:** add docker and brew installation ([c24b270](https://github.com/meysam81/inspect-certificate/commit/c24b270c6cc7ec73a4e9c1559b30bd9f30f5e68b))


### CI

* pin actions to commit SHAs, renovate on the shared preset, release-please manifest config ([#14](https://github.com/meysam81/inspect-certificate/issues/14)) ([d6f4fb8](https://github.com/meysam81/inspect-certificate/commit/d6f4fb8d48ae518c5e72ee56e6dd6ee8d490e155))
* pin pre-commit hooks and CI tool versions ([#18](https://github.com/meysam81/inspect-certificate/issues/18)) ([079acf5](https://github.com/meysam81/inspect-certificate/commit/079acf56f72348e9ba345c1232e48fe28c87b305))
* **release:** skip brew and nix when the tap token is missing ([#21](https://github.com/meysam81/inspect-certificate/issues/21)) ([dee0b55](https://github.com/meysam81/inspect-certificate/commit/dee0b55e5ef46412424b18c98cc40c69b218eec2))


### Documentation

* rewrite the README from the code and add SECURITY.md ([#19](https://github.com/meysam81/inspect-certificate/issues/19)) ([3cbf177](https://github.com/meysam81/inspect-certificate/commit/3cbf177cc275a5a5880b9ee0852a2d49cb4facf9))


### Refactoring

* read ECDSA coordinates without the deprecated fields and build on Go 1.27 ([#26](https://github.com/meysam81/inspect-certificate/issues/26)) ([9d7d203](https://github.com/meysam81/inspect-certificate/commit/9d7d20302604af439b21c0e5bc2f5c7ed8f940ac))

## 1.0.0 (2026-01-02)

### Features

- initial commit ([2b15009](https://github.com/meysam81/inspect-certificate/commit/2b15009a8a06880a82ea8fb0b92738cce1d95319))
