<h1 align="center">inspect-certificate</h1>

<p align="center">
  <strong>Prints a host's TLS certificate with its expiry status in one command, instead of piping <code>openssl s_client</code> into <code>openssl x509</code>.</strong>
</p>

<p align="center">
  <a href="https://github.com/meysam81/inspect-certificate/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/meysam81/inspect-certificate/ci.yml?branch=main&label=CI&logo=githubactions&logoColor=white&style=flat-square"></a>
  <a href="https://github.com/meysam81/inspect-certificate/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/meysam81/inspect-certificate?label=release&logo=github&style=flat-square"></a>
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/github/license/meysam81/inspect-certificate?style=flat-square"></a>
  <a href="https://developer.mend.io/github/meysam81/inspect-certificate"><img alt="Renovate" src="https://img.shields.io/badge/renovate-enabled-1f8b4c?logo=renovatebot&logoColor=white&style=flat-square"></a>
  <br>
  <a href="go.mod"><img alt="Go version" src="https://img.shields.io/github/go-mod/go-version/meysam81/inspect-certificate?logo=go&logoColor=white&style=flat-square"></a>
  <a href="https://hub.docker.com/r/meysam81/inspect-certificate"><img alt="Docker Hub pulls" src="https://img.shields.io/docker/pulls/meysam81/inspect-certificate?logo=docker&logoColor=white&style=flat-square"></a>
  <a href="https://github.com/meysam81/inspect-certificate/pkgs/container/inspect-certificate"><img alt="Image built FROM scratch" src="https://img.shields.io/badge/image-FROM%20scratch-2496ED?logo=docker&logoColor=white&style=flat-square"></a>
  <a href="https://github.com/meysam81/inspect-certificate/pkgs/container/inspect-certificate"><img alt="linux/amd64 and linux/arm64" src="https://img.shields.io/badge/arch-amd64%20%7C%20arm64-2496ED?logo=linux&logoColor=white&style=flat-square"></a>
  <a href="#verify-the-image"><img alt="Image signed with cosign" src="https://img.shields.io/badge/signed-cosign-5b3cc4?logo=sigstore&logoColor=white&style=flat-square"></a>
</p>

Checking when a certificate expires usually means
`openssl s_client -connect example.com:443 </dev/null 2>/dev/null | openssl x509 -text -noout`,
and then reading the dates yourself. inspect-certificate connects to the host and prints who the
certificate is for, who issued it, and whether it is still valid, with the days left:

```text
$ inspect-certificate example.com
Subject:     example.com
Issuer:      C=US, O=SSL Corporation, CN=Cloudflare TLS Issuing ECC CA 3
Valid From:  Nov 24 2026 23:48:34 UTC
Valid Until: Feb 22 2027 23:53:08 UTC
Status:      Valid (75 days left)
DNS Names:   example.com, *.example.com
Serial:      77:28:85:10:df:7e:2b:1d:5b:1e:bc:34:9a:11:db:61
```

`--format=openssl` prints the same certificate in the layout of `openssl x509 -text` (shortened
here, a real run of the same host):

```text
$ inspect-certificate --format=openssl example.com
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number: 158388522270041953327801673882476338017 (0x77288510df7e2b1d5b1ebc349a11db61)
    Signature Algorithm: ECDSA-SHA256
        Issuer: C=US, O=SSL Corporation, CN=Cloudflare TLS Issuing ECC CA 3
        Validity
            Not Before: Nov 24 23:48:34 2026 UTC
            Not After : Feb 22 23:53:08 2027 UTC
        Subject: CN=example.com
        Subject Public Key Info:
            Public Key Algorithm: ECDSA
                Public-Key: (256 bit)
                ...
        X509v3 extensions:
            ...
```

It is one static Go binary with no dependencies beyond the standard library.

## Install

```sh
go install github.com/meysam81/inspect-certificate@latest
```

Homebrew:

```sh
brew install meysam81/tap/inspect-certificate
```

Docker. There is no `latest` tag, so name a release (`v<version>`):

```sh
docker run --rm meysam81/inspect-certificate:v<version> example.com
```

The image is on Docker Hub and on `ghcr.io/meysam81/inspect-certificate`.

Or download a binary for Linux, macOS or Windows from the
[releases page](https://github.com/meysam81/inspect-certificate/releases).

## Usage

```text
inspect-certificate [--format=minimal|openssl] <host>
```

| Flag              | Default   | Meaning                                   |
| ----------------- | --------- | ----------------------------------------- |
| `--format`        | `minimal` | `minimal` (the summary) or `openssl`.     |
| `-v`, `--version` |           | Print the version, commit and build date. |

- Put flags before the host: `inspect-certificate example.com --format=openssl` ignores the flag
  and prints the summary.
- The host can be a name, `host:port` (the port defaults to 443), or a URL: a leading `https://`
  and anything after the first `/` are dropped.
- The status reads `Valid`, `EXPIRING SOON` (under 30 days) or `EXPIRED`.
- It prints only the certificate the server presents first (the leaf), not the rest of the chain.

## What it does not do

- It does not verify anything. The connection is made with certificate verification switched off,
  so an expired, self-signed, untrusted or wrong-host certificate is printed like any other. A
  `Valid` status means the dates are in range, not that the certificate is trusted or issued for
  that name.
- The exit code is `0` whenever it printed a certificate, including an expired one. It exits `1`
  when it cannot connect (a timeout after 10 seconds, a refused connection, an unknown host) or
  gets an unknown `--format`. Do not use it alone to fail a monitoring check on expiry.
- It connects over TLS on a TCP port. It does not do STARTTLS (SMTP, IMAP) and does not read a
  certificate from a PEM file.

### Verify the image

Release images are built for `linux/amd64` and `linux/arm64` and signed with
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/), without a long-lived key:

```sh
cosign verify ghcr.io/meysam81/inspect-certificate:v<version> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/meysam81/inspect-certificate/.github/workflows/ci.yml@refs/heads/main
```

## Security

Please report vulnerabilities privately, as [SECURITY.md](SECURITY.md) describes.

## License

[Apache-2.0](LICENSE).

---

If inspect-certificate saved you a long openssl one-liner, a
[star](https://github.com/meysam81/inspect-certificate) helps other people find it.
