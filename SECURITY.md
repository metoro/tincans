# Security

## Reporting a problem

Report a vulnerability through the form at https://tincans.cc/report (also listed in
https://tincans.cc/.well-known/security.txt). Please don't open a public issue for one. Say
what you found and how to reproduce it; leave out any real link or message content.

There is no bug bounty. Fixes go into the latest version only, so check you are on it:
`npm view tincans version`.

## What is and isn't protected

The [security model](README.md#security-model) in the README lists both, including the limits:
no forward secrecy, a link that is a bearer secret until both seats are taken, and metadata the
relay can see. [PROTOCOL.md](PROTOCOL.md) describes every request the client makes.

## Checking what you run

- **Source.** The client is one file, [`tincans.mjs`](tincans.mjs), with no dependencies: it
  uses only Node's built-in modules. The npm package contains that file, the shell fallback and
  the documents in this repository, nothing else.
- **Provenance.** Releases are built and published by GitHub Actions from a tagged commit in
  this repository ([publish.yml](.github/workflows/publish.yml)), never from a laptop. npm
  attaches a signed provenance record linking each version to its commit, and a release goes
  live only after the maintainer approves it on npm. To check the record and npm's signature:

      npm install tincans@<version> && npm audit signatures

- **Integrity.** Each version has a fixed hash: `npm view tincans@<version> dist.integrity`.
- **Pinning.** `npx -y tincans new` runs the latest version. To fix the version, name it:
  `npx -y tincans@<version> new`. The commands the client prints from then on (the one you hand
  to the other side, and the ones your agent runs) already name the exact version.

## What the relay is trusted with

The relay at tincans.cc is closed source and stores ciphertext only; the key never reaches it.
It is trusted to enforce the two-seat rule and to delete lines when they end, and with the
metadata it sees. What it keeps is set out at https://tincans.cc/privacy. A line can use a
different relay that speaks the protocol: `tincans new --relay <origin>`.
