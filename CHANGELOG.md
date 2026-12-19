# Changelog

All notable changes to Hetu are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- **H4 receipt ingestion** (`hetu-subnet/ledger/receipts.py`): canonical
  `hetu-receipt/1` envelope parsing, BLAKE3-256 + Ed25519 signature
  verification, and a revocable/expiring `hetu-key-trust/1` trust store.
  Rejections carry named reasons (`malformed`, `bad_signature`, `unknown_key`,
  `key_revoked`, `key_expired`, `key_not_yet_valid`, `replay`, `conflict`).
  `ReceiptStore` persists a deterministic `hetu-receipt-store/1` application
  log: identical duplicate receipts return the prior result without
  double-applying, while same-id/different-content receipts are refused as
  conflicts. Added `ingest`/`verify` CLI entrypoints with exit codes 0/1/2,
  deterministic fixture vectors at
  `hetu-subnet/tests/fixtures/receipts/vectors-v1.json`, tests in
  `hetu-subnet/tests/test_receipts.py`, and
  [`docs/receipt-ingestion.md`](docs/receipt-ingestion.md).
