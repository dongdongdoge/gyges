# TDX helper

Gyges uses TDX for the semi-honest helper `H`. The four relay parties remain outside the TD and keep the protocol's honest-majority structure.

## Guest

The guest kernel must expose the configfs TSM report interface:

```bash
PYTHONPATH=src python3 -m gyges.cli tdx-probe
```

`provider` must be `tdx_guest`. Start the helper with a TLS certificate whose private key stays inside the TD:

```bash
PYTHONPATH=src python3 -m gyges.cli helper \
  --mode tdx \
  --host 0.0.0.0 \
  --port 9200 \
  --tls-cert /etc/gyges/helper.crt \
  --tls-key /etc/gyges/helper.key \
  --relay-ca /etc/gyges/relay-ca.crt
```

For every connection, the bridge hashes the verifier nonce, a one-time helper token, and the TLS certificate digest into the 64-byte TDX `report_data`. The quote is read from `/sys/kernel/config/tsm/report`; BPC preparation is accepted only after that token has been attested.

## Coordinator

The quote verifier is an external DCAP or Intel Trust Authority adapter. It reads one JSON object from stdin and returns `{"ok": true, "claims": {...}}` only after checking the quote and its `report_data`.

```bash
PYTHONPATH=src python3 -m gyges.cli distributed \
  --name tdx-run \
  --helper tdx-helper.example:9200 \
  --helper-mode tdx \
  --tdx-verifier /opt/gyges/bin/verify-tdx-quote \
  --tdx-claim tdx_mrtd=<approved-mrtd> \
  --relay-ca /etc/gyges/relay-ca.crt \
  --nodes p0.example:9100,p1.example:9101,p2.example:9102,p3.example:9103 \
  --clients 10000 \
  --message-bytes 32
```

The relay commands must also be started with `--tls-cert` and `--tls-key` using certificates issued by `relay-ca.crt`. The verifier input contains `quote_b64`, `report_data_hex`, `certificate_sha256`, and the TSM provider. The coordinator checks configured measurements, pins the attested certificate for `PREPARE_BPC`, and never receives the helper's base permutation.
