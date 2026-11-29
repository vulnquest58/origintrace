# Troubleshooting Guide

This guide covers operational questions, common failure modes, diagnostic commands,
and how to tell expected behavior apart from a bug.

For a deeper dive into how scores and classifications are derived, see the
[Evidence Model](EVIDENCE-MODEL.md) and [Architecture](ARCHITECTURE.md).

---

## Quick Diagnostics

To gather sanitized diagnostic details for troubleshooting or bug reports without
sending active probes:

```bash
# 1. Print installed version and environment details
python3 -m pip show origintrace
python3 --version

# 2. Check baseline fetch and initial DNS resolution
python3 -m origintrace <target> --json --max-candidates 5

# 3. Dry-run inspection without active TLS or JARM probes
python3 -m origintrace <target> --no-tls --no-tlsfp
```

---

## Common Scenarios & Solutions

### 1. DNS Resolution Failures

**Symptom:**
- Warning: `dns: resolution failed for <target>`
- Scan finishes with 0 candidates or skips direct A/AAAA discovery.

**Cause:**
- System resolver or local upstream DNS failed to respond or blocked the lookup.
- Target domain is non-existent, typo'd, or unresolvable from your current network.

**Expected behavior vs. Bug:**
- *Expected:* An unresolvable domain warns and continues running passive third-party sources (e.g. Certificate Transparency history on crt.sh).
- *Bug:* A Python crash or unhandled exception traceback during resolution.

**Resolution:**
- Verify resolution locally using standard tools:
  ```bash
  dig +short A <target>
  nslookup <target>
  ```
- If your local resolver intercepts or blocks queries, verify connectivity to a standard recursive resolver.

---

### 2. Corporate Proxies and TLS Handshakes

**Symptom:**
- Warnings about SSL certificate verification failures during baseline fetch.
- Error during HTTPS connections to crt.sh or passive third-party APIs.

**Cause:**
- An intercepting corporate forward proxy or firewall replaces upstream certificates with enterprise root CA certificates not in Python's certifi bundle.

**Resolution:**
- Configure standard environment variables so HTTP clients inherit proxy settings:
  ```bash
  export HTTP_PROXY="http://proxy.corp.internal:8080"
  export HTTPS_PROXY="http://proxy.corp.internal:8080"
  export SSL_CERT_FILE="/path/to/enterprise-ca.pem"
  ```
- If probing servers with self-signed certificates or expired internal certs on origin servers, use `--no-tls` only if testing in an authorized, controlled environment where TLS termination is expected.

---

### 3. CDN Edge Classification

**Symptom:**
- Candidates are marked `HOSTED_ON_CDN` and reported as `edge_nodes`.
- Probe stage reports: `a CDN address must not be probed`.

**Cause:**
- The candidate IP belongs to an edge network (Cloudflare, Fastly, CloudFront, Akamai, etc.) published in shipped datasets (`origintrace/data/`).

**Expected behavior:**
- Probing a CDN edge node with arbitrary Host headers is useless: edge nodes front millions of domains and cannot serve as verifiable origin IP leaks. Skipping them saves bandwidth and avoids false positives.
- If you know an origin IP that accidentally falls inside an edge range, check the provider classification in JSON output under candidate details.

---

### 4. "Origin Not Identified" Verdicts

**Symptom:**
- Scan completes, lists candidates, but no candidate achieves the confidence threshold to be classified as the confirmed origin (`OriginType.ORIGIN`).

**Cause:**
- The origin server is properly locked down (ingress firewall restricts direct traffic to CDN IP ranges).
- Origin server returns 403 Forbidden, 401 Unauthorized, or a default virtual host placeholder that does not match the public baseline.
- Historic IP addresses discovered via Certificate Transparency or passive DNS have been decommissioned or reassigned.

**Expected behavior vs. Bug:**
- *Expected:* Security tooling should not claim a false positive when evidence is below threshold. Review the candidate score breakdowns in the Markdown or JSON report (`--markdown-report` or `--json`).

---

### 5. Third-Party Requests in `--extended` Mode

**Symptom:**
- Scan makes external network calls to third-party endpoints.

**Cause:**
- The `--extended` flag enables passive sources that query external aggregators (SPF, CSP, Wayback Machine, and reverse IP APIs).
- Each extended source makes outbound HTTPS requests to third parties.

**Resolution:**
- By default, `origintrace` only queries minimal public registries (DNS, crt.sh). Only enable `--extended` when outbound network calls to external query services are permitted in your scope.

---

### 6. Supported Python Environments

`origintrace` requires **Python 3.9 through 3.13**.

Verify your runtime with:
```bash
python3 -c "import sys; print(sys.version)"
```
If using Python 3.8 or older, upgrade your Python environment before running `origintrace`.
