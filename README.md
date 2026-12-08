# IOC Cleaner

## Overview

IOC Cleaner is a command-line tool for validating, normalizing, deduplicating, and reporting on Indicators of Compromise (IOCs) stored in CSV files.

The tool processes an input CSV file, validates each indicator according to its declared type, normalizes supported values, removes duplicates, and produces separate reports for accepted and rejected indicators.

## Features

- Validate supported IOC types
- Normalize indicator values into a consistent format
- Detect and remove duplicate indicators
- Track processing statistics
- Export accepted indicators to CSV
- Export rejected indicators with error reasons
- Generate summary information for reporting
- Support both IPv4 and IPv6 addresses

---

## Supported IOC Types

The following IOC types are supported:

- IP addresses (IPv4 and IPv6)
- Domain names
- URLs
- MD5 hashes
- SHA-1 hashes
- SHA-256 hashes

---

## Requirements

- Python 3.x
- Standard library modules only

No third-party dependencies are required.

---

## Input CSV Format

Input files must contain the following headers:

```csv
indicator,type
```

Example:

```csv
indicator,type
8.8.8.8,ip
example.com,domain
https://example.com/login,url
d41d8cd98f00b204e9800998ecf8427e,md5
```

### CSV Requirements

- The file must contain both `indicator` and `type` headers.
- Header names must match exactly.
- Missing headers raise `ValueError`.
- Incorrect headers raise `ValueError`.
- Empty CSV files are rejected.

---

## Usage

Process the sample IOC dataset:

```bash
python ioc_cleaner.py --input sample_data/indicators.csv
```

Specify a custom output directory:

```bash
python ioc_cleaner.py --input sample_data/indicators.csv --output reports
```

Run the automated test suite:

```bash
python -m unittest discover -s tests -v
```

---

## Validation

The tool validates indicator formatting based on its declared IOC type.

| IOC Type | Validation |
|-----------|-----------|
| IP | Must be a valid IPv4 or IPv6 address |
| Domain | Must match supported domain format rules |
| URL | HTTP/HTTPS scheme, valid domain/IP hostname, supported port format, and no whitespace or embedded credentials |
| MD5 | Must be a 32-character hexadecimal hash |
| SHA-1 | Must be a 40-character hexadecimal hash |
| SHA-256 | Must be a 64-character hexadecimal hash |

### Important

Validation only verifies whether an indicator's format is correct.

The tool **does not** determine:

- Whether an indicator is malicious
- Whether an indicator is active
- Whether an IP address is reachable
- Whether a domain exists
- Whether a hash corresponds to malware

---

## Normalization

Before duplicate detection, supported IOC types are normalized to ensure consistent processing.

### Domains

Domains are converted to lowercase.

Example:

```text
Example.COM
↓
example.com
```

### Hashes

MD5, SHA-1, and SHA-256 hashes are converted to lowercase.

Example:

```text
D41D8CD98F00B204E9800998ECF8427E
↓
d41d8cd98f00b204e9800998ecf8427e
```

### IP Addresses

Valid IP addresses are converted to their canonical representation.

Example:

```text
2001:0DB8:0000:0000:0000:0000:0000:0001
↓
2001:db8::1
```

IPv4 and IPv6 addresses are stored in their normalized form to ensure consistent duplicate detection.

### URLs

URLs retain their original case.

Example:

```text
https://Example.COM/Admin
```

remains:

```text
https://Example.COM/Admin
```

Unlike domains, hashes, and IP addresses, URLs are preserved without case normalization.

---

## Deduplication

Duplicate detection is performed using the combination of:

```text
(type, normalized_indicator)
```

This means normalization occurs before duplicate checking.

Example:

```text
Example.COM,domain
example.com,domain
```

Both normalize to:

```text
example.com
```

Therefore the second record is treated as a duplicate.

Duplicate detection occurs after basic input validation.

Records with missing indicators or unsupported IOC types are rejected individually and are not considered duplicates.

For supported IOC types, duplicate detection occurs using the normalized indicator value. This means that equivalent indicators such as differently capitalized domains, hashes, or canonicalized IP addresses are counted as duplicates after normalization.

### Duplicate Processing

Duplicate records are:

- Counted in duplicate statistics
- Skipped during processing
- Not exported to accepted results
- Not exported to rejected results

---

## Output Files

The tool generates two CSV reports.

### accepted_indicators.csv

Contains indicators that passed validation.

Example:

```csv
indicator,type,ip_version
8.8.8.8,ip,4
example.com,domain,
```

For IP indicators, the optional `ip_version` field contains either:

- `4`
- `6`

### rejected_indicators.csv

Contains indicators that failed validation.

Example:

```csv
indicator,type,error
256.1.1.1,ip,Invalid IP address
abc123,md5,Invalid md5 hash
something,unknown,Unsupported type
```

The `error` column explains why a record was rejected.

---

## Processing Statistics

The processing pipeline tracks:

- Total rows processed
- Accepted indicators
- Rejected indicators
- Duplicate indicators
- Accepted counts by IOC type

Illustrative summary:

```text
Total Rows: 100
Accepted: 85
Rejected: 10
Duplicates: 5
```

The processing pipeline maintains the accounting relationship:

```text
Total = Accepted + Rejected + Duplicates
```

Accepted counts are tracked separately for each IOC type.

Example:

```text
IP: 30
Domain: 20
URL: 15
MD5: 20
```

---

## Testing

Run the complete test suite with:

```bash
python -m unittest discover -s tests -v
```

The test suite includes:

- IOC validation tests
- IOC normalization tests
- Processing pipeline integration tests
- Duplicate detection tests
- CSV export tests
- Invalid header tests
- Empty file tests
- Input validation and error-handling tests

Current test results:

- Test methods: 9
- Failures: 0
- Errors: 0

---

## Project Structure

```text
02-security-ioc-cleaner/
├── ioc_cleaner.py
├── README.md
├── .gitignore
├── sample_data/
│   └── indicators.csv
└── tests/
    ├── __init__.py
    ├── test_validators.py
    └── test_processing.py
```

During execution, the script may also create an `output/` directory containing generated reports. This directory is excluded from version control.

---

## Limitations

- Validation is format-based only.
- The tool does not determine whether an indicator is malicious, suspicious, or active.
- Domain and URL validation use simplified rules.
- Single-label hostnames such as `localhost` are not supported.
- The tool does not perform reputation lookups.
- The tool does not perform threat intelligence enrichment.
- Domains are not resolved through DNS.
- URLs are not fetched or inspected.
- IP addresses are not checked for reachability.
- Hashes are not checked against malware databases.
- CSV files must contain the required headers.
- Duplicate detection only occurs within a single processing run.

---
