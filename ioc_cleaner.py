import csv
import ipaddress
import re
from urllib.parse import urlsplit
from pathlib import Path


def get_ip_version(ip):
    try:
        return ipaddress.ip_address(ip).version
    except ValueError:
        return None


def is_valid_hash(indicator, hash_type):
    hash_lengths = {
        "md5": 32,
        "sha1": 40,
        "sha256": 64
    }

    expected_length = hash_lengths.get(hash_type)

    if expected_length is None:
        return False
    
    return len(indicator) == expected_length and re.fullmatch(r"[0-9a-fA-F]+", indicator) is not None
    

def is_valid_domain(domain):
    if  len(domain) > 253 or "." not in domain:
        return False

    labels = domain.split(".")

    for label in labels:
        if len(label) < 1 or len(label) > 63:
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
        if not re.fullmatch(r"[a-zA-Z0-9-]+", label):
            return False
              
    return True


def is_valid_url(url):
    accepted_schemes = ["http", "https"]

    if any(char.isspace() for char in url):
        return False
    
    try:
        result = urlsplit(url)
        port = result.port
        
        if result.scheme not in accepted_schemes:
            return False

        if result.hostname is None:
            return False

        if result.username is not None or result.password is not None:
            return False

        if result.netloc.endswith(":"):
            return False
        
        if port is not None and (port < 1 or port > 65535):
            return False
        
        if is_valid_domain(result.hostname) or get_ip_version(result.hostname) is not None:
            return True
        
        return False
    
    except ValueError:
        return False


with open("sample_data/indicators.csv", "r", newline="") as file:
    reader = csv.DictReader(file)

    seen_indicators = set()
    accepted_records = []
    rejected_records = []
    supported_types = {'ip', 'domain', 'url', 'md5', 'sha1', 'sha256'}
    total_rows = 0
    duplicate_count = 0
    accepted_counts = {type_: 0 for type_ in supported_types}

    for row in reader:
        total_rows += 1

        cleaned_type = (row.get('type') or "").strip().lower()
        cleaned_indicator = (row.get('indicator') or "").strip()
        

        if cleaned_type in ['domain', 'sha1', 'sha256', 'md5']:
            cleaned_indicator = cleaned_indicator.lower()

        if cleaned_type == 'ip':
            try:
                cleaned_indicator = str(ipaddress.ip_address(cleaned_indicator))
            except ValueError:
                pass  # Invalid IP will be handled later in the validation process
        
        record = {'indicator': cleaned_indicator, 'type': cleaned_type}

        if not cleaned_type:
            print(f"Empty type found in row: {row}")
            record['error'] = "Empty type"
            rejected_records.append(record)
            continue

        if not cleaned_indicator:
            print(f"Empty indicator found in row: {row}")
            record['error'] = "Empty indicator"
            rejected_records.append(record)
            continue
        
        if cleaned_type not in supported_types:
            print(f"Unsupported type: {cleaned_type}")
            record['error'] = "Unsupported type"
            rejected_records.append(record)
            continue

        indicator_key = (cleaned_type, cleaned_indicator)
        
        if indicator_key in seen_indicators:
            duplicate_count += 1
            print(f"Already exists: {cleaned_indicator}")
            continue

        seen_indicators.add(indicator_key)
        
        if cleaned_type == "ip":
            ip_version = get_ip_version(cleaned_indicator)

            if ip_version is None:
                print(f"Invalid indicator: {cleaned_indicator}")
                record['error'] = "Invalid IP address"
                rejected_records.append(record)
                continue
            else:
                record['ip_version'] = ip_version

        elif cleaned_type in ["md5", "sha1", "sha256"]:
            if not is_valid_hash(cleaned_indicator, cleaned_type):
                print(f"Invalid indicator: {cleaned_indicator}")
                record['error'] = f"Invalid {cleaned_type} hash"
                rejected_records.append(record)
                continue

        elif cleaned_type == "domain":
            if not is_valid_domain(cleaned_indicator):
                print(f"Invalid indicator: {cleaned_indicator}")
                record['error'] = "Invalid domain"
                rejected_records.append(record)
                continue

        elif cleaned_type == "url":
            if not is_valid_url(cleaned_indicator):
                print(f"Invalid indicator: {cleaned_indicator}")
                record['error'] = "Invalid URL"
                rejected_records.append(record)
                continue

        accepted_records.append(record)
        accepted_counts[cleaned_type] += 1
        print(f"Indicator: {cleaned_indicator} | Type: {cleaned_type}")


    output_dir = Path("output")
    output_dir.mkdir(exist_ok=True)
    
    accepted_file_path = output_dir / "accepted_indicators.csv"

    with open(accepted_file_path, "w", newline="") as accepted_file:
        accepted_fieldnames = ['indicator', 'type', 'ip_version']
        writer = csv.DictWriter(accepted_file, fieldnames=accepted_fieldnames)
        writer.writeheader()
        writer.writerows(accepted_records)
        print(f"\nAccepted indicators written to {accepted_file_path}")


    rejected_file_path = output_dir / "rejected_indicators.csv"
    with open(rejected_file_path, "w", newline="") as rejected_file:
        rejected_fieldnames = ['indicator', 'type', 'error']
        writer = csv.DictWriter(rejected_file, fieldnames=rejected_fieldnames)
        writer.writeheader()
        writer.writerows(rejected_records)
        print(f"Rejected indicators written to {rejected_file_path}")

    print("\nAccepted Indicators:")
    for record in accepted_records:
        print(f"Indicator: {record['indicator']} | Type: {record['type']}", end="")
       
        if record['type'] == 'ip':
            print(f" | IPv{record['ip_version']}")
        else:
            print()

    print("\nRejected Indicators:")
    for record in rejected_records:
        print(f"Indicator: {record['indicator']} | Type: {record['type']} | Error: {record['error']}")
    
    print("\nSummary:")
    print(f"Total rows processed: {total_rows}")
    print(f"Duplicate rows found: {duplicate_count}")
    print(f"Accepted indicators: {len(accepted_records)}")
    print("\nAccepted Counts by Type:")
    for type_ in sorted(accepted_counts.keys()):
        print(f"{type_}: {accepted_counts[type_]}")
    print(f"Rejected indicators: {len(rejected_records)}")

    accounted_rows = len(accepted_records) + len(rejected_records) + duplicate_count

    if accounted_rows == total_rows:
        print("Row accounting verified")
    else:
        print("Warning: Row counts do not match")