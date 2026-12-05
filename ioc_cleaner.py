import csv
import ipaddress
import re
from urllib.parse import urlsplit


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

    accepted_indicators = set()
    accepted_records = []
    rejected_records = []

    for row in reader:
        cleaned_indicator = row['indicator'].strip()
        cleaned_type = row['type'].strip()
        record = {'indicator': cleaned_indicator, 'type': cleaned_type}

        if cleaned_indicator in accepted_indicators:
            print(f"Already exists: {cleaned_indicator}")
        else:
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

            accepted_indicators.add(cleaned_indicator)
            accepted_records.append(record)
            print(f"Indicator: {cleaned_indicator} | Type: {cleaned_type}")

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
    print(f"Accepted indicators: {len(accepted_indicators)}")
    print(f"Rejected indicators: {len(rejected_records)}")