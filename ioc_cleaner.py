import csv
import ipaddress
import re
    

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