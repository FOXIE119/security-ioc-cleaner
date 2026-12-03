import csv
import ipaddress


def is_valid_ip(ip):
    try:
        ipaddress.ip_address(ip)
        return True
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
                if not is_valid_ip(cleaned_indicator):
                    print(f"Invalid indicator: {cleaned_indicator}")
                    record['error'] = "Invalid IP address"
                    rejected_records.append(record)
                    continue

            accepted_indicators.add(cleaned_indicator)
            accepted_records.append(record)
            print(f"Indicator: {cleaned_indicator} | Type: {cleaned_type}")

    print("\nAccepted Indicators:")
    for record in accepted_records:
        print(f"Indicator: {record['indicator']} | Type: {record['type']}")

    print("\nRejected Indicators:")
    for record in rejected_records:
        print(f"Indicator: {record['indicator']} | Type: {record['type']} | Error: {record['error']}")

    print("\nSummary:")
    print(f"Accepted indicators: {len(accepted_indicators)}")
    print(f"Rejected indicators: {len(rejected_records)}")