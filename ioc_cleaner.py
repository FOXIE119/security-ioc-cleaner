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

    for row in reader:
        cleaned_indicator = row['indicator'].strip()
        cleaned_type = row['type'].strip()

        if cleaned_indicator in accepted_indicators:
            print(f"Already exists: {cleaned_indicator}")
        else:
            if cleaned_type == "ip":
                if not is_valid_ip(cleaned_indicator):
                    print(f"Invalid indicator: {cleaned_indicator} | Error: Invalid IP address")
                    continue

            accepted_indicators.add(cleaned_indicator)
            print(f"Indicator: {cleaned_indicator} | Type: {cleaned_type}")
        
    print(f"Total accepted indicators: {len(accepted_indicators)}")