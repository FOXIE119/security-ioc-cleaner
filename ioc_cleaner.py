import csv

with open("sample_data/indicators.csv", "r", newline="") as file:
    reader = csv.DictReader(file)

    unique_indicators = set()

    for row in reader:
        cleaned_indicator = row['indicator'].strip()
        cleaned_type = row['type'].strip()

        if cleaned_indicator in unique_indicators:
            print(f"Already exists: {cleaned_indicator}")
        else:
            unique_indicators.add(cleaned_indicator)
            print(f"Indicator: {cleaned_indicator} | Type: {cleaned_type}")
        
    print(f"Total unique indicators: {len(unique_indicators)}")