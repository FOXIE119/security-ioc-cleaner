import csv

with open("sample_data/indicators.csv", "r", newline="") as file:
    reader = csv.DictReader(file)

    for row in reader:
        print(f"Indicator: {row['indicator'].strip()} | Type: {row['type'].strip()}")