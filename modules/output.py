import json

def save_output(data, filepath, fmt):
    if fmt == "json":
        with open(filepath, "w", encoding="utf-8", newline="") as f:
            json.dump(data, f, indent=4)
            print(f"Results saved to {filepath}")

    if fmt == "csv":
        import csv
        with open(filepath, "w", encoding="utf-8", newline="") as f:
            writer = csv.writer(f,delimiter=';')
            if isinstance(data, list) and len(data) > 0 and isinstance(data[0], dict):
                writer.writerow(data[0].keys())
                for row in data:
                    writer.writerow(row.values())
            else:
                for row in data:
                    writer.writerow(row)
        print(f"Results saved to {filepath}")