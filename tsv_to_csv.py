import csv
import sys
from pathlib import Path


def convert(input_path: str, output_path: str | None = None) -> None:
    src = Path(input_path)
    dst = Path(output_path) if output_path else src.with_suffix(".csv")

    with src.open(newline="", encoding="utf-8") as infile, \
         dst.open("w", newline="", encoding="utf-8") as outfile:

        reader = csv.reader(infile, delimiter="\t")
        writer = csv.writer(outfile)

        rows = 0
        for row in reader:
            writer.writerow(row)
            rows += 1

    print(f"Wrote {rows} rows to {dst}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python tsv_to_csv.py <input_file> [output_file]")
        sys.exit(1)

    convert(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)
