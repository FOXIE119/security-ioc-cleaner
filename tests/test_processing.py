import csv
import tempfile
from pathlib import Path
import unittest

from ioc_cleaner import process_indicators, export_results


class TestIOCProcessing(unittest.TestCase):

    def test_processing_pipeline(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            csv_path = Path(temp_dir) / "test.csv"

            csv_path.write_text(
                "indicator,type\n"
                "Example.COM,domain\n"
                "example.com,domain\n"
                "8.8.8.8,ip\n"
                "256.1.1.1,ip\n"
                "abc123,md5\n"
                "something,unknown\n"
                ",ip\n",
                encoding="utf-8"
            )

            accepted, rejected, total, duplicates, counts = (
                process_indicators(csv_path)
            )

            # Statistics
            self.assertEqual(total, 7)
            self.assertEqual(duplicates, 1)
            self.assertEqual(len(accepted), 2)
            self.assertEqual(len(rejected), 4)

            # accepted + rejected + duplicates = total
            self.assertEqual(
                len(accepted) + len(rejected) + duplicates,
                total
            )

            # Accepted domain was normalized
            domain_record = next(
                r for r in accepted
                if r["type"] == "domain"
            )
            self.assertEqual(
                domain_record["indicator"],
                "example.com"
            )

            # Accepted IP is IPv4
            ip_record = next(
                r for r in accepted
                if r["type"] == "ip"
            )
            self.assertEqual(ip_record["ip_version"], 4)

            # Counts
            self.assertEqual(counts["domain"], 1)
            self.assertEqual(counts["ip"], 1)

            # Rejected records contain error messages
            rejection_errors = {
                record["indicator"]: record["error"]
                for record in rejected
            }

            self.assertEqual(
                rejection_errors["256.1.1.1"],
                "Invalid IP address"
            )

            self.assertEqual(
                rejection_errors["abc123"],
                "Invalid md5 hash"
            )

            self.assertEqual(
                rejection_errors["something"],
                "Unsupported type"
            )

            self.assertEqual(
                rejection_errors[""],
                "Empty indicator"
            )

    def test_invalid_csv_headers(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            csv_path = Path(temp_dir) / "bad.csv"

            csv_path.write_text(
                "value,category\n"
                "8.8.8.8,ip\n",
                encoding="utf-8"
            )

            with self.assertRaises(ValueError):
                process_indicators(csv_path)

    def test_csv_export(self):
        with tempfile.TemporaryDirectory() as temp_dir:

            accepted = [
                {
                    "indicator": "8.8.8.8",
                    "type": "ip",
                    "ip_version": 4
                },
                {
                    "indicator": "example.com",
                    "type": "domain"
                }
            ]

            rejected = [
                {
                    "indicator": "256.1.1.1",
                    "type": "ip",
                    "error": "Invalid IP address"
                }
            ]

            export_results(accepted, rejected, temp_dir)

            accepted_csv = Path(temp_dir) / "accepted_indicators.csv"
            rejected_csv = Path(temp_dir) / "rejected_indicators.csv"

            self.assertTrue(accepted_csv.exists())
            self.assertTrue(rejected_csv.exists())

            with open(accepted_csv, "r", newline="", encoding="utf-8") as file:
                reader = csv.DictReader(file)
                accepted_headers = reader.fieldnames
                accepted_rows = list(reader)

            with open(rejected_csv, "r", newline="", encoding="utf-8") as file:
                reader = csv.DictReader(file)
                rejected_headers = reader.fieldnames
                rejected_rows = list(reader)

            self.assertEqual(
                accepted_headers,
                ["indicator", "type", "ip_version"]
            )

            self.assertEqual(
                rejected_headers,
                ["indicator", "type", "error"]
            )

            self.assertEqual(len(accepted_rows), 2)
            self.assertEqual(len(rejected_rows), 1)

            self.assertEqual(
                accepted_rows[0]["indicator"],
                "8.8.8.8"
            )
            self.assertEqual(
                accepted_rows[0]["type"],
                "ip"
            )
            self.assertEqual(
                accepted_rows[0]["ip_version"],
                "4"
            )

            self.assertEqual(
                accepted_rows[1]["indicator"],
                "example.com"
            )
            self.assertEqual(
                accepted_rows[1]["type"],
                "domain"
            )
            self.assertEqual(
                accepted_rows[1]["ip_version"],
                ""
            )

            self.assertEqual(
                rejected_rows[0]["indicator"],
                "256.1.1.1"
            )
            self.assertEqual(
                rejected_rows[0]["type"],
                "ip"
            )
            self.assertEqual(
                rejected_rows[0]["error"],
                "Invalid IP address"
            )

    def test_empty_csv_file(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            csv_path = Path(temp_dir) / "empty.csv"

            csv_path.write_text(
                "",
                encoding="utf-8"
            )

            with self.assertRaises(ValueError):
                process_indicators(csv_path)


    def test_normalization_and_duplicates(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            csv_path = Path(temp_dir) / "normalization.csv"

            csv_path.write_text(
                "indicator,type\n"
                "2001:0DB8:0000:0000:0000:0000:0000:0001,ip\n"
                "2001:db8::1,ip\n"
                "D41D8CD98F00B204E9800998ECF8427E,md5\n"
                "d41d8cd98f00b204e9800998ecf8427e,md5\n"
                "https://Example.COM/Admin,url\n"
                "https://example.com/admin,url\n"
                "256.1.1.1,ip\n"
                "256.1.1.1,ip\n",
                encoding="utf-8"
            )

            accepted, rejected, total, duplicates, counts = (
                process_indicators(csv_path)
            )

            self.assertEqual(total, 8)
            self.assertEqual(len(accepted), 4)
            self.assertEqual(len(rejected), 1)
            self.assertEqual(duplicates, 3)

            self.assertEqual(counts["ip"], 1)
            self.assertEqual(counts["md5"], 1)
            self.assertEqual(counts["url"], 2)

            self.assertEqual(
                len(accepted) + len(rejected) + duplicates,
                total
            )

            indicators = {
                record["indicator"]
                for record in accepted
            }

            self.assertIn(
                "2001:db8::1",
                indicators
            )

            ipv6_record = next(
                record
                for record in accepted
                if record["indicator"] == "2001:db8::1"
            )

            self.assertEqual(ipv6_record["ip_version"], 6)


            self.assertIn(
                "d41d8cd98f00b204e9800998ecf8427e",
                indicators
            )

            self.assertIn(
                "https://Example.COM/Admin",
                indicators
            )

            self.assertIn(
                "https://example.com/admin",
                indicators
            )

            rejection_errors = {
                record["indicator"]: record["error"]
                for record in rejected
            }

            self.assertEqual(
                rejection_errors["256.1.1.1"],
                "Invalid IP address"
            )


if __name__ == "__main__":
    unittest.main()