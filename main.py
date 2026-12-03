
import re
from collections import Counter


def analyze_logs(file_name):
    failed_attempts = Counter()

    try:
        with open(file_name, "r") as log_file:
            for line in log_file:
                if "Failed password" in line:
                    match = re.search(r"from (\d+\.\d+\.\d+\.\d+)", line)

                    if match:
                        ip_address = match.group(1)
                        failed_attempts[ip_address] += 1

        print("\n===== SECURITY LOG REPORT =====")

        if not failed_attempts:
            print("No failed login attempts found.")
        else:
            for ip, attempts in failed_attempts.items():
                print(f"IP Address: {ip} | Failed Attempts: {attempts}")

                if attempts >= 5:
                    print("WARNING: Suspicious login activity!")

        print("\nAnalysis completed.")

    except FileNotFoundError:
        print("Error: Log file not found.")


if __name__ == "__main__":
    analyze_logs("sample_auth.log")
