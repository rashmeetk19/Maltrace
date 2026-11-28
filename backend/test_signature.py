
from app.analyzers.signature_analyzer import (
    identify_file_signature
)

sample_path = r"C:\Windows\System32\notepad.exe"

result = identify_file_signature(sample_path)

print("\n========== SIGNATURE ANALYSIS ==========")

for key, value in result.items():
    print(f"{key}: {value}")

print("========================================")
