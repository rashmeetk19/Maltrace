
from app.analyzers.file_validation import validate_file

sample = r"C:\Windows\System32\notepad.exe"

result = validate_file(sample)

print("\n========== MALTRACE FILE VALIDATION ==========")

for key, value in result.items():
    print(f"{key}: {value}")

print("==============================================")
