
from app.analyzers.pe_analyzer import analyze_pe

# Known Windows executable
sample_path = r"C:\Windows\System32\notepad.exe"

result = analyze_pe(sample_path)

print("\n========== MALTRACE PE ANALYSIS ==========")

for key, value in result.items():
    print(f"\n{key}: {value}")

print("\n==========================================")
