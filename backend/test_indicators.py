
from app.analyzers.indicator_analyzer import extract_indicators

sample = r"C:\Windows\System32\notepad.exe"

result = extract_indicators(sample)

print("\n========== MALTRACE INDICATORS ==========")

for category, values in result["indicators"].items():

    print(f"\n{category.upper()}")

    for value in values:
        print(" -", value)

print("\nCOUNTS:")
print(result["indicator_counts"])

print("\n", result["interpretation"])

print("==========================================")
