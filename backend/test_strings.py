
from app.analyzers.strings_analyzer import extract_strings

sample = r"C:\Windows\System32\notepad.exe"

result = extract_strings(sample)

print("\n========== MALTRACE STRINGS ANALYSIS ==========")

print("Filename:", result["filename"])
print("Total strings:", result["total_strings"])
print("ASCII strings:", result["ascii_count"])
print("UTF-16 strings:", result["utf16_count"])

print("\nFirst 30 extracted strings:")

for item in result["strings"][:30]:
    print("-", item)

print("===============================================")

